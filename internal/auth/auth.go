// Package auth logs people in through Keycloak and keeps their sessions.
//
// It answers only "who is this?". Whether that person may do something, or is
// known to the application at all, is decided elsewhere.
//
// Nothing here may be used by the anonymous voting code: a ballot must arrive
// without any identity attached.
package auth

import (
	"context"
	"crypto/subtle"
	"fmt"
	"html"
	"log/slog"
	"net/http"

	"vote.techlab.csun.edu/votingapp/internal/config"
)

// Addresses that this package redirects to or is reached at. The caller must
// route them to the matching handlers.
const (
	LoginPath    = "/auth/login"
	CallbackPath = "/auth/callback"
	// HomePath is where a person arrives after logging in.
	HomePath = "/u/"
	// AfterLogoutPath is where Keycloak returns a person after logging out. It must
	// be registered there. The address then has AfterLogoutState as its "state", so
	// that this arrival can be told from an ordinary visit.
	AfterLogoutPath  = "/"
	AfterLogoutState = "logged-out"
	// LoggedOutPath is the page that confirms the logout.
	LoggedOutPath = "/logged-out"
)

const (
	// antiForgeryHeader and AntiForgeryField are the two places in which a request
	// may carry the anti-forgery token: scripts use the header, forms the field.
	antiForgeryHeader = "X-Anti-Forgery-Token"
	AntiForgeryField  = "anti_forgery_token"
)

// Authenticator provides the login handlers and protects other handlers. Its
// methods may be called concurrently.
type Authenticator struct {
	keycloak *keycloakClient
	sessions *sessionTable
	// afterLogoutURL is the full address of AfterLogoutPath, for Keycloak's use.
	afterLogoutURL string
	// ShowMessage sends a page with a title and one sentence. It is plain text
	// unless replaced, which must happen before the first request.
	ShowMessage func(response http.ResponseWriter, status int, title, message string)
	// logger receives reasons for failed logins, never identities or addresses.
	logger *slog.Logger
}

// New returns an Authenticator for the service at publicHostname. It does not
// contact Keycloak.
func New(settings config.OIDCConfig, publicHostname string, logger *slog.Logger) *Authenticator {
	siteURL := "https://" + publicHostname
	return &Authenticator{
		keycloak:       newKeycloakClient(settings, siteURL+CallbackPath),
		sessions:       newSessionTable(),
		afterLogoutURL: siteURL + AfterLogoutPath,
		ShowMessage:    showPlainMessage,
		logger:         logger,
	}
}

// showPlainMessage is the ShowMessage used when no page design is available.
func showPlainMessage(response http.ResponseWriter, status int, title, message string) {
	http.Error(response, title+". "+message, status)
}

// BeginLogin handles LoginPath by sending the browser to Keycloak.
func (authenticator *Authenticator) BeginLogin(response http.ResponseWriter, request *http.Request) {
	attempt := newLoginAttempt()
	loginURL, err := authenticator.keycloak.loginURL(attempt)
	if err != nil {
		authenticator.logger.Error("login could not begin", "reason", err)
		authenticator.ShowMessage(response, http.StatusServiceUnavailable, "Login unavailable", "The login service cannot be reached. Please try again shortly.")
		return
	}
	if err := setLoginCookie(response, attempt); err != nil {
		authenticator.logger.Error("login could not begin", "reason", err)
		authenticator.ShowMessage(response, http.StatusInternalServerError, "Login failed", "Something went wrong. Please try again.")
		return
	}
	http.Redirect(response, request, loginURL, http.StatusSeeOther)
}

// CompleteLogin handles CallbackPath, to which Keycloak returns the browser. On
// success it starts a session; on any failure the person must begin again.
func (authenticator *Authenticator) CompleteLogin(response http.ResponseWriter, request *http.Request) {
	attempt, err := readLoginCookie(request)
	clearLoginCookie(response)
	if err != nil {
		authenticator.refuseLogin(response, err.Error())
		return
	}

	query := request.URL.Query()
	if subtle.ConstantTimeCompare([]byte(query.Get("state")), []byte(attempt.State)) != 1 {
		authenticator.refuseLogin(response, "state does not match the login begun in this browser")
		return
	}
	code := query.Get("code")
	if code == "" {
		// Keycloak sends an error here instead of a code, for example when the
		// person cancels. Its text is not logged, as anyone can write this address.
		authenticator.refuseLogin(response, "Keycloak returned no login code")
		return
	}

	person, err := authenticator.keycloak.identify(request.Context(), attempt, code)
	if err != nil {
		authenticator.refuseLogin(response, err.Error())
		return
	}
	setSessionCookie(response, authenticator.sessions.start(person))
	http.Redirect(response, request, HomePath, http.StatusSeeOther)
}

// refuseLogin logs why a login failed and shows the person a general message.
func (authenticator *Authenticator) refuseLogin(response http.ResponseWriter, reason string) {
	authenticator.logger.Warn("login refused", "reason", reason)
	authenticator.ShowMessage(response, http.StatusForbidden, "Login not completed", "Please try to log in again.")
}

// Logout ends the current session and then the person's login at Keycloak, so that
// the next user of a shared computer cannot log in as them. It must be routed for
// POST only and not be wrapped in RequireSession: a session may have expired while
// the login at Keycloak is still alive, and that login must be ended all the same.
//
// A live session is ended only with its anti-forgery token, so that another site
// cannot log a person out. Without a session, Keycloak asks the person to confirm.
func (authenticator *Authenticator) Logout(response http.ResponseWriter, request *http.Request) {
	session, found := authenticator.currentSession(request)
	if found && !session.acceptsToken(submittedToken(request)) {
		authenticator.refuseOutdatedPage(response)
		return
	}
	idToken := authenticator.endSession(response, request)

	logoutURL, err := authenticator.keycloak.logoutURL(idToken, authenticator.afterLogoutURL)
	if err != nil {
		authenticator.logger.Error("login at Keycloak could not be ended", "reason", err)
		authenticator.ShowMessage(response, http.StatusServiceUnavailable, "Partly logged out",
			"You are logged out of this site, but not of the login service. On a shared computer, close the browser completely.")
		return
	}
	leaveTo(response, logoutURL)
}

// endSession ends the browser's session, if it has one, here and in the browser. It
// returns the ID token the session was started with, or "" if none was live.
func (authenticator *Authenticator) endSession(response http.ResponseWriter, request *http.Request) (idToken string) {
	clearSessionCookie(response)
	cookie, err := request.Cookie(sessionCookieName)
	if err != nil {
		return ""
	}
	return authenticator.sessions.end(cookie.Value)
}

// leaveTo sends the browser to another site after a form was submitted. A redirect
// would not do: browsers apply the page's form-action policy to every redirect that
// follows a form, and campus login may add hosts that cannot be listed in advance.
func leaveTo(response http.ResponseWriter, destination string) {
	response.Header().Set("Refresh", "0; url="+destination)
	response.Header().Set("Content-Type", "text/html; charset=utf-8")
	fmt.Fprintf(response, "<!DOCTYPE html><title>Logging out</title><p><a href=\"%s\">Finish logging out</a></p>",
		html.EscapeString(destination))
}

// RequireSession lets a request reach next only if it belongs to a live session
// and, when it could change something, carries that session's anti-forgery token.
// The handler obtains the session with SessionFrom.
func (authenticator *Authenticator) RequireSession(next http.Handler) http.Handler {
	return http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		session, found := authenticator.currentSession(request)
		if !found {
			authenticator.askToLogIn(response, request)
			return
		}
		if !isReadOnly(request) && !session.acceptsToken(submittedToken(request)) {
			authenticator.refuseOutdatedPage(response)
			return
		}
		next.ServeHTTP(response, request.WithContext(withSession(request.Context(), session)))
	})
}

// refuseOutdatedPage answers a request that lacks the session's anti-forgery token,
// which happens when a page was opened during an earlier session.
func (authenticator *Authenticator) refuseOutdatedPage(response http.ResponseWriter) {
	authenticator.ShowMessage(response, http.StatusForbidden, "Page out of date", "Please go back, reload the page, and try again.")
}

// currentSession returns the live session named by the request's cookie, if any.
func (authenticator *Authenticator) currentSession(request *http.Request) (Session, bool) {
	cookie, err := request.Cookie(sessionCookieName)
	if err != nil {
		return Session{}, false
	}
	return authenticator.sessions.use(cookie.Value)
}

// askToLogIn redirects a page view to the login. Other requests are refused
// instead, because what they were submitting would be lost in a redirect.
func (authenticator *Authenticator) askToLogIn(response http.ResponseWriter, request *http.Request) {
	if isReadOnly(request) {
		http.Redirect(response, request, LoginPath, http.StatusSeeOther)
		return
	}
	authenticator.ShowMessage(response, http.StatusUnauthorized, "Session ended", "Nothing was changed. Please log in again.")
}

// isReadOnly reports whether the request's method is one that must not change
// anything. Handlers must respect this, since such requests need no token.
func isReadOnly(request *http.Request) bool {
	return request.Method == http.MethodGet || request.Method == http.MethodHead
}

// submittedToken returns the anti-forgery token from the header or, failing that,
// the form body. A token in the address is ignored, as addresses are easily leaked.
func submittedToken(request *http.Request) string {
	if token := request.Header.Get(antiForgeryHeader); token != "" {
		return token
	}
	return request.PostFormValue(AntiForgeryField)
}

// sessionContextKey is private, so only this package can put a session in a context.
type sessionContextKey struct{}

// withSession returns a context carrying the session.
func withSession(ctx context.Context, session Session) context.Context {
	return context.WithValue(ctx, sessionContextKey{}, session)
}

// SessionFrom returns the session of a request that passed RequireSession, and
// false for any other request.
func SessionFrom(ctx context.Context) (Session, bool) {
	session, found := ctx.Value(sessionContextKey{}).(Session)
	return session, found
}
