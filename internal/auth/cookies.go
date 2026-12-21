package auth

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"golang.org/x/oauth2"
)

const (
	// The "__Secure-" prefix makes browsers refuse the cookie unless it was set
	// over HTTPS with the Secure attribute.
	sessionCookieName = "__Secure-session"
	loginCookieName   = "__Secure-login"

	// sessionCookiePath keeps the session away from the anonymous voting
	// addresses under /anon/, which must never learn who is calling.
	sessionCookiePath = "/u"
	loginCookiePath   = "/auth"

	// loginTimeLimit is how long a person may take to log in at Keycloak.
	loginTimeLimit = 10 * time.Minute
)

// loginAttempt holds the values that tie Keycloak's answer to the browser that
// started the login. They are kept in that browser's cookie, so that unfinished
// logins use no memory on the server.
type loginAttempt struct {
	// State is returned in the callback address and shows that this browser asked.
	State string `json:"state"`
	// Nonce is returned inside the ID token and shows it was issued for this login.
	Nonce string `json:"nonce"`
	// CodeVerifier proves to Keycloak that the login code was not intercepted (PKCE).
	CodeVerifier string `json:"codeVerifier"`
}

// newLoginAttempt returns an attempt with fresh random values.
func newLoginAttempt() loginAttempt {
	return loginAttempt{
		State:        newRandomToken(),
		Nonce:        newRandomToken(),
		CodeVerifier: oauth2.GenerateVerifier(),
	}
}

// setLoginCookie stores the attempt in the browser until the login ends.
func setLoginCookie(response http.ResponseWriter, attempt loginAttempt) error {
	encoded, err := json.Marshal(attempt)
	if err != nil {
		return err
	}
	value := base64.RawURLEncoding.EncodeToString(encoded)
	setCookie(response, loginCookieName, value, loginCookiePath, int(loginTimeLimit.Seconds()))
	return nil
}

// readLoginCookie returns the attempt stored by setLoginCookie. A missing or
// incomplete attempt is an error; an empty state must never match an empty one.
func readLoginCookie(request *http.Request) (loginAttempt, error) {
	cookie, err := request.Cookie(loginCookieName)
	if err != nil {
		return loginAttempt{}, errors.New("no login in progress in this browser")
	}
	encoded, err := base64.RawURLEncoding.DecodeString(cookie.Value)
	if err != nil {
		return loginAttempt{}, errors.New("login cookie is damaged")
	}
	var attempt loginAttempt
	if err := json.Unmarshal(encoded, &attempt); err != nil {
		return loginAttempt{}, errors.New("login cookie is damaged")
	}
	if attempt.State == "" || attempt.Nonce == "" || attempt.CodeVerifier == "" {
		return loginAttempt{}, errors.New("login cookie is incomplete")
	}
	return attempt, nil
}

// clearLoginCookie removes the attempt, so that it can be used only once.
func clearLoginCookie(response http.ResponseWriter) {
	deleteCookie(response, loginCookieName, loginCookiePath)
}

// setSessionCookie gives the browser its session identifier. The cookie lasts
// until the browser closes; the server decides when the session itself ends.
func setSessionCookie(response http.ResponseWriter, identifier string) {
	setCookie(response, sessionCookieName, identifier, sessionCookiePath, 0)
}

// clearSessionCookie removes the session identifier from the browser.
func clearSessionCookie(response http.ResponseWriter) {
	deleteCookie(response, sessionCookieName, sessionCookiePath)
}

// deleteCookie tells the browser to discard a cookie. The path must be the one it
// was set with.
func deleteCookie(response http.ResponseWriter, name, path string) {
	setCookie(response, name, "", path, -1)
}

// setCookie sets a cookie that scripts cannot read and that is sent only over
// HTTPS. SameSite=Lax withholds it from other sites' form submissions but allows
// the redirect back from Keycloak. A maxAge of 0 means until the browser closes,
// and a negative one deletes the cookie.
func setCookie(response http.ResponseWriter, name, value, path string, maxAge int) {
	http.SetCookie(response, &http.Cookie{
		Name:     name,
		Value:    value,
		Path:     path,
		MaxAge:   maxAge,
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
}
