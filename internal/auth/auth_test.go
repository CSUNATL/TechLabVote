package auth

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"vote.techlab.csun.edu/votingapp/internal/auth/keycloaktest"
	"vote.techlab.csun.edu/votingapp/internal/config"
)

// testSite is the voting service with a browser and a fake Keycloak.
type testSite struct {
	keycloak      *keycloaktest.Keycloak
	authenticator *Authenticator
	server        *httptest.Server
	// browser keeps cookies and does not follow redirects.
	browser *http.Client
	log     *bytes.Buffer
}

// newTestSite starts a site with one protected page, HomePath, which shows the
// session's email address.
func newTestSite(t *testing.T) *testSite {
	t.Helper()
	site := &testSite{keycloak: keycloaktest.Start(t), log: &bytes.Buffer{}}

	// The handler is set after the server starts, since it needs the address.
	routes := http.NewServeMux()
	site.server = httptest.NewTLSServer(routes)
	t.Cleanup(site.server.Close)

	settings := loadOIDCConfig(t, site.keycloak.Server.URL)
	hostname := strings.TrimPrefix(site.server.URL, "https://")
	site.authenticator = New(settings, hostname, slog.New(slog.NewTextHandler(site.log, nil)))
	site.authenticator.keycloak.httpClient = site.keycloak.Server.Client()

	routes.HandleFunc("GET "+LoginPath, site.authenticator.BeginLogin)
	routes.HandleFunc("GET "+CallbackPath, site.authenticator.CompleteLogin)
	routes.Handle("POST /u/logout", http.HandlerFunc(site.authenticator.Logout))
	routes.Handle(HomePath, site.authenticator.RequireSession(http.HandlerFunc(showEmail)))

	site.browser = site.server.Client()
	site.browser.Jar, _ = cookiejar.New(nil)
	site.browser.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return site
}

func showEmail(response http.ResponseWriter, request *http.Request) {
	session, found := SessionFrom(request.Context())
	if !found {
		http.Error(response, "no session", http.StatusInternalServerError)
		return
	}
	response.Header().Set("Test-Email", session.Email)
}

// loadOIDCConfig goes through config.Load, the only way to create a Secret.
func loadOIDCConfig(t *testing.T, issuerURL string) config.OIDCConfig {
	t.Helper()
	path := t.TempDir() + "/.env"
	writeTestFile(t, path, strings.Join([]string{
		"PUBLIC_HOSTNAME=vote.example.edu", "ROOT_ADMIN_EMAIL=root@example.edu", "DATA_DIR=/unused",
		"DATA_ENCRYPTION_KEY=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		"TLS_MODE=files", "TLS_CERT_FILE=/unused", "TLS_KEY_FILE=/unused",
		"OIDC_ISSUER_URL=" + issuerURL, "OIDC_CLIENT_ID=" + keycloaktest.ClientID, "OIDC_CLIENT_SECRET=" + keycloaktest.ClientSecret,
	}, "\n"))
	loaded, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	return loaded.OIDC
}

// send makes a request with the browser and closes the response's body.
func (site *testSite) send(t *testing.T, request *http.Request) *http.Response {
	t.Helper()
	response, err := site.browser.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	return response
}

func (site *testSite) get(t *testing.T, path string) *http.Response {
	t.Helper()
	request, err := http.NewRequest(http.MethodGet, site.server.URL+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	return site.send(t, request)
}

func (site *testSite) postForm(t *testing.T, path string, form url.Values) *http.Response {
	t.Helper()
	request, err := http.NewRequest(http.MethodPost, site.server.URL+path, strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return site.send(t, request)
}

// beginLogin visits the login address and hands the resulting Keycloak address
// to the fake, as following the redirect would.
func (site *testSite) beginLogin(t *testing.T) {
	t.Helper()
	response := site.get(t, LoginPath)
	destination, err := response.Location()
	if err != nil || response.StatusCode != http.StatusSeeOther {
		t.Fatalf("login did not redirect: %s, log: %s", response.Status, site.log)
	}
	site.keycloak.Login = destination.Query()
}

// finishLogin returns to the callback as Keycloak would after a successful login.
func (site *testSite) finishLogin(t *testing.T) *http.Response {
	t.Helper()
	return site.get(t, CallbackPath+"?"+url.Values{
		"code": {keycloaktest.LoginCode}, "state": {site.keycloak.Login.Get("state")},
	}.Encode())
}

// expectLoggedOut checks that the protected page sends the browser to log in.
func (site *testSite) expectLoggedOut(t *testing.T) {
	t.Helper()
	if location := site.get(t, HomePath).Header.Get("Location"); location != LoginPath {
		t.Errorf("protected page did not redirect to login, Location = %q", location)
	}
}

func TestLoginEstablishesSession(t *testing.T) {
	site := newTestSite(t)
	site.expectLoggedOut(t)
	site.beginLogin(t)
	if scope := site.keycloak.Login.Get("scope"); scope != "openid email" {
		t.Errorf("requested scopes %q", scope)
	}

	response := site.finishLogin(t)
	if location := response.Header.Get("Location"); location != HomePath {
		t.Fatalf("login did not lead home: %s, log: %s", response.Status, site.log)
	}
	if address := site.get(t, HomePath).Header.Get("Test-Email"); address != "voter@example.edu" {
		t.Errorf("session email is %q", address)
	}
}

func TestSessionCookieAttributes(t *testing.T) {
	site := newTestSite(t)
	site.beginLogin(t)
	for _, cookie := range site.finishLogin(t).Cookies() {
		if cookie.Name != sessionCookieName {
			continue
		}
		if !cookie.Secure || !cookie.HttpOnly || cookie.SameSite != http.SameSiteLaxMode || cookie.Path != "/u" {
			t.Errorf("unsafe session cookie: %v", cookie)
		}
		return
	}
	t.Error("no session cookie was set")
}

// TestSessionCookieIsNotSentToAnonymousAddresses guards the separation between
// identity and ballots, using a browser's own rules for cookies.
func TestSessionCookieIsNotSentToAnonymousAddresses(t *testing.T) {
	site := newTestSite(t)
	site.beginLogin(t)
	site.finishLogin(t)
	for path, expected := range map[string]int{"/u/issues/1": 1, "/anon/issues/1/ballot": 0, "/public/": 0, "/": 0} {
		address, err := url.Parse(site.server.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		if cookies := site.browser.Jar.Cookies(address); len(cookies) != expected {
			t.Errorf("%s receives %d cookies, expected %d", path, len(cookies), expected)
		}
	}
}

func TestLoginRefusesBadTokens(t *testing.T) {
	alterations := map[string]func(claims map[string]any){
		"wrong nonce":    func(claims map[string]any) { claims["nonce"] = "other" },
		"missing nonce":  func(claims map[string]any) { delete(claims, "nonce") },
		"wrong audience": func(claims map[string]any) { claims["aud"] = "other" },
		"wrong issuer":   func(claims map[string]any) { claims["iss"] = "https://other.example.edu" },
		"expired":        func(claims map[string]any) { claims["exp"] = time.Now().Add(-time.Hour).Unix() },
		"missing email":  func(claims map[string]any) { delete(claims, "email") },
		"old login": func(claims map[string]any) {
			claims["auth_time"] = time.Now().Add(-maximumLoginAge - 2*time.Minute).Unix()
		},
		"no login time":   func(claims map[string]any) { delete(claims, "auth_time") },
		"malformed email": func(claims map[string]any) { claims["email"] = "not an address" },
	}
	for description, alter := range alterations {
		t.Run(description, func(t *testing.T) {
			site := newTestSite(t)
			site.keycloak.AlterClaims = alter
			site.beginLogin(t)
			if response := site.finishLogin(t); response.StatusCode != http.StatusForbidden {
				t.Errorf("status = %s", response.Status)
			}
			site.expectLoggedOut(t)
		})
	}
}

// TestLoginAsksForRecentLogin checks that Keycloak is asked to repeat an old login,
// and that one still within the limit is accepted.
func TestLoginAsksForRecentLogin(t *testing.T) {
	site := newTestSite(t)
	site.keycloak.AlterClaims = func(claims map[string]any) {
		claims["auth_time"] = time.Now().Add(-maximumLoginAge + time.Minute).Unix()
	}
	site.beginLogin(t)
	if limit := site.keycloak.Login.Get("max_age"); limit != "1800" {
		t.Errorf("Keycloak was asked for a maximum age of %q seconds", limit)
	}
	if response := site.finishLogin(t); response.Header.Get("Location") != HomePath {
		t.Errorf("status = %s", response.Status)
	}
}

func TestLoginRefusesForgedSignature(t *testing.T) {
	site := newTestSite(t)
	site.keycloak.SigningKey = keycloaktest.NewKey()
	site.beginLogin(t)
	if response := site.finishLogin(t); response.StatusCode != http.StatusForbidden {
		t.Errorf("status = %s", response.Status)
	}
	site.expectLoggedOut(t)
}

func TestCallbackRefusesUnrelatedRequests(t *testing.T) {
	site := newTestSite(t)
	expectRefused := func(description, query string) {
		if response := site.get(t, CallbackPath+query); response.StatusCode != http.StatusForbidden {
			t.Errorf("%s: status = %s", description, response.Status)
		}
		site.expectLoggedOut(t)
	}

	expectRefused("no login begun", "?code="+keycloaktest.LoginCode+"&state=")
	site.beginLogin(t)
	expectRefused("wrong state", "?code="+keycloaktest.LoginCode+"&state=other")
	// The failed attempt above must have used up the login.
	expectRefused("attempt reused", "?code="+keycloaktest.LoginCode+"&state="+site.keycloak.Login.Get("state"))
	site.beginLogin(t)
	expectRefused("cancelled at Keycloak", "?error=access_denied&state="+site.keycloak.Login.Get("state"))
}

func TestChangesRequireAntiForgeryToken(t *testing.T) {
	site := newTestSite(t)
	if response := site.postForm(t, HomePath, nil); response.StatusCode != http.StatusUnauthorized {
		t.Errorf("without a session: status = %s", response.Status)
	}
	site.beginLogin(t)
	site.finishLogin(t)
	token := site.currentToken(t)

	if response := site.postForm(t, HomePath, nil); response.StatusCode != http.StatusForbidden {
		t.Errorf("without a token: status = %s", response.Status)
	}
	inAddress := HomePath + "?" + AntiForgeryField + "=" + token
	if response := site.postForm(t, inAddress, nil); response.StatusCode != http.StatusForbidden {
		t.Errorf("token in the address: status = %s", response.Status)
	}
	if response := site.postForm(t, HomePath, url.Values{AntiForgeryField: {token}}); response.StatusCode != http.StatusOK {
		t.Errorf("token in the form: status = %s", response.Status)
	}

	request, err := http.NewRequest(http.MethodDelete, site.server.URL+HomePath, nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set(antiForgeryHeader, token)
	if response := site.send(t, request); response.StatusCode != http.StatusOK {
		t.Errorf("token in the header: status = %s", response.Status)
	}
}

// currentToken returns the anti-forgery token of the only session.
func (site *testSite) currentToken(t *testing.T) string {
	t.Helper()
	for _, tracked := range site.authenticator.sessions.sessions {
		return tracked.AntiForgeryToken
	}
	t.Fatal("there is no session")
	return ""
}

func TestLogoutEndsSession(t *testing.T) {
	site := newTestSite(t)
	site.beginLogin(t)
	site.finishLogin(t)
	response := site.postForm(t, "/u/logout", url.Values{AntiForgeryField: {site.currentToken(t)}})
	site.expectLoggedOut(t)

	destination, err := url.Parse(strings.TrimPrefix(response.Header.Get("Refresh"), "0; url="))
	if err != nil {
		t.Fatal(err)
	}
	if address := "https://" + destination.Host + destination.Path; address != site.keycloak.Server.URL+"/logout" {
		t.Errorf("logout led to %s, not to Keycloak", address)
	}
	if destination.Query().Get("id_token_hint") == "" {
		t.Error("Keycloak was not told which login to end")
	}
	if address := destination.Query().Get("post_logout_redirect_uri"); address != site.server.URL+AfterLogoutPath {
		t.Errorf("Keycloak would return the browser to %q", address)
	}
	if state := destination.Query().Get("state"); state != AfterLogoutState {
		t.Errorf("Keycloak would return the state %q", state)
	}
	if remaining := len(site.authenticator.sessions.sessions); remaining != 0 {
		t.Errorf("%d sessions remain on the server", remaining)
	}
}

// TestLogoutWithExpiredSessionStillLeadsToKeycloak checks that a login at Keycloak
// that outlives the session here can still be ended.
func TestLogoutWithExpiredSessionStillLeadsToKeycloak(t *testing.T) {
	site := newTestSite(t)
	site.beginLogin(t)
	site.finishLogin(t)
	token := site.currentToken(t)
	site.authenticator.sessions.now = func() time.Time { return time.Now().Add(sessionIdleLimit) }

	response := site.postForm(t, "/u/logout", url.Values{AntiForgeryField: {token}})
	destination, err := url.Parse(strings.TrimPrefix(response.Header.Get("Refresh"), "0; url="))
	if err != nil {
		t.Fatal(err)
	}
	if address := "https://" + destination.Host + destination.Path; address != site.keycloak.Server.URL+"/logout" {
		t.Errorf("logout led to %s, not to Keycloak", address)
	}
	query := destination.Query()
	if query.Has("id_token_hint") || query.Get("client_id") != keycloaktest.ClientID {
		t.Errorf("Keycloak was sent %v", query)
	}
	site.expectLoggedOut(t)
}

// TestLogoutOfLiveSessionRequiresToken checks that another site cannot log a
// person out.
func TestLogoutOfLiveSessionRequiresToken(t *testing.T) {
	site := newTestSite(t)
	site.beginLogin(t)
	site.finishLogin(t)
	if response := site.postForm(t, "/u/logout", nil); response.StatusCode != http.StatusForbidden {
		t.Errorf("status = %s", response.Status)
	}
	if remaining := len(site.authenticator.sessions.sessions); remaining != 1 {
		t.Errorf("%d sessions on the server", remaining)
	}
}

// TestLogoutEndsSessionWithoutKeycloak checks that an outage at Keycloak cannot
// keep a session alive here.
func TestLogoutEndsSessionWithoutKeycloak(t *testing.T) {
	site := newTestSite(t)
	site.beginLogin(t)
	site.finishLogin(t)
	site.authenticator.keycloak.provider = nil
	site.authenticator.keycloak.httpClient = &http.Client{}

	response := site.postForm(t, "/u/logout", url.Values{AntiForgeryField: {site.currentToken(t)}})
	if response.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("status = %s", response.Status)
	}
	site.expectLoggedOut(t)
}

func TestLoginRecoversWhenKeycloakReturns(t *testing.T) {
	site := newTestSite(t)
	working := site.authenticator.keycloak.httpClient
	// A client that does not trust the fake's certificate cannot reach it.
	site.authenticator.keycloak.httpClient = &http.Client{}
	if response := site.get(t, LoginPath); response.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("status = %s", response.Status)
	}
	site.authenticator.keycloak.httpClient = working
	site.beginLogin(t)
}

// TestLogNeverNamesPeople checks both successful and failed logins.
func TestLogNeverNamesPeople(t *testing.T) {
	site := newTestSite(t)
	site.beginLogin(t)
	site.finishLogin(t)
	site.keycloak.AlterClaims = func(claims map[string]any) { claims["nonce"] = "other" }
	site.beginLogin(t)
	site.finishLogin(t)

	log := strings.ToLower(site.log.String())
	if log == "" {
		t.Error("the failed login was not logged")
	}
	for _, private := range []string{"voter@", "127.0.0.1", keycloaktest.ClientSecret} {
		if strings.Contains(log, private) {
			t.Errorf("log contains %q: %s", private, log)
		}
	}
}
