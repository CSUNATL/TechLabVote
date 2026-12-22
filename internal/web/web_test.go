package web

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"testing"

	"vote.techlab.csun.edu/votingapp/internal/audit"
	"vote.techlab.csun.edu/votingapp/internal/auth"
	"vote.techlab.csun.edu/votingapp/internal/auth/keycloaktest"
	"vote.techlab.csun.edu/votingapp/internal/ballot"
	"vote.techlab.csun.edu/votingapp/internal/config"
	"vote.techlab.csun.edu/votingapp/internal/credential"
	"vote.techlab.csun.edu/votingapp/internal/issue"
	"vote.techlab.csun.edu/votingapp/internal/roles"
	"vote.techlab.csun.edu/votingapp/internal/store"
	"vote.techlab.csun.edu/votingapp/internal/version"
	"vote.techlab.csun.edu/votingapp/internal/voting"
)

const (
	root     = "root@example.edu"
	alice    = "alice@example.edu"
	bob      = "bob@example.edu"
	stranger = "stranger@example.edu"
	// otherAdmin exists only on sites whose root is not an administrator.
	otherAdmin = "admin@example.edu"
)

// testSigningKey returns one small key for all issues, as generating keys is slow.
var testSigningKey = sync.OnceValues(func() (*rsa.PrivateKey, error) { return rsa.GenerateKey(rand.Reader, 2048) })

// TestMain lets the login code accept the fake Keycloak's certificate.
func TestMain(m *testing.M) {
	http.DefaultTransport.(*http.Transport).TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	os.Exit(m.Run())
}

// testSite is the complete site, running against a fake Keycloak.
type testSite struct {
	server   *httptest.Server
	keycloak *keycloaktest.Keycloak
	parts    Parts
	log      *bytes.Buffer
	store    *store.Store
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// newTestSite starts a site whose users are root, alice, and bob.
func newTestSite(t *testing.T) *testSite {
	t.Helper()
	return newTestSiteWithRoot(t, roles.RootRoleAdmin)
}

// newTestSiteWithRoot starts the same site with the given rights for root. Unless
// root is an administrator, otherAdmin is one.
func newTestSiteWithRoot(t *testing.T, rootRole roles.RootRole) *testSite {
	t.Helper()
	site := &testSite{keycloak: keycloaktest.Start(t), log: &bytes.Buffer{}}
	logger := slog.New(slog.NewTextHandler(site.log, nil))

	directoryPath := t.TempDir()
	must(t, os.Chmod(directoryPath, 0o700))
	dataStore, err := store.Open(directoryPath, bytes.Repeat([]byte{1}, 32))
	must(t, err)
	t.Cleanup(func() { dataStore.Close() })
	site.store = dataStore
	auditLog, err := audit.Open(dataStore)
	must(t, err)
	var issues *issue.Registry
	activeMembership := func(emailAddress string) roles.Membership { return issues.ActiveMembership(emailAddress) }
	addTestUsers(t, dataStore, auditLog, rootRole)
	directory, err := roles.OpenDirectory(dataStore, auditLog, root, rootRole, activeMembership)
	must(t, err)
	credentials := credential.NewIssuer(dataStore, testSigningKey)
	ballots := ballot.NewBox(dataStore)
	issues, err = issue.OpenRegistry(dataStore, auditLog, directory, voting.Data{Credentials: credentials, Ballots: ballots})
	must(t, err)

	// The site needs its own address, which is known once the server has started.
	var handler http.Handler
	site.server = httptest.NewTLSServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		handler.ServeHTTP(response, request)
	}))
	t.Cleanup(site.server.Close)
	hostname := strings.TrimPrefix(site.server.URL, "https://")
	site.parts = Parts{
		PublicHostname: hostname, RootAdministrator: root, Directory: directory, Issues: issues, AuditLog: auditLog,
		Credentials: credentials, Ballots: ballots,
		Login: auth.New(loginSettings(t, site.keycloak.Server.URL), hostname, logger), Logger: logger,
	}
	handler, err = New(site.parts)
	must(t, err)
	return site
}

// addTestUsers stores the site users before the site starts, as root may lack the
// right to add them afterwards.
func addTestUsers(t *testing.T, dataStore *store.Store, auditLog *audit.Log, rootRole roles.RootRole) {
	t.Helper()
	noMembership := func(string) roles.Membership { return roles.Membership{} }
	directory, err := roles.OpenDirectory(dataStore, auditLog, root, roles.RootRoleAdmin, noMembership)
	must(t, err)
	_, err = directory.AddUsers(root, []string{alice, bob})
	must(t, err)
	if rootRole != roles.RootRoleAdmin {
		_, err = directory.AddUsers(root, []string{otherAdmin})
		must(t, err)
		must(t, directory.PromoteAdministrator(root, otherAdmin))
	}
}

// loginSettings goes through config.Load, the only way to create a Secret.
func loginSettings(t *testing.T, issuerURL string) config.OIDCConfig {
	t.Helper()
	path := t.TempDir() + "/.env"
	must(t, os.WriteFile(path, []byte(strings.Join([]string{
		"PUBLIC_HOSTNAME=vote.example.edu", "ROOT_ADMIN_EMAIL=" + root, "DATA_DIR=/unused",
		"DATA_ENCRYPTION_KEY=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		"TLS_MODE=files", "TLS_CERT_FILE=/unused", "TLS_KEY_FILE=/unused", "OIDC_ISSUER_URL=" + issuerURL,
		"OIDC_CLIENT_ID=" + keycloaktest.ClientID, "OIDC_CLIENT_SECRET=" + keycloaktest.ClientSecret,
	}, "\n")), 0o600))
	loaded, err := config.Load(path)
	must(t, err)
	return loaded.OIDC
}

// browser is one person's browser. It does not follow redirects.
type browser struct {
	t    *testing.T
	site *testSite
	http *http.Client
}

// newBrowser returns a browser that is not logged in.
func (site *testSite) newBrowser(t *testing.T) *browser {
	jar, _ := cookiejar.New(nil)
	return &browser{t, site, &http.Client{
		Transport:     site.server.Client().Transport,
		Jar:           jar,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

// logIn returns a browser in which a person has completed the login.
func (site *testSite) logIn(t *testing.T, emailAddress string) *browser {
	t.Helper()
	person := site.newBrowser(t)
	toKeycloak := person.get(auth.LoginPath)
	address, err := url.Parse(toKeycloak.location)
	must(t, err)
	site.keycloak.Login = address.Query()
	site.keycloak.AlterClaims = func(claims map[string]any) { claims["email"] = emailAddress }
	back := person.get(auth.CallbackPath + "?code=" + keycloaktest.LoginCode + "&state=" + address.Query().Get("state"))
	if back.location != auth.HomePath {
		t.Fatalf("login failed: %d %s, log: %s", back.status, back.body, site.log)
	}
	return person
}

// result is a received response.
type result struct {
	status   int
	location string
	body     string
	header   http.Header
}

func (browser *browser) send(request *http.Request) result {
	browser.t.Helper()
	response, err := browser.http.Do(request)
	must(browser.t, err)
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	must(browser.t, err)
	return result{response.StatusCode, response.Header.Get("Location"), string(body), response.Header}
}

func (browser *browser) get(path string) result {
	browser.t.Helper()
	request, err := http.NewRequest(http.MethodGet, browser.site.server.URL+path, nil)
	must(browser.t, err)
	return browser.send(request)
}

var tokenPattern = regexp.MustCompile(`name="anti_forgery_token" value="([^"]+)"`)

// post submits a form with the token found on a page, as a person would. The
// results page is used because every site user can see it.
func (browser *browser) post(path string, form url.Values) result {
	browser.t.Helper()
	match := tokenPattern.FindStringSubmatch(browser.get(memberResultsPath).body)
	if match == nil {
		browser.t.Fatal("the results page has no anti-forgery token")
	}
	values := url.Values{auth.AntiForgeryField: {match[1]}}
	for name, value := range form {
		values[name] = value
	}
	request, err := http.NewRequest(http.MethodPost, browser.site.server.URL+path, strings.NewReader(values.Encode()))
	must(browser.t, err)
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return browser.send(request)
}

// mustPost submits a form and checks that it was accepted.
func (browser *browser) mustPost(path string, form url.Values) result {
	browser.t.Helper()
	response := browser.post(path, form)
	if response.status != http.StatusSeeOther {
		browser.t.Fatalf("%s: status %d: %s", path, response.status, response.body)
	}
	return response
}

func expectContains(t *testing.T, page result, wanted ...string) {
	t.Helper()
	for _, text := range wanted {
		if !strings.Contains(page.body, text) {
			t.Errorf("page (status %d) lacks %q: %s", page.status, text, page.body)
		}
	}
}

func expectLacks(t *testing.T, page result, unwanted ...string) {
	t.Helper()
	for _, text := range unwanted {
		if strings.Contains(page.body, text) {
			t.Errorf("page contains %q", text)
		}
	}
}

// createIssue creates an issue as root, managed by alice, with bob as voter.
func (site *testSite) createIssue(t *testing.T, rootBrowser *browser) {
	t.Helper()
	created := rootBrowser.mustPost("/u/issues", url.Values{"text": {"Shall we paint it?"}, "options": {"Yes\r\n\r\nNo\r\n"}})
	if created.location != "/u/issues/1" {
		t.Fatalf("creation led to %q", created.location)
	}
	rootBrowser.mustPost("/u/issues/1/managers/promote", url.Values{"email": {alice}})
	rootBrowser.mustPost("/u/issues/1/voters/add", url.Values{"emails": {bob}})
}

// TestBareAddressLeadsToLogin follows the redirects of someone not logged in.
func TestBareAddressLeadsToLogin(t *testing.T) {
	site := newTestSite(t)
	person := site.newBrowser(t)
	if first := person.get("/"); first.location != auth.HomePath {
		t.Fatalf("/ led to %q", first.location)
	}
	if second := person.get(auth.HomePath); second.location != auth.LoginPath {
		t.Errorf("home led to %q", second.location)
	}
	if third := person.get(auth.LoginPath); !strings.HasPrefix(third.location, site.keycloak.Server.URL) {
		t.Errorf("login led to %q", third.location)
	}
}

// TestReturnFromLogoutDoesNotLogInAgain uses the address to which Keycloak returns.
func TestReturnFromLogoutDoesNotLogInAgain(t *testing.T) {
	site := newTestSite(t)
	person := site.newBrowser(t)
	if back := person.get("/?state=" + auth.AfterLogoutState); back.location != auth.LoggedOutPath {
		t.Fatalf("led to %q", back.location)
	}
	expectContains(t, person.get(auth.LoggedOutPath), "You are logged out", auth.LoginPath)
}

// TestPublicResults follows one issue through its states as seen without a login.
func TestPublicResults(t *testing.T) {
	site := newTestSite(t)
	admin := site.logIn(t, root)
	site.createIssue(t, admin)
	public := site.newBrowser(t)
	expectShown := func(moment string, expected bool) {
		t.Helper()
		page := public.get("/results")
		if page.status != http.StatusOK || strings.Contains(page.body, "paint") != expected {
			t.Errorf("%s: status %d, issue shown must be %t", moment, page.status, expected)
		}
		expectLacks(t, page, root, alice, bob)
	}

	expectShown("draft", false)
	admin.mustPost("/u/issues/1/open", nil)
	admin.mustPost("/u/issues/1/make-public", nil)
	expectShown("open and public", false)
	admin.mustPost("/u/issues/1/close", nil)
	expectShown("closed and public", false)
	admin.mustPost("/u/issues/1/reopen", nil)
	expectShown("reopened", false)
	admin.mustPost("/u/issues/1/close", nil)
	admin.mustPost("/u/issues/1/reveal", nil)
	expectShown("revealed and public", true)
	admin.mustPost("/u/issues/1/make-private", nil)
	expectShown("revealed and private", false)
	admin.mustPost("/u/issues/1/make-public", nil)
	admin.mustPost("/u/issues/1/archive", nil)
	expectShown("archived and public", true)
}

// TestIntegrityPageIsLinkedFromEveryLandingPage covers each page a person can
// arrive on. Someone logged in must still appear so on the page itself.
func TestIntegrityPageIsLinkedFromEveryLandingPage(t *testing.T) {
	site := newTestSite(t)
	admin := site.logIn(t, root)
	site.createIssue(t, admin)
	voter := site.logIn(t, bob)

	memberLink := `href="/u/integrity">Site Integrity<`
	expectContains(t, voter.get("/u/"), "no issue open for you", memberLink)
	admin.mustPost("/u/issues/1/open", nil)
	expectContains(t, voter.get("/u/"), "Submit vote", memberLink)
	expectContains(t, admin.get(adminPath), memberLink)
	backLink := `<a href="/u/">Back to vote</a>`
	expectContains(t, voter.get(memberIntegrityPath), "Why your vote is anonymous", "Log out", backLink)
	expectContains(t, voter.get(memberResultsPath), backLink)

	public := site.newBrowser(t)
	publicLink := `href="/integrity">Site Integrity<`
	expectContains(t, public.get(publicResultsPath), publicLink, backLink)
	expectContains(t, public.get(auth.LoggedOutPath), publicLink)
	expectContains(t, public.get(publicIntegrityPath), "Why your vote is anonymous", "Administrator actions are logged",
		`href="`+version.Current().SourceURL()+`">Review version `,
		`href="`+version.Current().FileURL("ARCHITECTURE.md")+`#2-threat-model"`)
}

func TestResponsesCarrySecurityHeaders(t *testing.T) {
	site := newTestSite(t)
	page := site.newBrowser(t).get("/results")
	for _, name := range []string{"Content-Security-Policy", "Strict-Transport-Security", "Referrer-Policy", "X-Content-Type-Options",
		"Cross-Origin-Opener-Policy", "Cross-Origin-Resource-Policy", "Permissions-Policy"} {
		if page.header.Get(name) == "" {
			t.Errorf("header %s is missing", name)
		}
	}
	if style := site.newBrowser(t).get("/static/style.css"); style.status != http.StatusOK {
		t.Errorf("style sheet: status %d", style.status)
	}
}

func TestPagesRequireLogin(t *testing.T) {
	site := newTestSite(t)
	for _, path := range []string{"/u/", "/u/admin", "/u/results", "/u/integrity", "/u/users", "/u/audit", "/u/issues/1", "/u/issues/1/audit", "/u/nonexistent"} {
		if page := site.newBrowser(t).get(path); page.location != auth.LoginPath {
			t.Errorf("%s: status %d, location %q", path, page.status, page.location)
		}
	}
}

// TestStrangerLearnsNothing covers someone who can log in but is not a site user.
func TestStrangerLearnsNothing(t *testing.T) {
	site := newTestSite(t)
	site.createIssue(t, site.logIn(t, root))
	outsider := site.logIn(t, stranger)
	var pages []result
	for _, path := range []string{"/u/", "/u/admin", "/u/results", "/u/users", "/u/audit", "/u/issues/1", "/u/issues/2"} {
		pages = append(pages, outsider.get(path))
	}
	for _, page := range pages {
		if page.status != http.StatusForbidden || page.body != pages[0].body {
			t.Errorf("status %d; pages must be identical refusals", page.status)
		}
		expectLacks(t, page, "paint", alice, bob)
	}
	expectContains(t, pages[0], "Log out")
}

func TestAdministratorManagesUsers(t *testing.T) {
	site := newTestSite(t)
	admin := site.logIn(t, root)
	admin.mustPost("/u/users/add", url.Values{"emails": {"Carol@example.edu, dave@example.edu"}})
	admin.mustPost("/u/users/promote", url.Values{"email": {"carol@example.edu"}})
	admin.mustPost("/u/users/remove", url.Values{"email": {"dave@example.edu"}})
	page := admin.get("/u/users")
	expectContains(t, page, "carol@example.edu", "Demote", "Root administrator")
	expectLacks(t, page, "dave@example.edu")

	refused := admin.post("/u/users/add", url.Values{"emails": {"erin@example.edu nonsense"}})
	if refused.status != http.StatusBadRequest {
		t.Errorf("invalid list: status %d", refused.status)
	}
	expectContains(t, refused, "nonsense")
	expectContains(t, admin.get("/u/audit"), "users.add", "admin.promote", "users.remove")

	// Giving up one's own right must not end on a refusal page.
	carol := site.logIn(t, "carol@example.edu")
	if done := carol.mustPost("/u/users/demote", url.Values{"email": {"carol@example.edu"}}); done.location != auth.HomePath {
		t.Errorf("after demoting oneself: %q", done.location)
	}
}

func TestIssueLifeThroughPages(t *testing.T) {
	site := newTestSite(t)
	admin := site.logIn(t, root)
	site.createIssue(t, admin)
	expectLacks(t, admin.get(adminPath), "Create draft")

	manager := site.logIn(t, alice)
	manager.mustPost("/u/issues/1/edit", url.Values{"text": {"Shall we paint it <b>red</b>?"}, "options": {"Yes\nNo\nLater"}})
	expectContains(t, manager.get("/u/issues/1"), "&lt;b&gt;red&lt;/b&gt;", "Later", bob, "Open voting")
	for _, step := range []string{"open", "make-public", "close", "reopen", "close", "reveal", "archive"} {
		manager.mustPost("/u/issues/1/"+step, nil)
	}
	archived := manager.get("/u/issues/1")
	expectContains(t, archived, "archived", "public results")
	expectLacks(t, archived, "Reopen voting", "Make manager", "Add voters")
	expectContains(t, manager.get("/u/issues/1/audit"), "issue.archive", "results.reveal", "results.make-public")
	expectContains(t, admin.get(adminPath), "Create draft", "Past issues", "/u/issues/1")

	// Only administrators may delete an archived issue.
	expectLacks(t, archived, "Delete issue")
	expectContains(t, admin.get("/u/issues/1"), "Delete issue")
	if refused := manager.post("/u/issues/1/delete", nil); refused.status != http.StatusForbidden {
		t.Errorf("a manager deleted the issue: status %d", refused.status)
	}
	admin.mustPost("/u/issues/1/delete", nil)
	expectLacks(t, admin.get(adminPath), "Past issues")
	expectLacks(t, site.newBrowser(t).get(publicResultsPath), "paint")
	if gone := admin.get("/u/issues/1"); gone.status != http.StatusForbidden {
		t.Errorf("deleted issue: status %d", gone.status)
	}
	expectContains(t, admin.get("/u/audit"), "issue.delete")
}

func TestManagerDemotingThemselvesReturnsHome(t *testing.T) {
	site := newTestSite(t)
	site.createIssue(t, site.logIn(t, root))
	manager := site.logIn(t, alice)
	if done := manager.mustPost("/u/issues/1/managers/demote", url.Values{"email": {alice}}); done.location != auth.HomePath {
		t.Errorf("led to %q", done.location)
	}
}

// TestLoginLeadsToVoting covers where /u/ leads each kind of person, before and
// while voting is open.
func TestLoginLeadsToVoting(t *testing.T) {
	site := newTestSite(t)
	admin := site.logIn(t, root)
	site.createIssue(t, admin)
	voter, manager := site.logIn(t, bob), site.logIn(t, alice)

	// A draft: nobody votes yet.
	expectContains(t, voter.get("/u/"), "no issue open for you", "/u/results")
	expectLacks(t, voter.get("/u/"), "paint", ">Admin<", ">Manage<")
	expectContains(t, manager.get("/u/"), "no issue open for you", `href="/u/issues/1">Manage<`)
	if home := admin.get("/u/"); home.location != adminPath {
		t.Errorf("administrator led to %q", home.location)
	}
	expectContains(t, admin.get(adminPath), ">Admin<", "Manage issue 1", "/u/users", "/u/audit")

	admin.mustPost("/u/issues/1/open", nil)
	ballot := voter.get("/u/")
	expectContains(t, ballot, "<h2>Vote:</h2>", "paint", "Submit vote", `id="key-section" hidden`, "/static/voting/page.js")
	expectLacks(t, ballot, "<h1>")
	expectLacks(t, ballot, alice, "Close voting", "/audit", ">Manage<", ">Admin<")
	expectContains(t, manager.get("/u/"), "no issue open for you")
	if home := admin.get("/u/"); home.location != adminPath {
		t.Errorf("administrator who is not a voter led to %q", home.location)
	}

	// An administrator who is a voter votes like anyone else.
	admin.mustPost("/u/users/add", url.Values{"emails": {"carol@example.edu"}})
	admin.mustPost("/u/users/promote", url.Values{"email": {"carol@example.edu"}})
	admin.mustPost("/u/issues/1/voters/add", url.Values{"emails": {"carol@example.edu"}})
	adminVoter := site.logIn(t, "carol@example.edu").get("/u/")
	expectContains(t, adminVoter, "Submit vote", ">Admin<")
	expectLacks(t, adminVoter, "Close voting", bob)
}

// TestRootSeesTheSiteInTheConfiguredRole checks what a limited root administrator
// sees on an issue that lists them as both voter and manager.
func TestRootSeesTheSiteInTheConfiguredRole(t *testing.T) {
	for _, role := range []roles.RootRole{roles.RootRoleManager, roles.RootRoleUser} {
		site := newTestSiteWithRoot(t, role)
		admin := site.logIn(t, otherAdmin)
		site.createIssue(t, admin)
		admin.mustPost("/u/issues/1/managers/promote", url.Values{"email": {root}})
		admin.mustPost("/u/issues/1/voters/add", url.Values{"emails": {root}})
		admin.mustPost("/u/issues/1/open", nil)

		person := site.logIn(t, root)
		home := person.get("/u/")
		expectContains(t, home, "Submit vote")
		expectLacks(t, home, ">Admin<")
		for _, path := range []string{adminPath, "/u/users", "/u/audit"} {
			if status := person.get(path).status; status != http.StatusForbidden {
				t.Errorf("%s: %s: status %d", role, path, status)
			}
		}
		if refused := person.post("/u/issues", url.Values{"text": {"Mine?"}}); refused.status != http.StatusForbidden {
			t.Errorf("%s: creating an issue: status %d", role, refused.status)
		}

		managed := person.get("/u/issues/1")
		closed := person.post("/u/issues/1/close", nil)
		if role == roles.RootRoleManager {
			expectContains(t, home, ">Manage<")
			expectContains(t, managed, "Close voting")
			if closed.status != http.StatusSeeOther {
				t.Errorf("closing as a manager: status %d", closed.status)
			}
		} else {
			expectLacks(t, home, ">Manage<")
			if managed.status != http.StatusForbidden || closed.status != http.StatusForbidden {
				t.Errorf("as a user: managing %d, closing %d", managed.status, closed.status)
			}
		}
	}
}

func TestVoterCannotManage(t *testing.T) {
	site := newTestSite(t)
	admin := site.logIn(t, root)
	site.createIssue(t, admin)
	admin.mustPost("/u/issues/1/open", nil)
	voter := site.logIn(t, bob)
	for _, path := range []string{"/u/admin", "/u/users", "/u/audit", "/u/issues/1", "/u/issues/1/audit"} {
		if status := voter.get(path).status; status != http.StatusForbidden {
			t.Errorf("%s: status %d", path, status)
		}
	}
	if refused := voter.post("/u/issues/1/close", nil); refused.status != http.StatusForbidden {
		t.Errorf("a voter closed the issue: status %d", refused.status)
	}
}

func TestResultsShowWhatEachMaySee(t *testing.T) {
	site := newTestSite(t)
	admin := site.logIn(t, root)
	site.createIssue(t, admin)
	admin.mustPost("/u/issues/1/open", nil)
	admin.mustPost("/u/issues/1/voters/add", url.Values{"emails": {alice}})
	admin.mustPost("/u/issues/1/close", nil)
	admin.mustPost("/u/users/add", url.Values{"emails": {"dave@example.edu"}})

	// Closing alone shows nobody anything, not even administrators.
	expectContains(t, admin.get("/u/issues/1"), "Reveal results", "Reopen voting")
	for _, page := range []result{admin.get("/u/issues/1"), admin.get(memberResultsPath), site.logIn(t, bob).get(memberResultsPath)} {
		expectLacks(t, page, "Votes counted", "<th>Votes</th>")
	}
	admin.mustPost("/u/issues/1/reveal", nil)
	expectLacks(t, admin.get("/u/issues/1"), "Reopen voting")
	numbers := "Votes counted: 0. Eligible voters: 2. Voters added after voting opened: 1."
	expectContains(t, admin.get("/u/issues/1"), numbers)
	expectContains(t, admin.get(memberResultsPath), numbers)
	outsider := site.logIn(t, "dave@example.edu")

	private := "visible only to this issue"
	expectContains(t, site.logIn(t, bob).get(memberResultsPath), "paint", private)
	expectContains(t, admin.get(memberResultsPath), "paint", private)
	expectLacks(t, outsider.get(memberResultsPath), "paint")
	expectLacks(t, site.newBrowser(t).get(publicResultsPath), "paint")

	admin.mustPost("/u/issues/1/make-public", nil)
	expectContains(t, outsider.get(memberResultsPath), "paint")
	expectLacks(t, outsider.get(memberResultsPath), private)
	expectContains(t, site.newBrowser(t).get(publicResultsPath), "paint", `href="/results">Results<`)
}

func TestLogoutThroughPage(t *testing.T) {
	site := newTestSite(t)
	person := site.logIn(t, alice)
	if left := person.post("/u/logout", nil); !strings.Contains(left.header.Get("Refresh"), site.keycloak.Server.URL+"/logout") {
		t.Errorf("logout did not lead to Keycloak: %v", left.header)
	}
	if page := person.get("/u/"); page.location != auth.LoginPath {
		t.Error("still logged in")
	}
}

func TestOversizedFormIsRefused(t *testing.T) {
	site := newTestSite(t)
	admin := site.logIn(t, root)
	large := url.Values{"emails": {strings.Repeat("x", maximumRequestBytes)}}
	if response := admin.post("/u/users/add", large); response.status < 400 {
		t.Errorf("status %d", response.status)
	}
}

func TestPanicIsLoggedWithoutAddress(t *testing.T) {
	var log bytes.Buffer
	site := &site{logger: slog.New(slog.NewTextHandler(&log, nil))}
	failing := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic("test failure") })
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	response := httptest.NewRecorder()
	site.recoverFromPanic(failing).ServeHTTP(response, request)
	if response.Code != http.StatusInternalServerError || !strings.Contains(log.String(), "test failure") {
		t.Errorf("status %d, log %s", response.Code, &log)
	}
	if strings.Contains(log.String(), request.RemoteAddr) {
		t.Error("the log contains the client's address")
	}
}

// TestEveryPageShowsVersion includes refusals and errors, whichever package they
// come from.
func TestEveryPageShowsVersion(t *testing.T) {
	site := newTestSite(t)
	admin := site.logIn(t, root)
	site.createIssue(t, admin)
	pages := map[string]result{
		"logged out":      site.newBrowser(t).get(auth.LoggedOutPath),
		"results":         site.newBrowser(t).get("/results"),
		"integrity":       site.newBrowser(t).get(publicIntegrityPath),
		"not found":       site.newBrowser(t).get("/nonexistent"),
		"refused login":   site.newBrowser(t).get(auth.CallbackPath),
		"admin":           admin.get(adminPath),
		"member results":  admin.get(memberResultsPath),
		"nothing open":    site.logIn(t, bob).get("/u/"),
		"users":           admin.get("/u/users"),
		"audit":           admin.get("/u/audit"),
		"issue":           admin.get("/u/issues/1"),
		"member 404":      admin.get("/u/nonexistent"),
		"refused change":  admin.post("/u/issues/1/close", nil),
		"stranger's page": site.logIn(t, stranger).get("/u/"),
	}
	for name, page := range pages {
		if !strings.Contains(page.body, `class="version"`) || !strings.Contains(page.body, "https://github.com/CSUNATL/TechLabVote") {
			t.Errorf("%s (status %d) does not show the version: %s", name, page.status, page.body)
		}
	}
}

// TestVotersSeeOptionsInRandomOrder has a negligible chance (below one in a
// million) of failing by accident.
func TestVotersSeeOptionsInRandomOrder(t *testing.T) {
	original := []string{"A", "B", "C"}
	seenFirst := make(map[string]bool)
	for range 50 {
		reordered := shuffled(original)
		seenFirst[reordered[0].Text] = true
		if len(reordered) != len(original) {
			t.Fatalf("options were lost or repeated: %v", reordered)
		}
		for _, option := range reordered {
			if original[option.Position-1] != option.Text {
				t.Fatalf("option %q has position %d", option.Text, option.Position)
			}
		}
	}
	if len(seenFirst) != len(original) {
		t.Errorf("only %v were ever listed first", seenFirst)
	}

	site := newTestSite(t)
	admin := site.logIn(t, root)
	site.createIssue(t, admin)
	admin.mustPost("/u/issues/1/open", nil)
	expectContains(t, site.logIn(t, bob).get("/u/"), "Submit vote", `value="1" required> Yes`, `value="2" required> No`)
	expectContains(t, admin.get("/u/issues/1"), "<ol><li>Yes</li><li>No</li></ol>")
}
