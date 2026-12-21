package web

import (
	"compress/gzip"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"vote.techlab.csun.edu/votingapp/internal/auth"
)

// scriptVoter is what web/tests/voting.mjs needs to act as a logged-in voter.
type scriptVoter struct {
	Email  string `json:"email"`
	Cookie string `json:"cookie"`
	Token  string `json:"token"`
}

// asScriptVoter returns the session of a logged-in browser.
func (browser *browser) asScriptVoter(emailAddress string) scriptVoter {
	browser.t.Helper()
	address, err := url.Parse(browser.site.server.URL + auth.HomePath)
	must(browser.t, err)
	cookie := browser.http.Jar.Cookies(address)[0]
	token := tokenPattern.FindStringSubmatch(browser.get(memberResultsPath).body)[1]
	return scriptVoter{emailAddress, cookie.Name + "=" + cookie.Value, token}
}

// TestBrowserCode runs the page's own voting code against the site and then checks
// what was counted and what the records show.
func TestBrowserCode(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("the page's voting code was NOT tested: Node.js is not installed")
	}
	library := filepath.Join(t.TempDir(), "blind.wasm")
	build := exec.Command("go", "build", "-o", library, "../../cmd/blindwasm")
	build.Env = append(os.Environ(), "GOOS=js", "GOARCH=wasm")
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, output)
	}
	goRoot, err := exec.Command("go", "env", "GOROOT").Output()
	must(t, err)

	site := newTestSite(t)
	admin := site.logIn(t, root)
	site.createIssue(t, admin)
	admin.mustPost("/u/issues/1/voters/add", url.Values{"emails": {alice}})
	admin.mustPost("/u/issues/1/open", nil)
	voters, err := json.Marshal([]scriptVoter{
		site.logIn(t, bob).asScriptVoter(bob), site.logIn(t, alice).asScriptVoter(alice),
	})
	must(t, err)

	script := exec.Command(node, "../../web/tests/voting.mjs")
	script.Env = append(os.Environ(), "SITE="+site.server.URL, "VOTERS="+string(voters), "BLIND_WASM="+library,
		"WASM_EXEC="+filepath.Join(strings.TrimSpace(string(goRoot)), "lib/wasm/wasm_exec.js"),
		"NODE_TLS_REJECT_UNAUTHORIZED=0", "NODE_NO_WARNINGS=1")
	if output, err := script.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, output)
	}

	site.expectRecordsShareNothing(t)

	// No tally may be visible before closing.
	expectLacks(t, admin.get("/u/issues/1"), "<h2>Results</h2>", "<td>Yes</td>")
	admin.mustPost("/u/issues/1/close", nil)
	expectLacks(t, admin.get("/u/issues/1"), "<td>Yes</td>")
	admin.mustPost("/u/issues/1/reopen", nil)
	expectLacks(t, admin.get("/u/issues/1"), "<td>Yes</td>")
	admin.mustPost("/u/issues/1/close", nil)
	admin.mustPost("/u/issues/1/reveal", nil)
	expected := []string{"<td>Yes</td><td>1</td>", "<td>No</td><td>1</td>", "Votes counted: 2. Eligible voters: 2."}
	expectContains(t, admin.get("/u/issues/1"), expected...)
	expectContains(t, site.logIn(t, bob).get(memberResultsPath), expected...)
	expectLacks(t, site.newBrowser(t).get("/results"), "paint")
	admin.mustPost("/u/issues/1/make-public", nil)
	expectContains(t, site.newBrowser(t).get("/results"), expected...)
	admin.mustPost("/u/issues/1/archive", nil)
	expectContains(t, site.newBrowser(t).get("/results"), expected...)

	expectLacks(t, admin.get("/u/audit"), "ballot", "credential")
	for _, unwanted := range []string{"@", "ballot", "127.0.0.1"} {
		if strings.Contains(site.log.String(), unwanted) {
			t.Errorf("the log contains %q: %s", unwanted, site.log)
		}
	}
}

// expectRecordsShareNothing checks the central promise of anonymous voting: the
// record of who obtained a credential and the ballots have no name or value in
// common by which they could be matched (ANON-14, ARCHITECTURE.md section 6).
func (site *testSite) expectRecordsShareNothing(t *testing.T) {
	t.Helper()
	var issuance, ballots map[string]map[string]any
	must(t, site.store.ReadJSON("issues/1/issuance.json", &issuance))
	must(t, site.store.ReadJSON("issues/1/ballots.json", &ballots))
	if len(issuance) != 2 || len(ballots) != 2 {
		t.Fatalf("%d credentials and %d ballots are stored", len(issuance), len(ballots))
	}

	identified := make(map[any]bool)
	for voter, record := range issuance {
		identified[voter] = true
		for name, value := range record {
			identified[name], identified[value] = true, true
		}
	}
	for identifier, ballot := range ballots {
		if len(ballot) != 2 || ballot["option"] == nil || ballot["counter"] == nil {
			t.Errorf("a ballot holds more or less than its option and counter: %v", ballot)
		}
		for _, item := range []any{identifier, "option", "counter", ballot["option"], ballot["counter"]} {
			if identified[item] {
				t.Errorf("%v is in both the record of credentials and the ballots", item)
			}
		}
	}
}

func TestStaticFilesAreNotDownloadedTwice(t *testing.T) {
	site := newTestSite(t)
	person := site.newBrowser(t)
	first := person.get("/static/voting/voter.js")
	if first.status != http.StatusOK || !strings.HasPrefix(first.header.Get("Content-Type"), "text/javascript") {
		t.Fatalf("status %d, type %q", first.status, first.header.Get("Content-Type"))
	}
	request, err := http.NewRequest(http.MethodGet, site.server.URL+"/static/voting/voter.js", nil)
	must(t, err)
	request.Header.Set("If-None-Match", first.header.Get("ETag"))
	if again := person.send(request); again.status != http.StatusNotModified {
		t.Errorf("unchanged file: status %d", again.status)
	}
	if listing := person.get("/static/"); listing.status != http.StatusNotFound {
		t.Errorf("directory listing: status %d", listing.status)
	}
}

func TestStaticFilesAreCompressedForBrowsersThatAcceptIt(t *testing.T) {
	site := newTestSite(t)
	fetch := func(acceptEncoding string) result {
		request, err := http.NewRequest(http.MethodGet, site.server.URL+"/static/voting/voter.js", nil)
		must(t, err)
		// Set explicitly, so that Go's client does not ask for and undo compression.
		request.Header.Set("Accept-Encoding", acceptEncoding)
		return site.newBrowser(t).send(request)
	}
	plain := fetch("identity")
	if plain.header.Get("Content-Encoding") != "" || !strings.Contains(plain.body, "castVote") {
		t.Errorf("plain form: encoding %q", plain.header.Get("Content-Encoding"))
	}
	for _, refusing := range []string{"gzip;q=0", "br, gzip; q=0.0", "gzip;q=nonsense"} {
		if fetch(refusing).header.Get("Content-Encoding") != "" {
			t.Errorf("%q: compressed although refused", refusing)
		}
	}
	compressed := fetch("br, gzip;q=0.5")
	if compressed.header.Get("Content-Encoding") != "gzip" || compressed.header.Get("Vary") != "Accept-Encoding" {
		t.Fatalf("compressed form: headers %v", compressed.header)
	}
	if compressed.header.Get("ETag") == plain.header.Get("ETag") {
		t.Error("both forms have the same tag")
	}
	reader, err := gzip.NewReader(strings.NewReader(compressed.body))
	must(t, err)
	unpacked, err := io.ReadAll(reader)
	must(t, err)
	if string(unpacked) != plain.body {
		t.Error("the compressed form differs from the file")
	}
}
