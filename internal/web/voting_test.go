package web

import (
	"bytes"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"vote.techlab.csun.edu/votingapp/internal/blind"
)

// fetchSigningKey gets the public key of issue 1 as the voting page will: without
// any identification.
func (site *testSite) fetchSigningKey(t *testing.T) *rsa.PublicKey {
	t.Helper()
	response := site.newBrowser(t).get("/anon/issues/1/key")
	if response.status != http.StatusOK {
		t.Fatalf("signing key: status %d: %s", response.status, response.body)
	}
	var received keyResponse
	must(t, json.Unmarshal([]byte(response.body), &received))
	parsed, err := x509.ParsePKIXPublicKey(received.PublicKey)
	must(t, err)
	return parsed.(*rsa.PublicKey)
}

// askCredential requests a credential for issue 1 as the voting page will.
func (browser *browser) askCredential(blindedKey []byte) (status int, blindSignature []byte) {
	browser.t.Helper()
	token := tokenPattern.FindStringSubmatch(browser.get(memberResultsPath).body)[1]
	body, err := json.Marshal(credentialRequest{blindedKey})
	must(browser.t, err)
	request, err := http.NewRequest(http.MethodPost, browser.site.server.URL+"/u/issues/1/credential", bytes.NewReader(body))
	must(browser.t, err)
	request.Header.Set("X-Anti-Forgery-Token", token)
	response := browser.send(request)
	var received credentialResponse
	must(browser.t, json.Unmarshal([]byte(response.body), &received))
	return response.status, received.BlindSignature
}

func TestVoterObtainsOneCredential(t *testing.T) {
	site := newTestSite(t)
	admin := site.logIn(t, root)
	site.createIssue(t, admin)
	admin.mustPost("/u/issues/1/open", nil)
	voter := site.logIn(t, bob)
	publicKey := site.fetchSigningKey(t)
	expectContains(t, voter.get("/u/"), `data-has-credential="false"`)

	blinding, err := blind.Blind(publicKey, []byte("ballot key"))
	must(t, err)
	status, blindSignature := voter.askCredential(blinding.BlindedMessage)
	if status != http.StatusOK {
		t.Fatalf("status %d", status)
	}
	credential, err := blind.Unblind(publicKey, []byte("ballot key"), blinding.Secret, blindSignature)
	must(t, err)
	must(t, blind.Verify(publicKey, []byte("ballot key"), credential))

	expectContains(t, voter.get("/u/"), `data-has-credential="true"`)

	another, err := blind.Blind(publicKey, []byte("another key"))
	must(t, err)
	if status, _ := voter.askCredential(another.BlindedMessage); status != http.StatusConflict {
		t.Errorf("second credential: status %d", status)
	}
	// An administrator and a manager without a vote get none.
	for _, person := range []*browser{admin, site.logIn(t, alice)} {
		if status, _ := person.askCredential(another.BlindedMessage); status != http.StatusForbidden {
			t.Errorf("person without a vote: status %d", status)
		}
	}

	admin.mustPost("/u/issues/1/close", nil)
	if status, _ := voter.askCredential(blinding.BlindedMessage); status != http.StatusConflict {
		t.Errorf("closed issue: status %d", status)
	}
	if status := site.newBrowser(t).get("/anon/issues/1/key").status; status != http.StatusNotFound {
		t.Errorf("key of a closed issue: status %d", status)
	}

	// Nothing may show that bob obtained a credential.
	for _, path := range []string{"/u/audit", "/u/issues/1/audit"} {
		expectLacks(t, admin.get(path), "credential", "<td>"+bob+"</td>")
	}
	if strings.Contains(site.log.String(), bob) || strings.Contains(site.log.String(), "credential") {
		t.Errorf("the log mentions the request: %s", site.log)
	}
}

func TestCredentialRequiresAntiForgeryToken(t *testing.T) {
	site := newTestSite(t)
	voter := site.logIn(t, bob)
	address := site.server.URL + "/u/issues/1/credential"
	request, err := http.NewRequest(http.MethodPost, address, strings.NewReader(url.Values{}.Encode()))
	must(t, err)
	if response := voter.send(request); response.status != http.StatusForbidden {
		t.Errorf("status %d", response.status)
	}
}

func TestAnonymousAddressesRefuseIdentification(t *testing.T) {
	site := newTestSite(t)
	for name, value := range map[string]string{"Cookie": "a=b", "Authorization": "Bearer x"} {
		request, err := http.NewRequest(http.MethodGet, site.server.URL+"/anon/issues/1/key", nil)
		must(t, err)
		request.Header.Set(name, value)
		if response := site.newBrowser(t).send(request); response.status != http.StatusBadRequest {
			t.Errorf("%s: status %d", name, response.status)
		}
	}
}
