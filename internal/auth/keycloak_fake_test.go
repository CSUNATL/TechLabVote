package auth

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"
)

const (
	testClientID     = "voting"
	testClientSecret = "test-secret"
	testLoginCode    = "test-code"
)

// fakeKeycloak is a minimal OIDC provider. It enforces what the real one does
// (client secret, callback address, PKCE), and tests alter its ID tokens.
type fakeKeycloak struct {
	server *httptest.Server
	key    *rsa.PrivateKey
	// signingKey signs ID tokens. It differs from key only to forge a token.
	signingKey *rsa.PrivateKey
	// alterClaims, if set, changes a valid token's claims before signing.
	alterClaims func(claims map[string]any)
	// login holds the query with which the browser was last sent here.
	login url.Values
}

// newFakeKeycloak starts a provider that stops when the test ends.
func newFakeKeycloak(t *testing.T) *fakeKeycloak {
	t.Helper()
	fake := &fakeKeycloak{key: sharedTestKey()}
	fake.signingKey = fake.key

	routes := http.NewServeMux()
	routes.HandleFunc("GET /.well-known/openid-configuration", fake.serveDiscovery)
	routes.HandleFunc("GET /keys", fake.serveKeys)
	routes.HandleFunc("POST /token", fake.serveToken)
	fake.server = httptest.NewTLSServer(routes)
	t.Cleanup(fake.server.Close)
	return fake
}

// sharedTestKey is the key every fake publishes. It is generated once because
// that is slow, and no test depends on its being unique.
var sharedTestKey = sync.OnceValue(newTestKey)

func newTestKey() *rsa.PrivateKey {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	return key
}

func (fake *fakeKeycloak) serveDiscovery(response http.ResponseWriter, _ *http.Request) {
	writeJSON(response, map[string]any{
		"issuer":                                fake.server.URL,
		"authorization_endpoint":                fake.server.URL + "/login",
		"token_endpoint":                        fake.server.URL + "/token",
		"end_session_endpoint":                  fake.server.URL + "/logout",
		"jwks_uri":                              fake.server.URL + "/keys",
		"id_token_signing_alg_values_supported": []string{"RS256"},
	})
}

func (fake *fakeKeycloak) serveKeys(response http.ResponseWriter, _ *http.Request) {
	writeJSON(response, map[string]any{"keys": []any{map[string]any{
		"kty": "RSA", "alg": "RS256", "use": "sig", "kid": "test",
		"n": encodeSegment(fake.key.N.Bytes()),
		"e": encodeSegment(big.NewInt(int64(fake.key.E)).Bytes()),
	}}})
}

func (fake *fakeKeycloak) serveToken(response http.ResponseWriter, request *http.Request) {
	clientID, clientSecret, _ := request.BasicAuth()
	challenge := sha256.Sum256([]byte(request.PostFormValue("code_verifier")))
	if clientID != testClientID || clientSecret != testClientSecret ||
		request.PostFormValue("code") != testLoginCode ||
		request.PostFormValue("redirect_uri") != fake.login.Get("redirect_uri") ||
		fake.login.Get("code_challenge_method") != "S256" ||
		encodeSegment(challenge[:]) != fake.login.Get("code_challenge") {
		http.Error(response, `{"error":"invalid_grant"}`, http.StatusBadRequest)
		return
	}
	writeJSON(response, map[string]any{
		"access_token": "unused", "token_type": "Bearer", "id_token": fake.newIDToken(),
	})
}

// newIDToken returns a signed token for the current login.
func (fake *fakeKeycloak) newIDToken() string {
	claims := map[string]any{
		"iss": fake.server.URL, "aud": testClientID, "sub": "1",
		"iat": time.Now().Unix(), "exp": time.Now().Add(time.Minute).Unix(),
		"nonce": fake.login.Get("nonce"),
		"email": "Voter@Example.edu", "email_verified": false,
	}
	if fake.alterClaims != nil {
		fake.alterClaims(claims)
	}
	header, _ := json.Marshal(map[string]string{"alg": "RS256", "kid": "test"})
	payload, _ := json.Marshal(claims)
	signed := encodeSegment(header) + "." + encodeSegment(payload)
	hash := sha256.Sum256([]byte(signed))
	signature, _ := rsa.SignPKCS1v15(rand.Reader, fake.signingKey, crypto.SHA256, hash[:])
	return signed + "." + encodeSegment(signature)
}

func encodeSegment(data []byte) string {
	return base64.RawURLEncoding.EncodeToString(data)
}

func writeJSON(response http.ResponseWriter, value any) {
	response.Header().Set("Content-Type", "application/json")
	json.NewEncoder(response).Encode(value)
}
