// Package keycloaktest provides a stand-in for Keycloak in tests of logging in.
package keycloaktest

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

// The values with which an application must be registered to use the stand-in.
const (
	ClientID     = "voting"
	ClientSecret = "test-secret"
	// LoginCode is what a successful login would pass to the callback address.
	LoginCode = "test-code"
)

// Keycloak is a minimal OIDC provider. It enforces what the real one does
// (client secret, callback address, PKCE), and tests alter its ID tokens.
type Keycloak struct {
	Server *httptest.Server
	key    *rsa.PrivateKey
	// SigningKey signs ID tokens. It differs from key only to forge a token.
	SigningKey *rsa.PrivateKey
	// AlterClaims, if set, changes a valid token's claims before signing.
	AlterClaims func(claims map[string]any)
	// Login holds the query with which the browser was last sent here.
	Login url.Values
}

// Start starts a provider that stops when the test ends.
func Start(t *testing.T) *Keycloak {
	t.Helper()
	fake := &Keycloak{key: sharedTestKey()}
	fake.SigningKey = fake.key

	routes := http.NewServeMux()
	routes.HandleFunc("GET /.well-known/openid-configuration", fake.serveDiscovery)
	routes.HandleFunc("GET /keys", fake.serveKeys)
	routes.HandleFunc("POST /token", fake.serveToken)
	fake.Server = httptest.NewTLSServer(routes)
	t.Cleanup(fake.Server.Close)
	return fake
}

// sharedTestKey is the key every fake publishes. It is generated once because
// that is slow, and no test depends on its being unique.
var sharedTestKey = sync.OnceValue(NewKey)

// NewKey returns a key that no provider publishes, for forging tokens.
func NewKey() *rsa.PrivateKey {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	return key
}

func (fake *Keycloak) serveDiscovery(response http.ResponseWriter, _ *http.Request) {
	writeJSON(response, map[string]any{
		"issuer":                                fake.Server.URL,
		"authorization_endpoint":                fake.Server.URL + "/login",
		"token_endpoint":                        fake.Server.URL + "/token",
		"end_session_endpoint":                  fake.Server.URL + "/logout",
		"jwks_uri":                              fake.Server.URL + "/keys",
		"id_token_signing_alg_values_supported": []string{"RS256"},
	})
}

func (fake *Keycloak) serveKeys(response http.ResponseWriter, _ *http.Request) {
	writeJSON(response, map[string]any{"keys": []any{map[string]any{
		"kty": "RSA", "alg": "RS256", "use": "sig", "kid": "test",
		"n": encodeSegment(fake.key.N.Bytes()),
		"e": encodeSegment(big.NewInt(int64(fake.key.E)).Bytes()),
	}}})
}

func (fake *Keycloak) serveToken(response http.ResponseWriter, request *http.Request) {
	clientID, clientSecret, _ := request.BasicAuth()
	challenge := sha256.Sum256([]byte(request.PostFormValue("code_verifier")))
	if clientID != ClientID || clientSecret != ClientSecret ||
		request.PostFormValue("code") != LoginCode ||
		request.PostFormValue("redirect_uri") != fake.Login.Get("redirect_uri") ||
		fake.Login.Get("code_challenge_method") != "S256" ||
		encodeSegment(challenge[:]) != fake.Login.Get("code_challenge") {
		http.Error(response, `{"error":"invalid_grant"}`, http.StatusBadRequest)
		return
	}
	writeJSON(response, map[string]any{
		"access_token": "unused", "token_type": "Bearer", "id_token": fake.newIDToken(),
	})
}

// newIDToken returns a signed token for the current login.
func (fake *Keycloak) newIDToken() string {
	claims := map[string]any{
		"iss": fake.Server.URL, "aud": ClientID, "sub": "1",
		"iat": time.Now().Unix(), "exp": time.Now().Add(time.Minute).Unix(),
		"nonce": fake.Login.Get("nonce"), "auth_time": time.Now().Unix(),
		"email": "Voter@Example.edu", "email_verified": false,
	}
	if fake.AlterClaims != nil {
		fake.AlterClaims(claims)
	}
	header, _ := json.Marshal(map[string]string{"alg": "RS256", "kid": "test"})
	payload, _ := json.Marshal(claims)
	signed := encodeSegment(header) + "." + encodeSegment(payload)
	hash := sha256.Sum256([]byte(signed))
	signature, _ := rsa.SignPKCS1v15(rand.Reader, fake.SigningKey, crypto.SHA256, hash[:])
	return signed + "." + encodeSegment(signature)
}

func encodeSegment(data []byte) string {
	return base64.RawURLEncoding.EncodeToString(data)
}

func writeJSON(response http.ResponseWriter, value any) {
	response.Header().Set("Content-Type", "application/json")
	json.NewEncoder(response).Encode(value)
}
