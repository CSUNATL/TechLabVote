package auth

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"vote.techlab.csun.edu/votingapp/internal/config"
	"vote.techlab.csun.edu/votingapp/internal/email"
)

// keycloakTimeout limits each request to Keycloak, so that an outage there cannot
// hold requests here open indefinitely.
const keycloakTimeout = 10 * time.Second

// keycloakClient performs the server's side of the OIDC login. It contacts
// Keycloak when first needed rather than at startup, so this service can start,
// and accept anonymous ballots, while Keycloak is unavailable.
type keycloakClient struct {
	settings    config.OIDCConfig
	callbackURL string
	httpClient  *http.Client

	mutex sync.Mutex
	// provider is Keycloak's published description, or nil until it is fetched.
	provider *oidc.Provider
}

// newKeycloakClient returns a client that has not yet contacted Keycloak.
func newKeycloakClient(settings config.OIDCConfig, callbackURL string) *keycloakClient {
	return &keycloakClient{
		settings:    settings,
		callbackURL: callbackURL,
		httpClient:  &http.Client{Timeout: keycloakTimeout},
	}
}

// loginURL returns the Keycloak address at which the given attempt begins.
func (client *keycloakClient) loginURL(attempt loginAttempt) (string, error) {
	provider, err := client.discover()
	if err != nil {
		return "", err
	}
	return client.oauthConfig(provider).AuthCodeURL(attempt.State,
		oidc.Nonce(attempt.Nonce),
		oauth2.S256ChallengeOption(attempt.CodeVerifier)), nil
}

// identify exchanges the code from the callback for an ID token and returns the
// normalised email address in it. It fails unless the token is genuine, meant for
// this application, unexpired, and issued for this attempt.
func (client *keycloakClient) identify(ctx context.Context, attempt loginAttempt, code string) (string, error) {
	provider, err := client.discover()
	if err != nil {
		return "", err
	}

	ctx = oidc.ClientContext(ctx, client.httpClient)
	tokens, err := client.oauthConfig(provider).Exchange(ctx, code, oauth2.VerifierOption(attempt.CodeVerifier))
	if err != nil {
		return "", fmt.Errorf("exchange login code: %w", err)
	}
	rawIDToken, present := tokens.Extra("id_token").(string)
	if !present {
		return "", errors.New("Keycloak returned no ID token")
	}

	// Checks the signature, issuer, audience, and expiry.
	verifier := provider.Verifier(&oidc.Config{ClientID: client.settings.ClientID})
	idToken, err := verifier.Verify(ctx, rawIDToken)
	if err != nil {
		return "", fmt.Errorf("verify ID token: %w", err)
	}
	if subtle.ConstantTimeCompare([]byte(idToken.Nonce), []byte(attempt.Nonce)) != 1 {
		return "", errors.New("ID token belongs to a different login")
	}
	return emailFromToken(idToken)
}

// emailFromToken returns the normalised "email" claim. The "email_verified" claim
// is deliberately not examined (AUTH-3): the realm is trusted to supply correct
// addresses.
func emailFromToken(idToken *oidc.IDToken) (string, error) {
	var claims struct {
		Email string `json:"email"`
	}
	if err := idToken.Claims(&claims); err != nil {
		return "", fmt.Errorf("read ID token claims: %w", err)
	}
	if claims.Email == "" {
		return "", errors.New("ID token has no email claim; check the client's scopes in Keycloak")
	}
	normalized, err := email.Normalize(claims.Email)
	if err != nil {
		return "", fmt.Errorf("email claim %w", err)
	}
	return normalized, nil
}

// discover returns Keycloak's published description, fetching it on first use. A
// failure is not remembered, so the next login tries again.
func (client *keycloakClient) discover() (*oidc.Provider, error) {
	client.mutex.Lock()
	defer client.mutex.Unlock()
	if client.provider != nil {
		return client.provider, nil
	}

	// Not tied to one person's request, because everyone uses the result.
	ctx := oidc.ClientContext(context.Background(), client.httpClient)
	provider, err := oidc.NewProvider(ctx, client.settings.IssuerURL)
	if err != nil {
		return nil, fmt.Errorf("contact Keycloak: %w", err)
	}
	client.provider = provider
	return provider, nil
}

// oauthConfig describes this application to Keycloak. Only the email address is
// requested; names and other profile data are not needed.
func (client *keycloakClient) oauthConfig(provider *oidc.Provider) *oauth2.Config {
	return &oauth2.Config{
		ClientID:     client.settings.ClientID,
		ClientSecret: client.settings.ClientSecret.Reveal(),
		Endpoint:     provider.Endpoint(),
		RedirectURL:  client.callbackURL,
		Scopes:       []string{oidc.ScopeOpenID, "email"},
	}
}
