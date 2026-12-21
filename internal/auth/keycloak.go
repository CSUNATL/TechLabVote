package auth

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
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

const (
	// maximumLoginAge is how long ago a person may have given their password to
	// Keycloak. Without a limit, a login left alive on a shared computer would let
	// the next person in after the session here has expired (AUTH-10).
	maximumLoginAge = sessionIdleLimit
	// loginAgeTolerance allows for the way back from Keycloak and for clocks that
	// differ slightly.
	loginAgeTolerance = time.Minute
)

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

// loginURL returns the Keycloak address at which the given attempt begins. It asks
// Keycloak to repeat a login that is older than maximumLoginAge.
func (client *keycloakClient) loginURL(attempt loginAttempt) (string, error) {
	provider, err := client.discover()
	if err != nil {
		return "", err
	}
	return client.oauthConfig(provider).AuthCodeURL(attempt.State,
		oidc.Nonce(attempt.Nonce),
		oauth2.SetAuthURLParam("max_age", strconv.Itoa(int(maximumLoginAge.Seconds()))),
		oauth2.S256ChallengeOption(attempt.CodeVerifier)), nil
}

// identity is the outcome of a successful login.
type identity struct {
	// email is in the form returned by email.Normalize.
	email string
	// idToken is the token as received. It is needed again only to log out.
	idToken string
}

// identify exchanges the code from the callback for an ID token and returns the
// person it names. It fails unless the token is genuine, meant for this
// application, unexpired, and issued for this attempt, and the login is recent.
func (client *keycloakClient) identify(ctx context.Context, attempt loginAttempt, code string) (identity, error) {
	provider, err := client.discover()
	if err != nil {
		return identity{}, err
	}

	ctx = oidc.ClientContext(ctx, client.httpClient)
	tokens, err := client.oauthConfig(provider).Exchange(ctx, code, oauth2.VerifierOption(attempt.CodeVerifier))
	if err != nil {
		return identity{}, fmt.Errorf("exchange login code: %w", err)
	}
	rawIDToken, present := tokens.Extra("id_token").(string)
	if !present {
		return identity{}, errors.New("Keycloak returned no ID token")
	}

	// Checks the signature, issuer, audience, and expiry.
	verifier := provider.Verifier(&oidc.Config{ClientID: client.settings.ClientID})
	idToken, err := verifier.Verify(ctx, rawIDToken)
	if err != nil {
		return identity{}, fmt.Errorf("verify ID token: %w", err)
	}
	if subtle.ConstantTimeCompare([]byte(idToken.Nonce), []byte(attempt.Nonce)) != 1 {
		return identity{}, errors.New("ID token belongs to a different login")
	}
	if err := checkLoginAge(idToken, time.Now()); err != nil {
		return identity{}, err
	}
	emailAddress, err := emailFromToken(idToken)
	if err != nil {
		return identity{}, err
	}
	return identity{email: emailAddress, idToken: rawIDToken}, nil
}

// logoutURL returns the Keycloak address that ends the person's login there and
// then sends the browser to returnURL, which must be registered in Keycloak as a
// post-logout redirect address. Keycloak adds AfterLogoutState to it.
//
// The ID token shows Keycloak which login to end, so that it need not ask the person
// to confirm. It may be "" if it is no longer known; Keycloak then ends whatever
// login the browser has, after asking.
func (client *keycloakClient) logoutURL(idToken, returnURL string) (string, error) {
	provider, err := client.discover()
	if err != nil {
		return "", err
	}
	var endpoints struct {
		EndSession string `json:"end_session_endpoint"`
	}
	if err := provider.Claims(&endpoints); err != nil {
		return "", fmt.Errorf("read Keycloak's description: %w", err)
	}
	if endpoints.EndSession == "" {
		return "", errors.New("Keycloak does not offer logout")
	}
	parameters := url.Values{
		"post_logout_redirect_uri": {returnURL},
		"state":                    {AfterLogoutState},
	}
	if idToken != "" {
		parameters.Set("id_token_hint", idToken)
	} else {
		// Without a token, this tells Keycloak whose redirect addresses apply.
		parameters.Set("client_id", client.settings.ClientID)
	}
	return endpoints.EndSession + "?" + parameters.Encode(), nil
}

// checkLoginAge returns an error unless the token says that the person logged in at
// Keycloak recently. The request for this passes through the browser, where someone
// could remove it, so the answer must be checked too.
func checkLoginAge(idToken *oidc.IDToken, now time.Time) error {
	var claims struct {
		// LoggedInAt is in seconds since 1970.
		LoggedInAt int64 `json:"auth_time"`
	}
	if err := idToken.Claims(&claims); err != nil {
		return fmt.Errorf("read ID token claims: %w", err)
	}
	if claims.LoggedInAt == 0 {
		return errors.New(`ID token has no auth_time claim; the client needs the scope "basic" in Keycloak`)
	}
	if now.Sub(time.Unix(claims.LoggedInAt, 0)) > maximumLoginAge+loginAgeTolerance {
		return errors.New("the login at Keycloak is too old")
	}
	return nil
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
