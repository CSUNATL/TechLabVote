package web

import (
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"

	"vote.techlab.csun.edu/votingapp/internal/ballot"
	"vote.techlab.csun.edu/votingapp/internal/credential"
	"vote.techlab.csun.edu/votingapp/internal/issue"
)

// The addresses in this file are called by the voting page's own code, so they
// exchange JSON instead of pages. Byte strings are in base64.

// credentialRequest asks for the voter's credential.
type credentialRequest struct {
	BlindedKey []byte `json:"blindedKey"`
}

// credentialResponse answers a credentialRequest.
type credentialResponse struct {
	BlindSignature []byte `json:"blindSignature"`
}

// keyResponse carries an issue's public signing key in PKIX form.
type keyResponse struct {
	PublicKey []byte `json:"publicKey"`
}

// acceptedResponse confirms a ballot. It says nothing about the ballot itself.
type acceptedResponse struct {
	Accepted bool `json:"accepted"`
}

// Codes by which the voting page recognises refusals it can deal with.
const (
	codeAlreadyIssued = "already-issued"
	codeStaleCounter  = "stale-counter"
)

// errorResponse explains a refusal to the voter.
type errorResponse struct {
	Error string `json:"error"`
	Code  string `json:"code,omitempty"`
	// Counter accompanies codeStaleCounter only. It is a pointer because 0, which
	// means that no ballot is stored, must be sent too.
	Counter *uint64 `json:"counter,omitempty"`
}

// Texts of refusals that arise in more than one place.
const (
	textNotOpen     = "voting on this issue is not open"
	textServerFault = "the server could not complete this; please try again"
)

// issueCredential gives a voter their anonymous credential. It deliberately leaves
// no trace in any log: the request shows that this person is about to vote.
func (site *site) issueCredential(response http.ResponseWriter, request *http.Request, visitor visitor) {
	var asked credentialRequest
	if err := json.NewDecoder(request.Body).Decode(&asked); err != nil {
		site.sendJSON(response, http.StatusBadRequest, errorResponse{Error: credential.ErrMalformedRequest.Error()})
		return
	}

	id := request.PathValue("id")
	var answer credentialResponse
	err := site.Issues.WhileVoting(visitor.Email, id, func() (err error) {
		answer.BlindSignature, err = site.Credentials.Issue(id, visitor.Email, asked.BlindedKey)
		return err
	})
	switch {
	case err == nil:
		site.sendJSON(response, http.StatusOK, answer)
	case errors.Is(err, issue.ErrNotPermitted):
		site.sendJSON(response, http.StatusForbidden, errorResponse{Error: err.Error()})
	case errors.Is(err, credential.ErrAlreadyIssued):
		site.sendJSON(response, http.StatusConflict, errorResponse{Error: err.Error(), Code: codeAlreadyIssued})
	case errors.Is(err, issue.ErrWrongState):
		site.sendJSON(response, http.StatusConflict, errorResponse{Error: textNotOpen})
	case errors.Is(err, credential.ErrMalformedRequest):
		site.sendJSON(response, http.StatusBadRequest, errorResponse{Error: credential.ErrMalformedRequest.Error()})
	default:
		site.logger.Error("credential could not be issued", "reason", err)
		site.sendJSON(response, http.StatusInternalServerError, errorResponse{Error: textServerFault})
	}
}

// showSigningKey returns the public key of an open issue. It belongs to the
// anonymous addresses so that the server cannot tell who is asking: an operator
// who gave each voter a different key could later recognise their ballots.
func (site *site) showSigningKey(response http.ResponseWriter, request *http.Request) {
	shown, found := site.Issues.Find(request.PathValue("id"))
	if !found || shown.State != issue.StateOpen {
		site.sendJSON(response, http.StatusNotFound, errorResponse{Error: textNotOpen})
		return
	}
	encoded, err := site.encodedSigningKey(shown.ID)
	if err != nil {
		site.logger.Error("signing key could not be read", "reason", err)
		site.sendJSON(response, http.StatusInternalServerError, errorResponse{Error: textServerFault})
		return
	}
	site.sendJSON(response, http.StatusOK, keyResponse{encoded})
}

// castBallot accepts an anonymous ballot. Whoever sent it is unknown, and nothing
// about it may be logged.
func (site *site) castBallot(response http.ResponseWriter, request *http.Request) {
	var submission ballot.Submission
	if err := json.NewDecoder(request.Body).Decode(&submission); err != nil {
		site.sendJSON(response, http.StatusBadRequest, errorResponse{Error: ballot.ErrInvalid.Error()})
		return
	}

	id := request.PathValue("id")
	err := site.Issues.WhileOpen(id, func(open issue.Issue) error {
		issueKey, err := site.Credentials.PublicKey(id)
		if err != nil {
			return err
		}
		return site.Ballots.Cast(id, issueKey, len(open.Options), submission)
	})
	var stale ballot.StaleCounterError
	switch {
	case err == nil:
		site.sendJSON(response, http.StatusOK, acceptedResponse{true})
	case errors.Is(err, issue.ErrWrongState):
		site.sendJSON(response, http.StatusConflict, errorResponse{Error: textNotOpen})
	case errors.As(err, &stale):
		site.sendJSON(response, http.StatusConflict,
			errorResponse{Error: stale.Error(), Code: codeStaleCounter, Counter: &stale.Stored})
	case errors.Is(err, ballot.ErrInvalid):
		site.sendJSON(response, http.StatusForbidden, errorResponse{Error: err.Error()})
	case errors.Is(err, ballot.ErrTooManyChanges):
		response.Header().Set("Retry-After", "60")
		site.sendJSON(response, http.StatusTooManyRequests, errorResponse{Error: err.Error()})
	default:
		site.logger.Error("ballot could not be stored", "reason", err)
		site.sendJSON(response, http.StatusInternalServerError, errorResponse{Error: textServerFault})
	}
}

// challengeResponse carries a fresh value for a ballot lookup to sign.
type challengeResponse struct {
	Challenge []byte `json:"challenge"`
}

// lookupResponse tells the holder of a ballot access key how their ballot stands.
type lookupResponse struct {
	// Found is false if no ballot was cast with the key.
	Found   bool   `json:"found"`
	Option  int    `json:"option,omitempty"`
	Counter uint64 `json:"counter,omitempty"`
}

// giveChallenge returns a fresh value for a ballot lookup, while voting is open.
func (site *site) giveChallenge(response http.ResponseWriter, request *http.Request) {
	id := request.PathValue("id")
	err := site.Issues.WhileOpen(id, func(issue.Issue) error { return nil })
	if err != nil {
		site.sendJSON(response, http.StatusConflict, errorResponse{Error: textNotOpen})
		return
	}
	site.sendJSON(response, http.StatusOK, challengeResponse{site.challenges.make(id)})
}

// lookUpBallot tells the holder of a ballot access key which option their ballot
// names now. Whoever asks is unknown, and nothing about it may be logged. The
// voter can already change the ballot with the key, so the answer gives them no
// new power; it is refused unless the key signed a fresh challenge.
func (site *site) lookUpBallot(response http.ResponseWriter, request *http.Request) {
	var lookup ballot.LookupRequest
	if err := json.NewDecoder(request.Body).Decode(&lookup); err != nil {
		site.sendJSON(response, http.StatusBadRequest, errorResponse{Error: ballot.ErrInvalid.Error()})
		return
	}
	id := request.PathValue("id")
	if !site.challenges.isFresh(id, lookup.Challenge) {
		site.sendJSON(response, http.StatusForbidden, errorResponse{Error: "the request has expired; please try again"})
		return
	}
	var answer lookupResponse
	err := site.Issues.WhileOpen(id, func(issue.Issue) error {
		current, found, err := site.Ballots.Lookup(id, lookup)
		answer = lookupResponse{Found: found, Option: current.Option, Counter: current.Counter}
		return err
	})
	switch {
	case err == nil:
		site.sendJSON(response, http.StatusOK, answer)
	case errors.Is(err, issue.ErrWrongState):
		site.sendJSON(response, http.StatusConflict, errorResponse{Error: textNotOpen})
	case errors.Is(err, ballot.ErrInvalid):
		site.sendJSON(response, http.StatusForbidden, errorResponse{Error: err.Error()})
	default:
		site.logger.Error("ballot could not be read", "reason", err)
		site.sendJSON(response, http.StatusInternalServerError, errorResponse{Error: textServerFault})
	}
}

// encodedSigningKey returns an issue's public signing key in PKIX form.
func (site *site) encodedSigningKey(issueID string) ([]byte, error) {
	publicKey, err := site.Credentials.PublicKey(issueID)
	if err != nil {
		return nil, err
	}
	return x509.MarshalPKIXPublicKey(publicKey)
}

// sendJSON sends a value as the whole response.
func (site *site) sendJSON(response http.ResponseWriter, status int, value any) {
	response.Header().Set("Content-Type", "application/json")
	response.WriteHeader(status)
	if err := json.NewEncoder(response).Encode(value); err != nil {
		// The connection was lost; the voter's browser will ask again.
		return
	}
}

// anonymousOnly refuses any request that says who is calling. The browser should
// never send such a request here, so one means that the page's code is faulty, and
// it is better to fail than to connect a voter to a ballot. It also limits the size
// of the request, as anyone may send one.
func anonymousOnly(next http.HandlerFunc) http.HandlerFunc {
	return func(response http.ResponseWriter, request *http.Request) {
		if request.Header.Get("Cookie") != "" || request.Header.Get("Authorization") != "" {
			http.Error(response, "This address must be called without identification.", http.StatusBadRequest)
			return
		}
		request.Body = http.MaxBytesReader(response, request.Body, maximumAnonymousRequestBytes)
		next(response, request)
	}
}
