package serving

import (
	"bytes"
	"crypto/tls"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRedirectIgnoresRequestedHost(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "http://evil.example.com/u/?a=b", nil)
	response := httptest.NewRecorder()
	redirectToHTTPS("vote.example.edu").ServeHTTP(response, request)
	if location := response.Header().Get("Location"); location != "https://vote.example.edu/u/?a=b" {
		t.Errorf("redirected to %q", location)
	}
}

func TestFormsAreNotRedirected(t *testing.T) {
	response := httptest.NewRecorder()
	redirectToHTTPS("vote.example.edu").ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/", nil))
	if response.Code != http.StatusBadRequest {
		t.Errorf("status = %d", response.Code)
	}
}

func TestCertificateFailuresAreLoggedForThisSiteOnly(t *testing.T) {
	var log bytes.Buffer
	failing := func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return nil, errors.New("test failure") }
	get := loggingFailures(failing, "vote.example.edu", slog.New(slog.NewTextHandler(&log, nil)))

	get(&tls.ClientHelloInfo{ServerName: "scanner.example.com"})
	if log.Len() != 0 {
		t.Errorf("another name was logged: %s", &log)
	}
	get(&tls.ClientHelloInfo{ServerName: "vote.example.edu"})
	if !strings.Contains(log.String(), "test failure") {
		t.Error("the failure was not logged")
	}
}
