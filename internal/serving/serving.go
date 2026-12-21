// Package serving accepts connections: HTTPS on port 443, and on port 80 only
// certificate checks and redirects to HTTPS.
//
// Nothing here may log a client's address. The standard library's server does so
// by default, so its log is discarded and the useful parts are logged separately.
package serving

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"path/filepath"
	"time"

	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"

	"vote.techlab.csun.edu/votingapp/internal/config"
)

const (
	httpsAddress = ":443"
	httpAddress  = ":80"
	// certificateDirectory is where certificates from Let's Encrypt are kept,
	// within the data directory.
	certificateDirectory = "acme"
	// shutdownLimit is how long requests in progress may take to finish when the
	// service stops.
	shutdownLimit = 10 * time.Second
)

// certificateSource supplies the certificate and handles requests on port 80.
type certificateSource struct {
	tlsConfig   *tls.Config
	httpHandler http.Handler
}

// Run serves handler until ctx ends, then lets requests in progress finish. It
// returns an error if the service could not start or stopped by itself.
func Run(ctx context.Context, settings config.Config, handler http.Handler, logger *slog.Logger) error {
	source, err := newCertificateSource(settings, logger)
	if err != nil {
		return err
	}

	// Both ports are claimed first, so that a conflict is reported at once.
	httpsListener, err := net.Listen("tcp", httpsAddress)
	if err != nil {
		return err
	}
	httpListener, err := net.Listen("tcp", httpAddress)
	if err != nil {
		httpsListener.Close()
		return err
	}

	httpsServer := newServer(handler)
	httpsServer.TLSConfig = source.tlsConfig
	httpServer := newServer(source.httpHandler)

	stopped := make(chan error, 2)
	go func() { stopped <- httpsServer.ServeTLS(httpsListener, "", "") }()
	go func() { stopped <- httpServer.Serve(httpListener) }()
	logger.Info("service started", "address", "https://"+settings.PublicHostname+"/")

	select {
	case err = <-stopped:
		err = fmt.Errorf("server stopped unexpectedly: %w", err)
	case <-ctx.Done():
		logger.Info("service stopping")
	}
	shutdownContext, cancel := context.WithTimeout(context.Background(), shutdownLimit)
	defer cancel()
	return errors.Join(err, httpServer.Shutdown(shutdownContext), httpsServer.Shutdown(shutdownContext))
}

// newServer returns a server with limits that keep slow clients from holding
// connections indefinitely.
func newServer(handler http.Handler) *http.Server {
	return &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       2 * time.Minute,
		// Its messages contain client addresses.
		ErrorLog: log.New(io.Discard, "", 0),
	}
}

// newCertificateSource sets up the certificate source chosen in the settings.
func newCertificateSource(settings config.Config, logger *slog.Logger) (certificateSource, error) {
	redirect := redirectToHTTPS(settings.PublicHostname)
	if settings.TLS.Mode == config.TLSModeFiles {
		certificate, err := tls.LoadX509KeyPair(settings.TLS.CertFile, settings.TLS.KeyFile)
		if err != nil {
			return certificateSource{}, fmt.Errorf("load certificate: %w", err)
		}
		return certificateSource{
			tlsConfig:   &tls.Config{Certificates: []tls.Certificate{certificate}, MinVersion: tls.VersionTLS13},
			httpHandler: redirect,
		}, nil
	}

	manager := &autocert.Manager{
		Prompt:     autocert.AcceptTOS,
		HostPolicy: autocert.HostWhitelist(settings.PublicHostname),
		Email:      settings.TLS.ACMEContactEmail,
		Cache:      autocert.DirCache(filepath.Join(settings.DataDir, certificateDirectory)),
		// An empty directory URL means production Let's Encrypt.
		Client: &acme.Client{DirectoryURL: settings.TLS.ACMEDirectoryURL},
	}
	tlsConfig := manager.TLSConfig()
	tlsConfig.MinVersion = tls.VersionTLS13
	tlsConfig.GetCertificate = loggingFailures(tlsConfig.GetCertificate, settings.PublicHostname, logger)
	return certificateSource{tlsConfig: tlsConfig, httpHandler: manager.HTTPHandler(redirect)}, nil
}

// certificateGetter is the form of tls.Config.GetCertificate.
type certificateGetter func(*tls.ClientHelloInfo) (*tls.Certificate, error)

// loggingFailures reports failures to obtain this site's certificate, which would
// otherwise be visible only in the discarded server log. Requests for other names
// are ignored: they come from scanners.
func loggingFailures(get certificateGetter, hostname string, logger *slog.Logger) certificateGetter {
	return func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		certificate, err := get(hello)
		if err != nil && hello.ServerName == hostname {
			logger.Error("no certificate available", "reason", err)
		}
		return certificate, err
	}
}

// redirectToHTTPS sends page views to the same path over HTTPS. The configured
// host name is used, never the one in the request, which the sender controls.
func redirectToHTTPS(hostname string) http.Handler {
	return http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodGet && request.Method != http.MethodHead {
			http.Error(response, "Use HTTPS.", http.StatusBadRequest)
			return
		}
		http.Redirect(response, request, "https://"+hostname+request.URL.RequestURI(), http.StatusMovedPermanently)
	})
}
