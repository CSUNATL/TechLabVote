// Command votingapp serves the voting site. See ARCHITECTURE.md.
package main

import (
	"context"
	"flag"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"

	"vote.techlab.csun.edu/votingapp/internal/audit"
	"vote.techlab.csun.edu/votingapp/internal/auth"
	"vote.techlab.csun.edu/votingapp/internal/backup"
	"vote.techlab.csun.edu/votingapp/internal/ballot"
	"vote.techlab.csun.edu/votingapp/internal/blind"
	"vote.techlab.csun.edu/votingapp/internal/config"
	"vote.techlab.csun.edu/votingapp/internal/credential"
	"vote.techlab.csun.edu/votingapp/internal/issue"
	"vote.techlab.csun.edu/votingapp/internal/roles"
	"vote.techlab.csun.edu/votingapp/internal/serving"
	"vote.techlab.csun.edu/votingapp/internal/store"
	"vote.techlab.csun.edu/votingapp/internal/voting"
	"vote.techlab.csun.edu/votingapp/internal/web"
	assets "vote.techlab.csun.edu/votingapp/web"
)

func main() {
	environmentFile := flag.String("env", "/etc/votingapp/.env", "path of the configuration file")
	flag.Parse()

	// The system journal adds the time.
	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	if err := run(*environmentFile, logger); err != nil {
		logger.Error("service failed", "reason", err)
		os.Exit(1)
	}
}

// run loads the configuration and data and serves the site until the process is
// told to stop.
func run(environmentFile string, logger *slog.Logger) error {
	if err := assets.CheckComplete(); err != nil {
		return err
	}
	settings, err := config.Load(environmentFile)
	if err != nil {
		return err
	}
	dataStore, err := store.Open(settings.DataDir, []byte(settings.DataEncryptionKey.Reveal()))
	if err != nil {
		return err
	}
	defer dataStore.Close()

	if settings.RootAdminRole != roles.RootRoleAdmin {
		// Easily forgotten, and then puzzling.
		logger.Warn("the root administrator has limited rights", "role", settings.RootAdminRole)
	}
	handler, err := assemble(settings, dataStore, logger)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()

	var backups sync.WaitGroup
	backups.Go(func() { backup.NewKeeper(dataStore, settings.BackupDir, logger).Run(ctx) })
	err = serving.Run(ctx, settings, handler, logger)
	// A backup in progress must finish before the store is closed. The service may
	// also have stopped by itself, in which case ctx has not ended yet.
	stop()
	backups.Wait()
	return err
}

// assemble loads the stored data and connects the application's parts.
func assemble(settings config.Config, dataStore *store.Store, logger *slog.Logger) (http.Handler, error) {
	auditLog, err := audit.Open(dataStore)
	if err != nil {
		return nil, err
	}

	// The directory and the registry need each other. The function refers to the
	// variable, which is set below before anything can call the function.
	var issues *issue.Registry
	activeMembership := func(emailAddress string) roles.Membership { return issues.ActiveMembership(emailAddress) }
	directory, err := roles.OpenDirectory(dataStore, auditLog, settings.RootAdminEmail, settings.RootAdminRole, activeMembership)
	if err != nil {
		return nil, err
	}
	credentials := credential.NewIssuer(dataStore, blind.GenerateKey)
	ballots := ballot.NewBox(dataStore)
	votingData := voting.Data{Credentials: credentials, Ballots: ballots}
	issues, err = issue.OpenRegistry(dataStore, auditLog, directory, votingData)
	if err != nil {
		return nil, err
	}

	return web.New(web.Parts{
		PublicHostname:    settings.PublicHostname,
		RootAdministrator: settings.RootAdminEmail,
		Login:             auth.New(settings.OIDC, settings.PublicHostname, logger),
		Directory:         directory,
		Issues:            issues,
		AuditLog:          auditLog,
		Credentials:       credentials,
		Ballots:           ballots,
		Logger:            logger,
	})
}
