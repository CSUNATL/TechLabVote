package backup

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"time"

	"vote.techlab.csun.edu/votingapp/internal/store"
)

const (
	// backupTime is when a night's backup is due, counted from midnight UTC. It is
	// 2 or 3 in the morning in California.
	backupTime = 10 * time.Hour
	// checkInterval is how often the program looks whether a backup is due. A failed
	// backup is also tried again after this time.
	checkInterval = time.Hour
	// daysKept is how many daily backups are kept (STOR-8).
	daysKept = 14
	// nameLayout gives a backup its name, in the notation of package time.
	nameLayout = "votingapp-2006-01-02.tar"
)

// Keeper makes the nightly backups and deletes old ones.
type Keeper struct {
	store     *store.Store
	directory string
	logger    *slog.Logger
	// now returns the current time; tests replace it.
	now func() time.Time
}

// NewKeeper returns a keeper that copies the store to an existing directory. It
// does nothing until Run is called.
func NewKeeper(dataStore *store.Store, directory string, logger *slog.Logger) *Keeper {
	return &Keeper{store: dataStore, directory: directory, logger: logger, now: time.Now}
}

// Run makes a backup whenever one is due, until ctx ends. If the program was not
// running when one was due, it is made at once. Failures are only logged, as voting
// must go on without backups.
func (keeper *Keeper) Run(ctx context.Context) {
	ticker := time.NewTicker(checkInterval)
	defer ticker.Stop()
	for {
		if err := keeper.backUpIfDue(); err != nil {
			keeper.logger.Error("backup failed", "directory", keeper.directory, "reason", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// backUpIfDue makes the latest due backup unless it exists, and then deletes
// expired ones. While backups fail, old ones are kept, as they may be the last.
func (keeper *Keeper) backUpIfDue() error {
	directory, err := os.OpenRoot(keeper.directory)
	if err != nil {
		return err
	}
	defer directory.Close()

	day := latestDueDay(keeper.now())
	name := day.Format(nameLayout)
	if _, err := directory.Stat(name); !errors.Is(err, fs.ErrNotExist) {
		return err // Nil if the backup exists.
	}
	files, err := keeper.store.Snapshot(isBackedUp)
	if err != nil {
		return err
	}
	archive, err := packArchive(files, keeper.now())
	if err != nil {
		return err
	}
	if err := writeArchive(directory, name, archive); err != nil {
		return fmt.Errorf("write %s: %w", name, err)
	}
	keeper.logger.Info("backup written", "name", name, "files", len(files), "bytes", len(archive))
	return deleteExpired(directory, day)
}

// latestDueDay returns the day of the most recent backup that should exist, as
// midnight UTC.
func latestDueDay(now time.Time) time.Time {
	return now.UTC().Add(-backupTime).Truncate(24 * time.Hour)
}

// deleteExpired deletes the backups that are no longer among the last daysKept
// days. Files that are not named like a backup are left alone.
func deleteExpired(directory *os.Root, latest time.Time) error {
	entries, err := fs.ReadDir(directory.FS(), ".")
	if err != nil {
		return err
	}
	oldestKept := latest.AddDate(0, 0, 1-daysKept)
	for _, entry := range entries {
		day, err := time.Parse(nameLayout, entry.Name())
		if err != nil || !day.Before(oldestKept) {
			continue
		}
		if err := directory.Remove(entry.Name()); err != nil {
			return fmt.Errorf("delete expired backup: %w", err)
		}
	}
	return nil
}
