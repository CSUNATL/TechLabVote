#!/bin/bash
# Restores a nightly backup, given as the only argument, into an empty data
# directory, and starts the service.
#
# Run as an ordinary user with sudo rights. First set up the server as for a new
# installation, with the same DATA_ENCRYPTION_KEY in /etc/votingapp/.env as when the
# backup was made. Votes are never in a backup, so an issue that had been opened but
# not yet revealed becomes void when the service starts, and must be held again.
set -euo pipefail
data_directory=/var/lib/votingapp

if [ $# -ne 1 ]; then
    echo "Usage: deploy/restore.sh votingapp-YYYY-MM-DD.tar" >&2
    exit 1
fi
if ! sudo tar --list --file "$1" >/dev/null; then
    echo "$1 is not a readable backup." >&2
    exit 1
fi
# Existing data is never replaced. Certificates and the lock file may stay.
existing=$(sudo find "$data_directory" -mindepth 1 -maxdepth 1 ! -name acme ! -name lock)
if [ -n "$existing" ]; then
    echo "$data_directory already holds data. Move it away first if it is really to be replaced:" >&2
    echo "$existing" >&2
    exit 1
fi

sudo systemctl stop votingapp
# Unpacked by the service account, so that it owns the files.
sudo cat "$1" | sudo -u votingapp tar --extract --preserve-permissions --directory "$data_directory"
sudo systemctl start votingapp
sleep 2
systemctl is-active votingapp
