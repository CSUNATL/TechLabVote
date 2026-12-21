#!/bin/bash
# Tests, builds, and installs the voting service, then restarts it.
#
# Run as an ordinary user with sudo rights, not as root: only the installation
# itself needs them. Restarting logs everyone out; stored data is unaffected.
# The votingapp account, /etc/votingapp/.env, and /var/lib/votingapp must exist.
set -euo pipefail
cd "$(dirname "$0")/.."

build_directory=$(mktemp -d)
trap 'rm -rf "$build_directory"' EXIT

go vet ./...
go test ./...
go build -trimpath -o "$build_directory/votingapp" ./cmd/votingapp

sudo install -o root -g root -m 0755 "$build_directory/votingapp" /usr/local/bin/votingapp
sudo install -o root -g root -m 0644 deploy/votingapp.service /etc/systemd/system/votingapp.service
sudo systemctl daemon-reload
sudo systemctl enable --quiet votingapp
sudo systemctl restart votingapp

# A configuration or data problem stops the service within moments of starting.
sleep 2
systemctl is-active votingapp
