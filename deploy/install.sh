#!/bin/bash
# Tests, builds, and installs the voting service, then restarts it.
#
# Run as an ordinary user with sudo rights, not as root: only the installation
# itself needs them. Restarting logs everyone out; stored data is unaffected.
# Only code published on GitHub can be installed, because every page names the
# version that is running and people must be able to review it there.
# The votingapp account, /etc/votingapp/.env, and /var/lib/votingapp must exist.
# Node.js (Ubuntu package nodejs) is needed to test the code that runs in browsers.
set -euo pipefail
cd "$(dirname "$0")/.."

build_directory=$(mktemp -d)
trap 'rm -rf "$build_directory"' EXIT

branch=$(git branch --show-current)
if [ -z "$branch" ] || [ -n "$(git status --porcelain)" ]; then
    echo "Commit all changes on a branch first." >&2
    exit 1
fi
# Without Node.js that test would be skipped, and a fault in the voting page's own
# code could reach voters unnoticed.
if ! command -v node >/dev/null; then
    echo "Install Node.js first: sudo apt install --no-install-recommends nodejs" >&2
    exit 1
fi
git fetch --quiet origin "$branch"
if ! git merge-base --is-ancestor HEAD "origin/$branch"; then
    echo "Push branch $branch to GitHub first." >&2
    exit 1
fi

go vet ./...
# Remembered results are not used: Go does not notice changes to the browser test's script.
go test -count=1 ./...
# Fails if the program uses code with a published vulnerability. Asks vuln.go.dev.
go run golang.org/x/vuln/cmd/govulncheck@v1.11.0 ./...
deploy/build.sh "$build_directory/votingapp"

sudo install -o root -g root -m 0755 "$build_directory/votingapp" /usr/local/bin/votingapp
sudo install -o root -g root -m 0644 deploy/votingapp.service /etc/systemd/system/votingapp.service
sudo install -d -o votingapp -g votingapp -m 0700 /var/backups/votingapp
sudo systemctl daemon-reload
sudo systemctl enable --quiet votingapp
sudo systemctl restart votingapp

# A configuration or data problem stops the service within moments of starting.
sleep 2
systemctl is-active votingapp
