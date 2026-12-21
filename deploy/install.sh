#!/bin/bash
# Tests, builds, and installs the voting service, then restarts it.
#
# Run as an ordinary user with sudo rights, not as root: only the installation
# itself needs them. Restarting logs everyone out; stored data is unaffected.
# Only code published on GitHub can be installed, because every page names the
# version that is running and people must be able to review it there.
# The votingapp account, /etc/votingapp/.env, and /var/lib/votingapp must exist.
set -euo pipefail
cd "$(dirname "$0")/.."

build_directory=$(mktemp -d)
trap 'rm -rf "$build_directory"' EXIT

branch=$(git branch --show-current)
if [ -z "$branch" ] || [ -n "$(git status --porcelain)" ]; then
    echo "Commit all changes on a branch first." >&2
    exit 1
fi
git fetch --quiet origin "$branch"
if ! git merge-base --is-ancestor HEAD "origin/$branch"; then
    echo "Push branch $branch to GitHub first." >&2
    exit 1
fi

go vet ./...
go test ./...
# Without cgo and local paths, anyone building this commit with the same Go version
# gets an identical program.
CGO_ENABLED=0 go build -trimpath -buildvcs=true \
    -ldflags "-X vote.techlab.csun.edu/votingapp/internal/version.branch=$branch" -o "$build_directory/votingapp" ./cmd/votingapp

sudo install -o root -g root -m 0755 "$build_directory/votingapp" /usr/local/bin/votingapp
sudo install -o root -g root -m 0644 deploy/votingapp.service /etc/systemd/system/votingapp.service
sudo systemctl daemon-reload
sudo systemctl enable --quiet votingapp
sudo systemctl restart votingapp

# A configuration or data problem stops the service within moments of starting.
sleep 2
systemctl is-active votingapp
