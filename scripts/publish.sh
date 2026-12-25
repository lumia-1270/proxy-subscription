#!/usr/bin/env bash
# Commit and push dist/ changes via SSH. Run after main.py succeeds.
# Intended to be scheduled locally (e.g. every 6 hours) on the
# maintainer machine; GitHub only hosts the subscription files.
set -euo pipefail
cd "$(dirname "$0")/.."
export GIT_SSH_COMMAND="$PWD/scripts/ssh-github.sh"
git add dist/
if git diff --cached --quiet; then
  echo "publish: no dist changes"
  exit 0
fi
git commit -m "chore: update aggregated subscription $(date -u +%Y-%m-%dT%H:%MZ)"
git push origin HEAD
echo "publish: pushed"
