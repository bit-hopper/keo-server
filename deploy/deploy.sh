#!/usr/bin/env bash
# Put the commit that is checked out here onto a staging host and restart it. Usage: deploy/deploy.sh [--dry-run]
#
# What it does: refuses unless this commit is on the remote (the VM can only fetch what was pushed, and a host that runs a commit
# nobody can name is hard to reason about), then over ssh makes the VM's clone fetch and check out exactly this commit, restarts the
# service, waits for the host's key record to answer over https, and prints the last log lines. Uncommitted changes are NOT deployed;
# it says so when there are some.
#
# Settings: deploy/deploy.env (not committed, see .gitignore), plain KEY=value lines:
#   SSH_TARGET=user@address        required: the login on the VM (the user the cloud console's ssh key was added for)
#   SSH_KEY=/path/to/private-key   optional: the key file for ssh -i (the path only; this script never reads the key)
#   APP_DIR=/opt/keo-server-staging   the VM's clone (default)
#   SERVICE=keo-server-staging        the systemd unit (default)
#   HOST_NAME=staging.example.com     the name the host answers for; if set, the script waits for https://HOST_NAME/.well-known/keo/host.json
# One-time setup of the VM is in deploy/keo-server-staging.service. This script never touches the real host's unit or folder: it acts
# only on APP_DIR and SERVICE, so check that they are the staging ones before the first run.
# Needs on this machine: git, ssh, curl. On the VM: the ssh user may run sudo without a password (the cloud console's keys give that).
# Not for: first-time setup, rolling back (run it from the commit you want back), or any host with data you care about before the
# service's state folder is backed up (see keo-server.service).
set -euo pipefail

cd "$(dirname "$0")/.."
DRY=0
case "${1:-}" in --dry-run) DRY=1 ;; '') ;; *) echo "usage: deploy/deploy.sh [--dry-run]" >&2; exit 2 ;; esac

CONF="deploy/deploy.env"
[ -f "$CONF" ] || { echo "missing $CONF (see the header of this script for its lines)" >&2; exit 2; }
SSH_TARGET=''; SSH_KEY=''; APP_DIR=/opt/keo-server-staging; SERVICE=keo-server-staging; HOST_NAME=''
# shellcheck disable=SC1090
. "$CONF"
[ -n "$SSH_TARGET" ] || { echo "SSH_TARGET is not set in $CONF" >&2; exit 2; }
# These go into a command run as root on the VM: only plain path and unit characters.
case "$APP_DIR" in /*) ;; *) echo "APP_DIR must be an absolute path: $APP_DIR" >&2; exit 2 ;; esac
[[ "$APP_DIR" =~ ^[A-Za-z0-9_./-]+$ ]] || { echo "APP_DIR has a character that is not allowed: $APP_DIR" >&2; exit 2; }
[[ "$SERVICE" =~ ^[A-Za-z0-9_.@-]+$ ]] || { echo "SERVICE has a character that is not allowed: $SERVICE" >&2; exit 2; }
[[ -z "$HOST_NAME" || "$HOST_NAME" =~ ^[A-Za-z0-9.-]+$ ]] || { echo "HOST_NAME has a character that is not allowed: $HOST_NAME" >&2; exit 2; }
# The names keo-server.service's own instructions give the real host. Only a guard against a typo in deploy.env, not a security boundary.
case "$SERVICE" in keo-server|keo-server.service) echo "refusing: $SERVICE is the real host's unit, not a staging one" >&2; exit 2 ;; esac
case "${APP_DIR%/}" in /opt/keo-server) echo "refusing: $APP_DIR is the real host's folder, not a staging one" >&2; exit 2 ;; esac

SHA="$(git rev-parse HEAD)"
# The remote's own answer, not a remembered branch: this repository keeps no remote-tracking branches that can be trusted.
if ! git ls-remote origin | cut -f1 | grep -qx "$SHA"; then
  echo "commit ${SHA:0:7} is not the tip of any branch on the remote: push it first (the VM can only fetch what was pushed)" >&2
  exit 1
fi
if [ -n "$(git status --porcelain --untracked-files=no)" ]; then echo "note: uncommitted changes are not deployed (only commit ${SHA:0:7})"; fi

SSH=(ssh -o BatchMode=yes -o ConnectTimeout=10 -o StrictHostKeyChecking=accept-new)
[ -z "$SSH_KEY" ] || SSH+=(-i "$SSH_KEY")
# One remote shell, stopping at the first failure. sudo because the clone and the unit belong to root (see keo-server.service).
REMOTE="set -e; sudo git -C '$APP_DIR' fetch --quiet origin; sudo git -C '$APP_DIR' checkout --quiet --detach $SHA; sudo systemctl restart '$SERVICE'; sleep 2; echo \"service: \$(systemctl is-active '$SERVICE')\"; echo \"running: \$(sudo git -C '$APP_DIR' rev-parse --short HEAD)\"; sudo journalctl -u '$SERVICE' -n 15 --no-pager"

if [ "$DRY" = 1 ]; then
  echo "would run: ${SSH[*]} $SSH_TARGET <remote command>"; echo "remote command: $REMOTE"
  [ -z "$HOST_NAME" ] || echo "then wait for https://$HOST_NAME/.well-known/keo/host.json"
  exit 0
fi

echo "deploying ${SHA:0:7} to $SSH_TARGET ($SERVICE)"
"${SSH[@]}" "$SSH_TARGET" "$REMOTE"

if [ -n "$HOST_NAME" ]; then
  URL="https://$HOST_NAME/.well-known/keo/host.json"
  for i in 1 2 3 4 5 6 7 8; do
    CODE="$(curl -s -o /dev/null -m 8 -w '%{http_code}' "$URL" || true)"
    if [ "$CODE" = 200 ]; then echo "host answers: $URL -> 200"; exit 0; fi
    sleep 2
  done
  echo "the host did not answer 200 at $URL (last answer: ${CODE:-none}); read the log lines above" >&2
  exit 1
fi
echo "done (HOST_NAME not set: no check of the public address)"
