#!/usr/bin/env bash
# Commit and push the feed that build_feed.py wrote. Run from the repository root.
#
# - Commits phishing-domains.txt, phishing-domains.json and .etag when they changed.
# - When nothing changed and the last commit is older than HEARTBEAT_DAYS (50),
#   commits heartbeat.txt (a UTC timestamp) instead. GitHub disables scheduled
#   workflows in a public repository after 60 days without activity, and the feed
#   is only committed when the list changes.
# - If main moved during the run, the push is rejected: rebase on the new main and
#   push again, PUSH_TRIES (3) times in all, then fail.
set -euo pipefail

HEARTBEAT_DAYS="${HEARTBEAT_DAYS:-50}"
PUSH_TRIES="${PUSH_TRIES:-3}"
PUSH_PAUSE="${PUSH_PAUSE:-5}"

git config user.name "github-actions[bot]"
git config user.email "41898282+github-actions[bot]@users.noreply.github.com"
branch="$(git rev-parse --abbrev-ref HEAD)"

for file in phishing-domains.txt phishing-domains.json .etag; do
  if [ -f "$file" ] || git ls-files --error-unmatch "$file" >/dev/null 2>&1; then
    git add -- "$file"
  fi
done

message="Update phishing feed"
if git diff --cached --quiet; then
  last="$(git log -1 --format=%ct)"
  now="$(date +%s)"
  if [ $(( now - last )) -lt $(( HEARTBEAT_DAYS * 24 * 60 * 60 )) ]; then
    echo "nothing to commit"
    exit 0
  fi
  date -u +%Y-%m-%dT%H:%M:%SZ > heartbeat.txt
  git add -- heartbeat.txt
  message="Keep the scheduled workflow active"
fi
git commit -q -m "$message"

try=1
while true; do
  if git push -q origin "HEAD:$branch"; then
    echo "pushed: $message"
    exit 0
  fi
  if [ "$try" -ge "$PUSH_TRIES" ]; then
    echo "push failed after $PUSH_TRIES tries" >&2
    exit 1
  fi
  echo "push rejected (try $try of $PUSH_TRIES); rebasing on the new $branch" >&2
  sleep $(( try * PUSH_PAUSE ))
  git pull -q --rebase origin "$branch"
  try=$(( try + 1 ))
done
