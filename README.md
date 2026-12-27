# cyberassistant-feeds

A daily mirror of the active phishing domains from
[Phishing.Database](https://github.com/Phishing-Database/Phishing.Database),
filtered for the CyberAssistant desktop app. Attribution and the upstream
licenses (Phishing.Database, MIT; Public Suffix List, MPL-2.0) are in `NOTICE.md`.

## Files

- `phishing-domains.txt`: sorted, unique, lowercase hostnames, one per line, `\n`
  line endings.
- `phishing-domains.json`:
  `{"count": int, "generated_at": str, "source_last_modified": str|null, "sha256": str}`.
  `sha256` is the hex SHA-256 of the exact bytes of `phishing-domains.txt`.
  `generated_at` is UTC ISO-8601; `source_last_modified` is the upstream
  `Last-Modified` header as sent, or null.
- `.etag`: the source URL, its ETag, and a SHA-256 fingerprint of
  `excluded_platforms.txt`, `public_suffix_list.dat` and `build_feed.py`. The
  ETag is sent as `If-None-Match` on the next run only while the fingerprint is
  unchanged, so editing any of those files forces a full rebuild. Delete the
  file to force a rebuild by hand. Line endings (CRLF or LF) do not change the
  fingerprint.
- `heartbeat.txt`: a UTC timestamp, rewritten only to keep the scheduled
  workflow active (see below).
- `public_suffix_list.dat`: a vendored copy of the Public Suffix List (ICANN and
  PRIVATE sections). The build never downloads it. To refresh it, replace it
  with https://publicsuffix.org/list/public_suffix_list.dat and commit.

## Building

`.github/workflows/update-feed.yml` runs daily at 03:17 UTC, and on demand. It:

1. runs the test suite (`pytest`, pinned version), so a broken `build_feed.py`,
   rule file or `publish.sh` never publishes anything;
2. runs `build_feed.py`;
3. runs `publish.sh`, which commits the outputs as `github-actions[bot]` when they
   changed and pushes. If `main` moved during the run (for example a manual
   push), the push is rejected; the script then runs `git pull --rebase` and
   pushes again, 3 tries in all, and otherwise fails the job.

The actions are pinned to full commit SHAs, with the release tag in a comment.
To update one, look up the new tag's commit with
`git ls-remote https://github.com/actions/checkout refs/tags/vX.Y.Z` and replace
both the SHA and the comment.

**Keeping the schedule alive.** GitHub disables scheduled workflows in a public
repository after 60 days without repository activity, and the feed is only
committed when the list changes. When nothing changed and the last commit is
more than 50 days old, `publish.sh` commits `heartbeat.txt` instead ("Keep the
scheduled workflow active"). A heartbeat needs a run that reaches the publish
step, so a workflow that has failed for weeks can still be disabled: check the
Actions tab now and then, and re-enable the workflow there if needed.

    python build_feed.py --source-url URL --out DIR [--fallback-url URL] [--etag-file F]
        [--excluded FILE] [--public-suffix-list FILE]

Exit codes: 0 written, 3 source not modified, 1 failure. A failure leaves the
previous files in place.

The fallback URL is tried once, after a 10 second pause, when the source answers
HTTP 403 or 5xx or cannot be reached (network error or timeout). Other statuses
(for example 404) fail the build. The script uses the Python standard library
only. Above 450,000 domains it prints a GitHub Actions `::warning::` so the list
is noticed before it reaches the 500,000 limit.

## Rules

- Lines that are not ASCII hostnames with at least one dot are dropped, as are
  IP addresses, comments and URLs.
- An entry that is itself a public suffix under the full Public Suffix List
  (PRIVATE section included, for example `github.io`, `r2.dev`, `appspot.com`)
  is dropped. Exact, wildcard (`*.x`) and exception (`!x`) rules apply. Its
  subdomains are kept (`evil.github.io` stays).
- An entry that exactly matches a host in `excluded_platforms.txt` is dropped.
  Its subdomains are kept. The file lists big shared platforms and shared hosts
  that the Public Suffix List does not cover (for example `wordpress.com`,
  `wix.com`, `sites.google.com`, `bit.ly`).
- Limits (the app's own): 500,000 entries and 16 MB. Beyond either, the build
  fails and publishes nothing new. This is deliberate: a truncated list would
  silently lose an arbitrary part of the feed.

## Tests

The tests are offline and need pytest. `test_publish.py` also needs `bash` and
`git` (it pushes to a temporary local bare repository) and is skipped without them.

    python -m pytest
