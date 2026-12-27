# cyberassistant-feeds

A daily mirror of the active phishing domains from
[Phishing.Database](https://github.com/Phishing-Database/Phishing.Database),
filtered for the CyberAssistant desktop app. Attribution and the upstream
license are in `NOTICE.md`.

## Files

- `phishing-domains.txt`: sorted, unique, lowercase hostnames, one per line, `\n`
  line endings.
- `phishing-domains.json`:
  `{"count": int, "generated_at": str, "source_last_modified": str|null, "sha256": str}`.
  `sha256` is the hex SHA-256 of the exact bytes of `phishing-domains.txt`.
  `generated_at` is UTC ISO-8601; `source_last_modified` is the upstream
  `Last-Modified` header as sent, or null.
- `.etag`: the source URL and its ETag, used for `If-None-Match` on the next run.
  Delete it to force a rebuild, for example after editing
  `excluded_platforms.txt` or `build_feed.py`.

## Building

`.github/workflows/update-feed.yml` runs daily at 03:17 UTC, and on demand.

    python build_feed.py --source-url URL --out DIR [--fallback-url URL] [--etag-file F]

Exit codes: 0 written, 3 source not modified, 1 failure. A failure leaves the
previous files in place.

The fallback URL is tried once, after a 10 second pause, only when the source
answers HTTP 403. The script uses the Python standard library only.

## Rules

- Lines that are not ASCII hostnames with at least one dot are dropped, as are
  IP addresses, comments and URLs.
- An entry that exactly matches a domain in `excluded_platforms.txt` is dropped.
  Its subdomains are kept.
- Limits (the app's own): 300,000 entries and 16 MB. Beyond either, the build
  fails and publishes nothing new. This is deliberate: a truncated list would
  silently lose an arbitrary part of the feed.

## Tests

The tests are offline and need pytest:

    python -m pytest
