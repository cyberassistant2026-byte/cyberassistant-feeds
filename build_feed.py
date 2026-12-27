#!/usr/bin/env python3
"""Build phishing-domains.txt and phishing-domains.json from a domain list.

Standard library only. Exit codes: 0 written, 3 upstream not modified,
1 failure (the previous outputs and ETag file are left as they were).
Messages carry counts, statuses and error names only, never a listed host.
"""

import argparse
import collections
import datetime
import hashlib
import http.client
import ipaddress
import json
import os
import re
import sys
import tempfile
import time
import urllib.error
import urllib.request

USER_AGENT = "cyberassistant-feeds"
LIST_NAME = "phishing-domains.txt"
META_NAME = "phishing-domains.json"
_HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_EXCLUDED = os.path.join(_HERE, "excluded_platforms.txt")
# A vendored copy of https://publicsuffix.org/list/public_suffix_list.dat (MPL-2.0).
DEFAULT_PSL = os.path.join(_HERE, "public_suffix_list.dat")

# The CyberAssistant backend refuses a list beyond these two limits.
MAX_ENTRIES = 500_000
MAX_BYTES = 16 * 1024 * 1024
# Above this many domains the build still succeeds but prints a GitHub Actions
# warning, so the owner sees the list approaching MAX_ENTRIES before it fails.
WARN_ENTRIES = 450_000

# Upstream download cap, larger than the output cap because lines are filtered.
MAX_SOURCE_BYTES = 64 * 1024 * 1024
TIMEOUT_SECONDS = 60
PAUSE_SECONDS = 10

EXIT_OK = 0
EXIT_FAILED = 1
EXIT_NOT_MODIFIED = 3

_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")

# headers: dict with lowercase names.
Response = collections.namedtuple("Response", "status headers body")


class BuildError(Exception):
    """A reason the feed cannot be built; the message is safe to print."""


def normalise(line):
    """The lowercase hostname on ``line``, or None when it is not a valid one."""
    host = line.strip()
    # Checked before lower(), which maps some non-ASCII letters to ASCII.
    if not host.isascii():
        return None
    host = host.lower()
    if host.endswith("."):
        host = host[:-1]
    if len(host) > 253:
        return None
    labels = host.split(".")
    if len(labels) < 2 or not all(_LABEL.fullmatch(label) for label in labels):
        return None
    # No top-level domain is numeric, so this is an IP address or a short form of one.
    if labels[-1].isdigit():
        return None
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return host
    return None


def parse_domains(data):
    """The set of valid hostnames in ``data`` (bytes); other lines are ignored."""
    found = set()
    for line in data.decode("utf-8", errors="replace").splitlines():
        host = normalise(line)
        if host is not None:
            found.add(host)
    return found


def load_excluded(path):
    with open(path, "rb") as handle:
        return parse_domains(handle.read())


class PublicSuffixes:
    """The rules of a Public Suffix List (ICANN and PRIVATE sections alike)."""

    def __init__(self, data):
        self.exact, self.wildcard, self.exception = set(), set(), set()
        for line in data.decode("utf-8").splitlines():
            rule = line.strip().split()[0] if line.strip() else ""
            if not rule or rule.startswith("//"):
                continue
            target = self.exact
            if rule.startswith("!"):
                target, rule = self.exception, rule[1:]
            elif rule.startswith("*."):
                target, rule = self.wildcard, rule[2:]
            target.add(_ascii_rule(rule))

    def is_public_suffix(self, host):
        """True when ``host`` (lowercase ASCII) is itself a public suffix.

        Exact rules match the host; ``*.x`` matches any single label before
        ``x``; ``!host`` exceptions win. Subdomains of a suffix are not suffixes.
        """
        if host in self.exception:
            return False
        if host in self.exact:
            return True
        _, _, parent = host.partition(".")
        return bool(parent) and parent in self.wildcard


def _ascii_rule(rule):
    """The rule in the ASCII (punycode) form that ``normalise`` keeps."""
    rule = rule.lower()
    if rule.isascii():
        return rule
    try:
        return rule.encode("idna").decode("ascii")
    except UnicodeError:
        return rule  # never equal to an ASCII host


def load_public_suffixes(path):
    with open(path, "rb") as handle:
        return PublicSuffixes(handle.read())


def rules_fingerprint(paths):
    """SHA-256 over the files whose edits must force a full rebuild.

    CRLF is read as LF, so a Windows checkout (core.autocrlf) gives the same
    fingerprint as the Linux runner.
    """
    digest = hashlib.sha256()
    for path in paths:
        data = (_read_bytes(path) or b"").replace(b"\r\n", b"\n")
        digest.update(hashlib.sha256(data).digest())
    return digest.hexdigest()


def _fallback_worthy(response):
    """True when the primary source refused (403) or failed (5xx)."""
    return response.status == 403 or 500 <= response.status <= 599


def http_fetch(url, etag):
    """GET ``url``; HTTP error statuses (including 304) are returned, not raised."""
    headers = {"User-Agent": USER_AGENT}
    if etag:
        headers["If-None-Match"] = etag
    request = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=TIMEOUT_SECONDS) as reply:
            if not reply.geturl().startswith("https://"):
                raise BuildError("redirected away from https")
            body = reply.read(MAX_SOURCE_BYTES + 1)
            names = {name.lower(): value for name, value in reply.headers.items()}
            status = reply.status
    except urllib.error.HTTPError as error:
        return Response(error.code, {}, b"")
    if len(body) > MAX_SOURCE_BYTES:
        raise BuildError("source is too large")
    length = names.get("content-length")
    if length is not None and length.isdigit() and int(length) != len(body):
        raise BuildError("source download is incomplete")
    return Response(status, names, body)


def _read_bytes(path):
    try:
        with open(path, "rb") as handle:
            return handle.read()
    except FileNotFoundError:
        return None


def _saved_etag(etag_file, url, out, fingerprint):
    """The ETag saved for ``url``; None if either output is missing or the
    rules (exclusions, Public Suffix List, this script) changed since."""
    if not etag_file or not all(os.path.isfile(os.path.join(out, name))
                                for name in (LIST_NAME, META_NAME)):
        return None
    lines = (_read_bytes(etag_file) or b"").decode("latin-1").splitlines()
    if len(lines) != 3 or lines[0] != url or lines[2] != fingerprint:
        return None
    return lines[1]


def _write_temp(path, data):
    fd, temp = tempfile.mkstemp(suffix=".tmp", dir=os.path.dirname(os.path.abspath(path)))
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
    except BaseException:
        os.remove(temp)
        raise
    return temp


def write_all(files):
    """Replace every ``(path, data)`` pair, or none; ``data`` None deletes.

    All data is written to temporary files first; if a replace then fails, the
    files already replaced get their previous contents back.
    """
    old = [(path, _read_bytes(path)) for path, _ in files]
    temps, done = [], 0
    try:
        for path, data in files:
            temps.append(None if data is None else _write_temp(path, data))
        for (path, _), temp in zip(files, temps):
            if temp is not None:
                os.replace(temp, path)
            elif os.path.exists(path):
                os.remove(path)
            done += 1
    except BaseException:
        for path, data in old[:done]:
            if data is not None:
                os.replace(_write_temp(path, data), path)
            elif os.path.exists(path):
                os.remove(path)
        raise
    finally:
        for temp in temps:
            if temp is not None and os.path.exists(temp):
                os.remove(temp)


def build(args, fetch, sleep):
    urls = [url for url in (args.source_url, args.fallback_url) if url]
    if not all(url.startswith("https://") for url in urls):
        raise BuildError("source URLs must use https")
    excluded = load_excluded(args.excluded)
    suffixes = load_public_suffixes(args.public_suffix_list)
    fingerprint = rules_fingerprint([args.excluded, args.public_suffix_list,
                                     os.path.abspath(__file__)])

    url = urls[0]
    try:
        response = fetch(url, _saved_etag(args.etag_file, url, args.out, fingerprint))
    except (OSError, http.client.HTTPException) as error:
        # Network failures (URLError and TimeoutError are OSErrors).
        if len(urls) < 2:
            raise
        response = None
        reason = type(error).__name__
    else:
        reason = f"HTTP {response.status}"
    if len(urls) > 1 and (response is None or _fallback_worthy(response)):
        print(f"primary source failed ({reason}); trying the fallback", file=sys.stderr)
        sleep(PAUSE_SECONDS)
        url = urls[1]
        response = fetch(url, _saved_etag(args.etag_file, url, args.out, fingerprint))
    if response.status == 304:
        print("source not modified")
        return EXIT_NOT_MODIFIED
    if response.status != 200:
        raise BuildError(f"source answered HTTP {response.status}")

    domains = sorted(host for host in parse_domains(response.body) - excluded
                     if not suffixes.is_public_suffix(host))
    if not domains:
        raise BuildError("no valid domains in the source")
    if len(domains) > MAX_ENTRIES:
        raise BuildError(f"{len(domains)} domains exceed the limit of {MAX_ENTRIES}")
    listing = "".join(host + "\n" for host in domains).encode("ascii")
    if len(listing) > MAX_BYTES:
        raise BuildError(f"{len(listing)} bytes exceed the limit of {MAX_BYTES}")

    now = datetime.datetime.now(datetime.timezone.utc)
    meta = {
        "count": len(domains),
        "generated_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "source_last_modified": response.headers.get("last-modified"),
        "sha256": hashlib.sha256(listing).hexdigest(),
    }
    files = [
        (os.path.join(args.out, LIST_NAME), listing),
        (os.path.join(args.out, META_NAME), (json.dumps(meta, indent=2) + "\n").encode("utf-8")),
    ]
    if args.etag_file:
        etag = response.headers.get("etag")
        files.append((args.etag_file,
                      f"{url}\n{etag}\n{fingerprint}\n".encode("latin-1") if etag else None))
    os.makedirs(args.out, exist_ok=True)
    write_all(files)
    print(f"wrote {len(domains)} domains")
    if len(domains) > WARN_ENTRIES:
        print(f"::warning::{len(domains)} domains, close to the limit of {MAX_ENTRIES}")
    return EXIT_OK


def main(argv=None, fetch=http_fetch, sleep=time.sleep):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--source-url", required=True)
    parser.add_argument("--fallback-url", help="tried once if the source answers HTTP 403 or 5xx, or cannot be reached")
    parser.add_argument("--out", required=True, help="output folder")
    parser.add_argument("--etag-file", help="keeps the ETag between runs")
    parser.add_argument("--excluded", default=DEFAULT_EXCLUDED)
    parser.add_argument("--public-suffix-list", default=DEFAULT_PSL)
    args = parser.parse_args(argv)
    try:
        return build(args, fetch, sleep)
    except BuildError as error:
        print(f"error: {error}", file=sys.stderr)
    except Exception as error:
        print(f"error: {type(error).__name__}", file=sys.stderr)
    return EXIT_FAILED


if __name__ == "__main__":
    sys.exit(main())
