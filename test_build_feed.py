"""Offline tests for build_feed.py: the fetch function is always faked."""

import hashlib
import http.client
import io
import json
import os
import re
import urllib.error

import pytest

import build_feed

PRIMARY = "https://primary.invalid/list.txt"
FALLBACK = "https://fallback.invalid/list.txt"
OUTPUTS = ("phishing-domains.txt", "phishing-domains.json")

# A small Public Suffix List in the real file's format (ICANN and PRIVATE).
FIXTURE_PSL = """\
// This Source Code Form is subject to the terms of the Mozilla Public
// ===BEGIN ICANN DOMAINS===
com
uk
co.uk
jp
*.kawasaki.jp
!city.kawasaki.jp
ck
*.ck
!www.ck
cn
公司.cn
// ===END ICANN DOMAINS===
// ===BEGIN PRIVATE DOMAINS===
github.io
r2.dev   trailing text after whitespace is ignored
appspot.com
blogspot.com
// ===END PRIVATE DOMAINS===
""".encode("utf-8")


@pytest.fixture(autouse=True)
def fixture_psl(tmp_path_factory, monkeypatch):
    """Every build uses the small fixture list unless a test passes its own."""
    path = tmp_path_factory.mktemp("psl") / "public_suffix_list.dat"
    path.write_bytes(FIXTURE_PSL)
    monkeypatch.setattr(build_feed, "DEFAULT_PSL", str(path))
    return path


class Fetch:
    """Returns the queued responses in order and records each call."""

    def __init__(self, *responses):
        self.responses = list(responses)
        self.calls = []

    def __call__(self, url, etag):
        self.calls.append((url, etag))
        response = self.responses.pop(0)
        if isinstance(response, BaseException):
            raise response
        return response


def ok(body, **headers):
    return build_feed.Response(200, {k.replace("_", "-"): v for k, v in headers.items()}, body)


def status(code):
    return build_feed.Response(code, {}, b"")


def run(tmp_path, fetch, *extra, sleeps=None):
    argv = ["--source-url", PRIMARY, "--out", str(tmp_path),
            "--etag-file", str(tmp_path / ".etag"), *extra]
    sleeps = [] if sleeps is None else sleeps
    return build_feed.main(argv, fetch=fetch, sleep=sleeps.append)


def lines(tmp_path):
    return (tmp_path / "phishing-domains.txt").read_bytes().decode("ascii").split("\n")[:-1]


def meta(tmp_path):
    return json.loads((tmp_path / "phishing-domains.json").read_bytes())


def snapshot(tmp_path):
    return {p.name: p.read_bytes() for p in tmp_path.iterdir()}


def seed(tmp_path):
    assert run(tmp_path, Fetch(ok(b"old.example\n", etag='"v1"'))) == 0
    return snapshot(tmp_path)


def test_normalises_and_dedups(tmp_path):
    body = b"# comment\r\n\r\n  Zeta.Example  \r\nalpha.example.\r\nALPHA.example\r\nzeta.example\r\n"
    assert run(tmp_path, Fetch(ok(body))) == 0
    assert (tmp_path / "phishing-domains.txt").read_bytes() == b"alpha.example\nzeta.example\n"


def test_drops_invalid_entries(tmp_path):
    longest = ".".join(["a" * 63, "b" * 63, "c" * 63, "d" * 61])  # 253 characters
    valid = ["a" * 63 + ".example", "xn--80ak6aa92e.com", "1-2.example", longest]
    invalid = [
        "a" * 64 + ".example", longest + "d", "nodot", "-a.example", "a-.example",
        "a..example", ".example.com", "under_score.example", "sp ace.example",
        "http://evil.example/x", "evil.example/path", "evil.example:80", "*.evil.example",
        "user@evil.example", "1.2.3.4", "999.1.1.1", "127.1", "::1", "[::1]",
        "bücher.example", "\u212aelvin.example", "evil.example..", "evil.example # note",
    ]
    body = "\n".join(valid + invalid).encode("utf-8") + b"\n\xff\xfe.example\n"
    assert run(tmp_path, Fetch(ok(body))) == 0
    assert lines(tmp_path) == sorted(valid)


def test_excluded_platform_root_dropped_subdomain_kept(tmp_path):
    body = (b"github.io\nevil.github.io\nGoogle.com\nsites.google.com\nevil.google.com\n"
            b"notgoogle.com\nwix.com\nwordpress.com\nbit.ly\nevil.wordpress.com\n")
    assert run(tmp_path, Fetch(ok(body))) == 0
    assert lines(tmp_path) == ["evil.github.io", "evil.google.com", "evil.wordpress.com",
                               "notgoogle.com"]


def write_rules(tmp_path, excluded=b"", psl=FIXTURE_PSL):
    rules = tmp_path.parent / (tmp_path.name + "-rules")
    rules.mkdir(exist_ok=True)
    (rules / "excluded.txt").write_bytes(excluded)
    (rules / "psl.dat").write_bytes(psl)
    return rules / "excluded.txt", rules / "psl.dat"


def test_public_suffix_entries_dropped_subdomains_kept(tmp_path):
    excluded, psl = write_rules(tmp_path)  # no exclusions: only the list decides
    body = "\n".join([
        "r2.dev", "evil.r2.dev", "appspot.com", "x.appspot.com", "github.io", "evil.github.io",
        "blogspot.com", "co.uk", "evil.co.uk", "foo.ck", "a.foo.ck", "www.ck",
        "foo.kawasaki.jp", "city.kawasaki.jp", "xn--55qx5d.cn", "evil.xn--55qx5d.cn",
        "notasuffix.dev", "evil.example",
    ]).encode("ascii") + b"\n"
    assert run(tmp_path, Fetch(ok(body)), "--excluded", str(excluded),
               "--public-suffix-list", str(psl)) == 0
    assert lines(tmp_path) == sorted([
        "evil.r2.dev", "x.appspot.com", "evil.github.io", "evil.co.uk", "a.foo.ck", "www.ck",
        "city.kawasaki.jp", "evil.xn--55qx5d.cn", "notasuffix.dev", "evil.example"])


def test_public_suffixes_rules():
    suffixes = build_feed.PublicSuffixes(FIXTURE_PSL)
    for host in ("co.uk", "r2.dev", "github.io", "foo.ck", "x.kawasaki.jp", "xn--55qx5d.cn"):
        assert suffixes.is_public_suffix(host), host
    for host in ("evil.co.uk", "evil.r2.dev", "www.ck", "city.kawasaki.jp", "a.foo.ck",
                 "kawasaki.jp", "example.com", "evil.xn--55qx5d.cn", "trailing"):
        assert not suffixes.is_public_suffix(host), host


def test_shipped_public_suffix_list_includes_the_private_section():
    with open(build_feed.__file__.replace("build_feed.py", "public_suffix_list.dat"), "rb") as f:
        data = f.read()
    assert b"===BEGIN PRIVATE DOMAINS===" in data and b"Mozilla Public" in data
    suffixes = build_feed.PublicSuffixes(data)
    for host in ("r2.dev", "github.io", "appspot.com", "blogspot.com", "co.uk", "foo.ck"):
        assert suffixes.is_public_suffix(host), host
    for host in ("evil.github.io", "google.com", "www.ck", "evil.r2.dev"):
        assert not suffixes.is_public_suffix(host), host


def test_only_public_suffixes_fails_like_an_empty_list(tmp_path):
    before = seed(tmp_path)
    assert run(tmp_path, Fetch(ok(b"co.uk\nr2.dev\n"))) == 1
    assert snapshot(tmp_path) == before


def seed_with_rules(tmp_path):
    excluded, psl = write_rules(tmp_path, b"wix.com\n")
    extra = ("--excluded", str(excluded), "--public-suffix-list", str(psl))
    assert run(tmp_path, Fetch(ok(b"old.example\n", etag='"v1"')), *extra) == 0
    fetch = Fetch(status(304))
    assert run(tmp_path, fetch, *extra) == 3
    assert fetch.calls == [(PRIMARY, '"v1"')]
    return excluded, psl, extra


@pytest.mark.parametrize("edited", ["excluded", "psl"])
def test_rule_edits_skip_the_saved_etag(tmp_path, edited):
    excluded, psl, extra = seed_with_rules(tmp_path)
    if edited == "excluded":
        excluded.write_bytes(b"wix.com\nold.example\n")
    else:
        psl.write_bytes(FIXTURE_PSL + b"old.example\n")
    fetch = Fetch(ok(b"old.example\nnew.example\n", etag='"v1"'))
    assert run(tmp_path, fetch, *extra) == 0
    assert fetch.calls == [(PRIMARY, None)]
    assert lines(tmp_path) == ["new.example"]
    fetch = Fetch(status(304))  # the new fingerprint is saved with the ETag
    assert run(tmp_path, fetch, *extra) == 3
    assert fetch.calls == [(PRIMARY, '"v1"')]


def test_script_edit_skips_the_saved_etag(tmp_path, monkeypatch):
    excluded, psl, extra = seed_with_rules(tmp_path)
    script = tmp_path.parent / (tmp_path.name + "-rules") / "build_feed.py"
    script.write_bytes(b"# edited\n")
    monkeypatch.setattr(build_feed, "__file__", str(script))
    fetch = Fetch(ok(b"old.example\n", etag='"v1"'))
    assert run(tmp_path, fetch, *extra) == 0
    assert fetch.calls == [(PRIMARY, None)]


def test_etag_file_without_fingerprint_is_ignored(tmp_path):
    seed(tmp_path)
    (tmp_path / ".etag").write_bytes(f"{PRIMARY}\n\"v1\"\n".encode("latin-1"))
    fetch = Fetch(ok(b"old.example\n", etag='"v1"'))
    assert run(tmp_path, fetch) == 0
    assert fetch.calls == [(PRIMARY, None)]



def test_shipped_exclusions_are_valid_and_cover_the_platforms():
    with open(build_feed.DEFAULT_EXCLUDED, encoding="ascii") as handle:
        entries = [line.strip() for line in handle
                   if line.strip() and not line.startswith("#")]
    assert entries == [build_feed.normalise(entry) for entry in entries]
    assert len(entries) == len(set(entries))
    assert {"google.com", "github.io", "googleusercontent.com", "blogspot.com",
            "microsoft.com", "amazonaws.com", "pages.dev", "web.app",
            "godaddysites.com", "wordpress.com", "wix.com", "sites.google.com",
            "docs.google.com", "drive.google.com", "forms.gle", "storage.googleapis.com",
            "firebasestorage.googleapis.com", "onedrive.live.com", "1drv.ms", "bit.ly",
            "t.co", "tinyurl.com", "000webhostapp.com", "appspot.com", "r2.dev",
            "ngrok-free.app"} <= set(entries)


def test_metadata_sha_matches_txt(tmp_path):
    response = ok(b"b.example\na.example\n", last_modified="Sat, 26 Dec 2026 10:20:30 GMT")
    assert run(tmp_path, Fetch(response)) == 0
    data = meta(tmp_path)
    assert set(data) == {"count", "generated_at", "source_last_modified", "sha256"}
    assert data["count"] == 2
    assert data["sha256"] == hashlib.sha256(
        (tmp_path / "phishing-domains.txt").read_bytes()).hexdigest()
    assert data["source_last_modified"] == "Sat, 26 Dec 2026 10:20:30 GMT"
    assert re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", data["generated_at"])


def test_missing_last_modified_is_null(tmp_path):
    assert run(tmp_path, Fetch(ok(b"a.example\n"))) == 0
    assert meta(tmp_path)["source_last_modified"] is None


def test_not_modified_leaves_outputs(tmp_path):
    before = seed(tmp_path)
    fetch = Fetch(status(304))
    assert run(tmp_path, fetch) == 3
    assert fetch.calls == [(PRIMARY, '"v1"')]
    assert snapshot(tmp_path) == before


@pytest.mark.parametrize("name", OUTPUTS)
def test_etag_not_sent_when_an_output_is_missing(tmp_path, name):
    seed(tmp_path)
    os.remove(tmp_path / name)
    fetch = Fetch(ok(b"old.example\n"))
    assert run(tmp_path, fetch) == 0
    assert fetch.calls == [(PRIMARY, None)]


def test_etag_not_sent_to_another_url(tmp_path):
    seed(tmp_path)
    fetch = Fetch(status(403), ok(b"new.example\n", etag='"f1"'))
    assert run(tmp_path, fetch, "--fallback-url", FALLBACK) == 0
    assert fetch.calls == [(PRIMARY, '"v1"'), (FALLBACK, None)]
    fetch = Fetch(status(403), status(304))
    assert run(tmp_path, fetch, "--fallback-url", FALLBACK) == 3
    assert fetch.calls == [(PRIMARY, None), (FALLBACK, '"f1"')]


def test_response_without_etag_forgets_the_old_one(tmp_path):
    seed(tmp_path)
    assert run(tmp_path, Fetch(ok(b"new.example\n"))) == 0
    assert not (tmp_path / ".etag").exists()


def test_fallback_on_403_after_pause(tmp_path):
    fetch, sleeps = Fetch(status(403), ok(b"a.example\n")), []
    assert run(tmp_path, fetch, "--fallback-url", FALLBACK, sleeps=sleeps) == 0
    assert [url for url, _ in fetch.calls] == [PRIMARY, FALLBACK]
    assert sleeps == [10]


@pytest.mark.parametrize("response", [
    status(403), status(404), status(500), ok(b""), ok(b"# only comments\nnodot\n"),
    ok(b"github.io\n"), OSError("boom"),
])
def test_failure_leaves_outputs_untouched(tmp_path, response):
    before = seed(tmp_path)
    fetch = Fetch(response)
    assert run(tmp_path, fetch) == 1
    assert len(fetch.calls) == 1
    assert snapshot(tmp_path) == before


@pytest.mark.parametrize("failure", [
    status(500), status(502), status(503), status(599),
    OSError("boom"), urllib.error.URLError("down"), TimeoutError("slow"),
    http.client.RemoteDisconnected("gone"), http.client.IncompleteRead(b""),
], ids=["500", "502", "503", "599", "oserror", "urlerror", "timeout", "disconnected",
        "incomplete"])
def test_fallback_on_server_error_or_network_failure_after_pause(tmp_path, failure):
    fetch, sleeps = Fetch(failure, ok(b"a.example\n")), []
    assert run(tmp_path, fetch, "--fallback-url", FALLBACK, sleeps=sleeps) == 0
    assert [url for url, _ in fetch.calls] == [PRIMARY, FALLBACK]
    assert sleeps == [10]
    assert lines(tmp_path) == ["a.example"]


@pytest.mark.parametrize("second", [status(503), OSError("boom"), status(404)])
def test_failed_fallback_leaves_outputs_untouched(tmp_path, second):
    before = seed(tmp_path)
    fetch, sleeps = Fetch(status(502), second), []
    assert run(tmp_path, fetch, "--fallback-url", FALLBACK, sleeps=sleeps) == 1
    assert (len(fetch.calls), sleeps) == (2, [10])
    assert snapshot(tmp_path) == before


@pytest.mark.parametrize("code", [400, 404, 410, 429])
def test_no_fallback_on_other_statuses(tmp_path, code):
    fetch, sleeps = Fetch(status(code)), []
    assert run(tmp_path, fetch, "--fallback-url", FALLBACK, sleeps=sleeps) == 1
    assert (len(fetch.calls), sleeps) == (1, [])


def test_redirect_away_from_https_does_not_fall_back(tmp_path):
    fetch, sleeps = Fetch(build_feed.BuildError("redirected away from https")), []
    assert run(tmp_path, fetch, "--fallback-url", FALLBACK, sleeps=sleeps) == 1
    assert (len(fetch.calls), sleeps) == (1, [])


def test_near_the_entry_limit_prints_a_workflow_warning(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(build_feed, "WARN_ENTRIES", 1)
    assert run(tmp_path, Fetch(ok(b"a.example\n"))) == 0
    assert "::warning::" not in capsys.readouterr().out
    assert run(tmp_path, Fetch(ok(b"a.example\nb.example\n"))) == 0
    out = capsys.readouterr().out
    assert "::warning::" in out and "2 domains" in out
    assert "a.example" not in out


def test_warning_threshold_is_below_the_limit():
    assert build_feed.WARN_ENTRIES == 450_000 < build_feed.MAX_ENTRIES


def test_rules_fingerprint_ignores_line_endings(tmp_path):
    lf, crlf = tmp_path / "lf.txt", tmp_path / "crlf.txt"
    lf.write_bytes(b"a.example\nb.example\n")
    crlf.write_bytes(b"a.example\r\nb.example\r\n")
    assert build_feed.rules_fingerprint([lf]) == build_feed.rules_fingerprint([crlf])
    other = tmp_path / "other.txt"
    other.write_bytes(b"a.example\n")
    assert build_feed.rules_fingerprint([lf]) != build_feed.rules_fingerprint([other])


def test_non_https_source_is_refused(tmp_path):
    fetch = Fetch()
    argv = ["--source-url", "http://primary.invalid/x", "--out", str(tmp_path)]
    assert build_feed.main(argv, fetch=fetch) == 1
    assert fetch.calls == []


@pytest.mark.parametrize("limit, value", [("MAX_ENTRIES", 1), ("MAX_BYTES", 12)])
def test_over_limit_fails_instead_of_truncating(tmp_path, monkeypatch, limit, value):
    before = seed(tmp_path)
    monkeypatch.setattr(build_feed, limit, value)
    assert run(tmp_path, Fetch(ok(b"a.example\nb.example\n"))) == 1
    assert snapshot(tmp_path) == before


def test_limits_match_the_backend():
    assert (build_feed.MAX_ENTRIES, build_feed.MAX_BYTES) == (500_000, 16 * 1024 * 1024)


@pytest.mark.parametrize("failing", OUTPUTS)
def test_failed_replace_leaves_outputs_untouched(tmp_path, monkeypatch, failing):
    before = seed(tmp_path)
    real, failed = os.replace, []

    def replace(src, dst):
        if os.path.basename(dst) == failing and not failed:
            failed.append(dst)
            raise OSError("disk")
        real(src, dst)

    monkeypatch.setattr(build_feed.os, "replace", replace)
    assert run(tmp_path, Fetch(ok(b"new.example\n", etag='"v2"'))) == 1
    assert failed
    assert snapshot(tmp_path) == before


def test_logs_carry_no_hosts(tmp_path, capsys):
    assert run(tmp_path, Fetch(ok(b"secret-host.example\n"))) == 0
    assert run(tmp_path, Fetch(OSError("secret-host.example"))) == 1
    captured = capsys.readouterr()
    assert "secret-host" not in captured.out + captured.err


class Reply:
    def __init__(self, body, headers):
        self.status, self.headers, self._body = 200, headers, io.BytesIO(body)
        self.read = self._body.read

    def geturl(self):
        return PRIMARY

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def test_http_fetch_sends_headers_and_reads_body(monkeypatch):
    seen = []

    def urlopen(request, timeout):
        seen.append(request)
        return Reply(b"a.example\n", {"ETag": '"v2"', "Content-Length": "10"})

    monkeypatch.setattr(build_feed.urllib.request, "urlopen", urlopen)
    response = build_feed.http_fetch(PRIMARY, '"v1"')
    assert (response.status, response.body) == (200, b"a.example\n")
    assert response.headers["etag"] == '"v2"'
    assert seen[0].get_header("User-agent") == "cyberassistant-feeds"
    assert seen[0].get_header("If-none-match") == '"v1"'


@pytest.mark.parametrize("code", [304, 403])
def test_http_fetch_returns_error_statuses(monkeypatch, code):
    def urlopen(request, timeout):
        raise urllib.error.HTTPError(PRIMARY, code, "x", {}, None)

    monkeypatch.setattr(build_feed.urllib.request, "urlopen", urlopen)
    assert build_feed.http_fetch(PRIMARY, None).status == code


@pytest.mark.parametrize("headers, cap", [({"Content-Length": "99"}, 1000), ({}, 5)])
def test_http_fetch_rejects_truncated_or_huge_bodies(monkeypatch, headers, cap):
    monkeypatch.setattr(build_feed, "MAX_SOURCE_BYTES", cap)
    monkeypatch.setattr(build_feed.urllib.request, "urlopen",
                        lambda request, timeout: Reply(b"a.example\n", headers))
    with pytest.raises(build_feed.BuildError):
        build_feed.http_fetch(PRIMARY, None)
