"""Checks on the workflow file's text (offline; no YAML library needed)."""

import pathlib
import re

WORKFLOW = pathlib.Path(__file__).resolve().parent / ".github" / "workflows" / "update-feed.yml"


def text():
    return WORKFLOW.read_text(encoding="utf-8")


def test_actions_are_pinned_to_full_commit_shas():
    uses = re.findall(r"^\s*-?\s*uses:\s*(\S+)(.*)$", text(), flags=re.M)
    assert uses
    for ref, rest in uses:
        assert re.fullmatch(r"[\w.-]+/[\w.-]+@[0-9a-f]{40}", ref), ref
        assert re.fullmatch(r"\s+# v\d+(\.\d+)*", rest), rest


def test_tests_run_before_the_build_and_the_publish():
    body = text()
    order = [body.index(f"- name: {name}") for name in
             ("Run the tests", "Build the feed", "Publish")]
    assert order == sorted(order)
    tests = body[order[0]:order[1]]
    assert re.search(r"pip install .*pytest==\d+\.\d+\.\d+", tests)
    assert "python -m pytest" in tests


def test_publish_uses_the_tested_script():
    publish = text()[text().index("- name: Publish"):]
    assert "bash publish.sh" in publish
    assert "git push" not in text()


def test_fallback_source_is_configured():
    assert "--fallback-url https://raw.githubusercontent.com/" in text()


def test_schedule_and_permissions_unchanged():
    body = text()
    assert 'cron: "17 3 * * *"' in body
    assert "workflow_dispatch:" in body
    assert re.search(r"permissions:\s*\n\s*contents: write", body)
