"""Offline tests for publish.sh against a local bare repository (needs bash and git)."""

import os
import pathlib
import re
import shutil
import subprocess
import time

import pytest

HERE = pathlib.Path(__file__).resolve().parent
SCRIPT = HERE / "publish.sh"
BASH = shutil.which("bash")
GIT = shutil.which("git")
DAY = 24 * 60 * 60

pytestmark = pytest.mark.skipif(not (BASH and GIT), reason="needs bash and git")


@pytest.fixture
def env(tmp_path):
    values = dict(os.environ)
    values.update({
        "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_AUTHOR_NAME": "test", "GIT_AUTHOR_EMAIL": "test@example.invalid",
        "GIT_COMMITTER_NAME": "test", "GIT_COMMITTER_EMAIL": "test@example.invalid",
        "PUSH_PAUSE": "0",
    })
    for name in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE"):
        values.pop(name, None)
    return values


def git(cwd, env, *args, age_days=None):
    run_env = dict(env)
    if age_days is not None:
        stamp = f"@{int(time.time() - age_days * DAY)} +0000"
        run_env.update(GIT_AUTHOR_DATE=stamp, GIT_COMMITTER_DATE=stamp)
    done = subprocess.run([GIT, *args], cwd=cwd, env=run_env, capture_output=True, text=True)
    assert done.returncode == 0, done.stderr
    return done.stdout.strip()


def make_repos(tmp_path, env, age_days):
    """A bare remote with one commit ``age_days`` old, and a clone of it."""
    remote, work = tmp_path / "remote.git", tmp_path / "work"
    git(tmp_path, env, "init", "-q", "--bare", "-b", "main", str(remote))
    git(tmp_path, env, "clone", "-q", str(remote), str(work))
    git(work, env, "checkout", "-q", "-b", "main")
    (work / "README.md").write_text("feed\n")
    git(work, env, "add", "README.md")
    git(work, env, "commit", "-q", "-m", "Initial", age_days=age_days)
    git(work, env, "push", "-q", "-u", "origin", "main")
    return remote, work


def publish(work, env):
    # Without the test identity, so the script's own bot identity is used.
    run_env = {k: v for k, v in env.items() if not k.startswith(("GIT_AUTHOR_", "GIT_COMMITTER_"))}
    return subprocess.run([BASH, str(SCRIPT)], cwd=work, env=run_env, capture_output=True,
                          text=True)


def write_feed(work, text="a.example\n"):
    (work / "phishing-domains.txt").write_text(text)
    (work / "phishing-domains.json").write_text('{"count": 1}\n')


def remote_subjects(remote, env):
    return git(remote, env, "log", "--format=%s", "main").splitlines()


def test_changed_feed_is_committed_and_pushed(tmp_path, env):
    remote, work = make_repos(tmp_path, env, age_days=1)
    write_feed(work)
    done = publish(work, env)
    assert done.returncode == 0, done.stderr
    assert remote_subjects(remote, env) == ["Update phishing feed", "Initial"]
    files = git(remote, env, "ls-tree", "--name-only", "main").splitlines()
    assert sorted(files) == ["README.md", "phishing-domains.json", "phishing-domains.txt"]
    author = git(remote, env, "log", "-1", "--format=%an <%ae>", "main")
    assert author == "github-actions[bot] <41898282+github-actions[bot]@users.noreply.github.com>"


def test_nothing_changed_recently_makes_no_commit(tmp_path, env):
    remote, work = make_repos(tmp_path, env, age_days=49)
    done = publish(work, env)
    assert done.returncode == 0, done.stderr
    assert remote_subjects(remote, env) == ["Initial"]


def test_nothing_changed_for_50_days_writes_a_heartbeat(tmp_path, env):
    remote, work = make_repos(tmp_path, env, age_days=51)
    done = publish(work, env)
    assert done.returncode == 0, done.stderr
    assert remote_subjects(remote, env) == ["Keep the scheduled workflow active", "Initial"]
    changed = git(remote, env, "show", "--name-only", "--format=", "main").splitlines()
    assert changed == ["heartbeat.txt"]
    stamp = git(remote, env, "show", "main:heartbeat.txt")
    assert re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", stamp)
    # The heartbeat is itself a commit, so the next run has nothing to do.
    assert publish(work, env).returncode == 0
    assert len(remote_subjects(remote, env)) == 2


def test_push_rejected_because_main_moved_is_rebased_and_retried(tmp_path, env):
    remote, work = make_repos(tmp_path, env, age_days=1)
    other = tmp_path / "other"
    git(tmp_path, env, "clone", "-q", str(remote), str(other))
    (other / "README.md").write_text("feed, edited by hand\n")
    git(other, env, "commit", "-q", "-am", "Edit README")
    git(other, env, "push", "-q", "origin", "main")

    write_feed(work)
    done = publish(work, env)
    assert done.returncode == 0, done.stderr
    assert remote_subjects(remote, env) == ["Update phishing feed", "Edit README", "Initial"]
    assert git(remote, env, "show", "main:README.md") == "feed, edited by hand"


def test_push_gives_up_after_three_tries(tmp_path, env):
    remote, work = make_repos(tmp_path, env, age_days=1)
    hook = remote / "hooks" / "pre-receive"
    hook.parent.mkdir(exist_ok=True)
    hook.write_bytes(b"#!/bin/sh\necho try >> tries.log\nexit 1\n")
    hook.chmod(0o755)
    write_feed(work)
    done = publish(work, env)
    assert done.returncode != 0
    assert (remote / "tries.log").read_text().split() == ["try"] * 3
    assert "push failed after 3 tries" in done.stderr
    assert remote_subjects(remote, env) == ["Initial"]
