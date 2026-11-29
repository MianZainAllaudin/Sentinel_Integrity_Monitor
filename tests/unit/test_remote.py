import base64
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from sentinel import application, remote, tracking
from sentinel.config.settings import AppSettings

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="git is not installed")


def git(cwd, *args):
    subprocess.run(
        ["git", "-c", "user.name=T", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false", *args],
        cwd=cwd, check=True, capture_output=True, text=True,
    )


@pytest.fixture()
def repo(tmp_path, monkeypatch):
    """A local 'remote' (bare repo) with a work clone, reachable through a file:// URL."""
    monkeypatch.setenv(remote.ALLOW_FILE_ENV, "1")
    work, bare = tmp_path / "work", tmp_path / "remote.git"
    work.mkdir()
    git(work, "init", "-q")
    git(work, "checkout", "-q", "-b", "main")
    (work / "a.txt").write_text("one", encoding="utf-8")
    (work / "package.json").write_text("{}", encoding="utf-8")
    git(work, "add", "-A")
    git(work, "commit", "-q", "-m", "first")
    git(tmp_path, "init", "-q", "--bare", str(bare))
    git(bare, "symbolic-ref", "HEAD", "refs/heads/main")      # like GitHub: HEAD names the default branch
    git(work, "remote", "add", "origin", str(bare))
    git(work, "push", "-q", "origin", "main")
    return work, bare, bare.as_uri()


def commit_all(work, message, push="--no-force"):
    git(work, "add", "-A")
    git(work, "commit", "-q", "-m", message)
    git(work, "push", "-q", "origin", "main", *([] if push == "--no-force" else ["--force"]))


def track(tmp_path, url, branch="main"):
    base = tmp_path / "state"
    settings = AppSettings(state_dir=base, hmac_key=base64.b64decode(base64.b64encode(os.urandom(32))))
    mirror, actual, commit = remote.ensure_mirror(base, url, branch)
    state = tracking.state_dir_for(base, mirror)
    state.mkdir(parents=True, exist_ok=True)
    remote.write_remote_files(state, url, actual, commit)
    ms = tracking.settings_for_root(settings, mirror)
    assert application.initialize(mirror, ms).success
    return mirror, ms, state


def codes(result):
    return sorted(e.code for e in result.errors)


def test_clone_baseline_then_remote_change_is_detected(repo, tmp_path):
    work, _, url = repo
    mirror, ms, state = track(tmp_path, url)
    baseline = json.loads((ms.state_dir / "baseline.json").read_text())
    files = baseline["payload"]["files"] if "payload" in baseline else baseline["files"]
    assert sorted(files) == ["a.txt", "package.json"]          # no .git internals in the baseline
    assert application.verify(mirror, ms).status == "CLEAN"

    (work / "a.txt").write_text("two", encoding="utf-8")
    (work / "b.txt").write_text("new", encoding="utf-8")
    (work / "package.json").write_text('{"scripts":{"postinstall":"evil"}}', encoding="utf-8")
    commit_all(work, "second")
    result = application.verify(mirror, ms)
    assert result.status == "CHANGED"
    assert sorted((c.status.value if hasattr(c.status, "value") else c.status, c.path) for c in result.changes) == [
        ("ADDED", "b.txt"), ("MODIFIED", "a.txt"), ("MODIFIED", "package.json"),
    ]
    assert [c.severity for c in result.changes if c.path == "package.json"] == ["HIGH"]
    info = remote.load_remote(state)
    assert info["latest_commit"] != info["baseline_commit"]

    application.accept(mirror, "s", ms)                         # accepting records the new commit
    info = remote.load_remote(state)
    assert info["latest_commit"] == info["baseline_commit"]
    assert application.verify(mirror, ms).status == "CLEAN"


def test_force_push_is_reported_as_history_rewritten(repo, tmp_path):
    work, _, url = repo
    (work / "a.txt").write_text("two", encoding="utf-8")
    commit_all(work, "second")
    mirror, ms, state = track(tmp_path, url)                    # baseline taken at "second"
    git(work, "reset", "-q", "--hard", "HEAD~1")                # rewrite history
    (work / "a.txt").write_text("rewritten", encoding="utf-8")
    commit_all(work, "replacement", push="--force")
    result = application.verify(mirror, ms)
    assert result.status == "ERROR" and "HISTORY_REWRITTEN" in codes(result)
    assert any(c.path == "a.txt" for c in result.changes)
    events = [json.loads(l) for l in (ms.state_dir / "audit.jsonl").read_text().splitlines()]
    sync = [e for e in events if e["event_type"] == "REMOTE_SYNC"][-1]
    assert sync["payload"]["history_rewritten"] is True


def test_normal_new_commits_are_not_flagged_as_rewritten(repo, tmp_path):
    work, _, url = repo
    mirror, ms, _ = track(tmp_path, url)
    (work / "a.txt").write_text("two", encoding="utf-8")
    commit_all(work, "second")
    assert "HISTORY_REWRITTEN" not in codes(application.verify(mirror, ms))


def test_repository_cannot_hide_files_with_its_own_sentinelignore(repo, tmp_path):
    work, _, url = repo
    mirror, ms, _ = track(tmp_path, url)
    (work / ".sentinelignore").write_text("secret.txt\nmalware.sh\n", encoding="utf-8")
    (work / "secret.txt").write_text("x", encoding="utf-8")
    (work / "malware.sh").write_text("x", encoding="utf-8")
    commit_all(work, "sneaky")
    result = application.verify(mirror, ms)
    assert sorted(c.path for c in result.changes) == [".sentinelignore", "malware.sh", "secret.txt"]


def test_local_tampering_of_the_mirror_is_undone_by_the_sync(repo, tmp_path):
    work, _, url = repo
    mirror, ms, _ = track(tmp_path, url)
    (mirror / "a.txt").write_text("tampered locally", encoding="utf-8")
    (mirror / "junk.txt").write_text("x", encoding="utf-8")
    assert application.verify(mirror, ms).status == "CLEAN"     # the mirror always equals the remote


def test_unreachable_remote_is_an_error_and_keeps_the_mirror(repo, tmp_path):
    work, bare, url = repo
    mirror, ms, _ = track(tmp_path, url)
    remote._force_rmtree(bare)
    result = application.verify(mirror, ms)
    assert result.status == "ERROR" and "REMOTE_GIT_FAILED" in codes(result)
    assert (mirror / "a.txt").exists()


def test_rebaseline_resyncs_and_records_the_commit(repo, tmp_path):
    work, _, url = repo
    mirror, ms, state = track(tmp_path, url)
    (work / "a.txt").write_text("two", encoding="utf-8")
    commit_all(work, "second")
    assert application.initialize(mirror, ms).success           # re-baseline pulls the latest first
    assert (mirror / "a.txt").read_text() == "two"
    info = remote.load_remote(state)
    assert info["baseline_commit"] == info["latest_commit"]
    assert application.verify(mirror, ms).status == "CLEAN"


def test_ensure_mirror_is_idempotent_and_branch_defaults(repo, tmp_path):
    _, _, url = repo
    base = tmp_path / "state"
    m1, b1, c1 = remote.ensure_mirror(base, url, "")
    m2, b2, c2 = remote.ensure_mirror(base, url, "")
    assert m1 == m2 and b1 == b2 == "main" and c1 == c2
    assert remote.mirror_dir(base, url, "main") != m1            # explicit branch is a separate mirror


def test_label_mentions_both_commits(repo, tmp_path):
    work, _, url = repo
    mirror, ms, state = track(tmp_path, url)
    (work / "a.txt").write_text("two", encoding="utf-8")
    commit_all(work, "second")
    application.verify(mirror, ms)
    assert " -> " in remote.label(state) and url in remote.label(state)
    assert remote.label(tmp_path) is None


@pytest.mark.parametrize("url", [
    "git@github.com:owner/repo.git", "ssh://git@github.com/owner/repo", "http://github.com/owner/repo",
    "git://github.com/owner/repo", "ext::sh -c evil", "/etc/passwd", "C:\\Users\\x\\repo", "file:///tmp/x",
    "https://user:pw@github.com/owner/repo", "https://github.com:8443/owner/repo", "https://github.com/owner",
    "https://github.com/owner/repo with space", "", "   ", "https://", "-oProxyCommand=evil",
])
def test_bad_urls_are_rejected(url, monkeypatch):
    monkeypatch.delenv(remote.ALLOW_FILE_ENV, raising=False)
    with pytest.raises(remote.RemoteError) as err:
        remote.validate_remote_url(url)
    assert err.value.code == "INVALID_REMOTE_URL"


def test_good_urls_and_branches():
    assert remote.validate_remote_url(" https://github.com/owner/repo/ ") == "https://github.com/owner/repo"
    assert remote.validate_remote_url("https://gitlab.com/group/sub/repo.git").endswith("repo.git")
    assert remote.validate_branch("") == "" and remote.validate_branch("feature/x-1.2") == "feature/x-1.2"
    for bad in ("-evil", "a..b", "a b", "x/", "x.lock", "../etc", "a;rm -rf", "a//b", "a" * 101):
        with pytest.raises(remote.RemoteError):
            remote.validate_branch(bad)


def test_token_goes_only_to_github_through_the_environment(monkeypatch):
    monkeypatch.setenv(remote.TOKEN_ENV, "ghp_SECRETTOKEN123")
    gh = remote._env("https://github.com/owner/repo")
    assert gh["GIT_CONFIG_COUNT"] == "1" and gh["GIT_CONFIG_KEY_0"] == "http.https://github.com/.extraHeader"
    assert "ghp_SECRETTOKEN123" not in gh["GIT_CONFIG_VALUE_0"]               # only base64 inside the header
    assert base64.b64decode(gh["GIT_CONFIG_VALUE_0"].split()[-1]).decode() == "x-access-token:ghp_SECRETTOKEN123"
    other = remote._env("https://gitlab.com/owner/repo")
    assert "GIT_CONFIG_COUNT" not in other
    assert gh["GIT_TERMINAL_PROMPT"] == "0" and gh["GIT_ALLOW_PROTOCOL"] == "https"
    header_b64 = gh["GIT_CONFIG_VALUE_0"].split()[-1]
    scrubbed = remote._scrub(f"fatal: bad ghp_SECRETTOKEN123 and {header_b64}", "https://github.com/owner/repo")
    assert "ghp_SECRETTOKEN123" not in scrubbed and header_b64 not in scrubbed and "[token]" in scrubbed
    assert "ghp_SECRETTOKEN123" not in " ".join(remote._SAFE_CONFIG)


def test_auth_failures_get_an_actionable_message(monkeypatch):
    class Proc:
        returncode = 128
        stdout = ""
        stderr = "remote: Repository not found.\nfatal: Authentication failed for 'https://github.com/o/r/'"

    monkeypatch.setattr(remote.subprocess, "run", lambda *a, **k: Proc())
    with pytest.raises(remote.RemoteError) as err:
        remote._git(["fetch"], "https://github.com/o/r")
    assert err.value.code == "REMOTE_AUTH_FAILED" and "SENTINEL_GITHUB_TOKEN" in err.value.message


def test_missing_git_is_reported(monkeypatch):
    def boom(*a, **k):
        raise FileNotFoundError()

    monkeypatch.setattr(remote.subprocess, "run", boom)
    with pytest.raises(remote.RemoteError) as err:
        remote._git(["status"], "https://github.com/o/r")
    assert err.value.code == "GIT_NOT_FOUND"
