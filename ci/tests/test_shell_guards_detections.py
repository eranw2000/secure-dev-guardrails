#!/usr/bin/env python3
"""Regression tests for the Bash guards, both directions.

    python3 ci/tests/test_shell_guards_detections.py

Each guard runs as a real process on a hook payload, with an empty HOME so nothing
outside this pack is imported. Every command that must fire has a twin that must stay
quiet, because a guard that fires on everything passes half its tests. Commands are only
read by the hooks, never run.

The last group asks secret-scan-git.py which repository a commit or push lands in. A
folder written out is followed; a folder named by a variable, a substitution or a pattern
is refused. None means the command is refused, and a None with no refusal would be a
silent pass, so `lands_in` fails the row in that case.
"""

from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

if __name__ == "__main__":
    for _stream in (sys.stdin, sys.stdout, sys.stderr):
        if hasattr(_stream, "reconfigure"):
            _stream.reconfigure(encoding="utf-8", errors="replace")

HERE = Path(__file__).resolve().parent
HOOKS = HERE.parent.parent / "hooks"

BLOCK, WARN, QUIET = "block", "warn", "quiet"

ROWS = [
    ("destructive-command-guard.py", "rm -rf /srv/data", BLOCK),
    ("destructive-command-guard.py", "(rm -rf /srv/data)", BLOCK),
    ("destructive-command-guard.py", "{ (rm -rf /srv/data); }", BLOCK),
    ("destructive-command-guard.py", "if true; then rm -rf /srv/data; fi", BLOCK),
    ("destructive-command-guard.py", "for i in 1 2; do rm -rf /srv/data; done", BLOCK),
    ("destructive-command-guard.py", "(rm -rf node_modules) > log 2>&1", QUIET),
    ("destructive-command-guard.py", "for i in 1 2; do rm -rf dist; done", QUIET),
    ("destructive-command-guard.py", "git push --force origin main", BLOCK),
    ("destructive-command-guard.py", "git status", QUIET),
    ("destructive-command-guard.py", "git push origin main", QUIET),
    ("chain-abort-guard.py", "cd sub && echo x > out.txt", WARN),
    ("chain-abort-guard.py", "cd /tmp && echo x > out.txt", QUIET),
    ("chain-abort-guard.py", "echo ====", WARN),
    ("chain-abort-guard.py", "echo '===='", QUIET),
    # A list of names held in a variable. zsh hands `$F` over as ONE argument, so a file
    # list from `git diff --name-only` used as a pathspec matches nothing and reads clean.
    ("chain-abort-guard.py", 'FILES=$(git -C ../candidate diff --name-only a1b2c3d e4f5a6b) && '
                             'echo "$FILES" && git status --porcelain -- $FILES', WARN),
    ("chain-abort-guard.py", "F=$(find . -name '*.py'); for f in $F; do wc -l $f; done", WARN),
    ("chain-abort-guard.py", "L=$(grep -rl TODO skills); sed -n 1,3p ${L}", WARN),
    # No glob in these rows: an unmatched glob warns on its own and would hide the arm under test.
    ("chain-abort-guard.py", "f=$(ls -t logs | head -3); grep -c x $f", WARN),
    ("chain-abort-guard.py", "F=$(git diff --name-only); git add -- ${=F}", QUIET),
    ("chain-abort-guard.py", 'F=$(git diff --name-only); echo "$F"', QUIET),
    ("chain-abort-guard.py", "F=$(git ls-files); git log -1 --format='head $F ok'", QUIET),
    ("chain-abort-guard.py", 'F=$(git ls-files); git commit -m "files: $F done"', QUIET),
    ("chain-abort-guard.py", "F=$(git ls-files); echo $F", QUIET),
    ("chain-abort-guard.py", "F=$(grep -l x a.py b.py | head -1); wc -l $F", QUIET),
    ("chain-abort-guard.py", "H=$(git rev-parse HEAD); git show $H", QUIET),
    ("chain-abort-guard.py", "D=$(ls -d runs); cat $D/out.txt", QUIET),
    ("shell-status-guard.py", "until ! pgrep -f myjob; do sleep 1; done", BLOCK),
    ("shell-status-guard.py", 'cmd | tail -5; echo "EXIT=$?"', WARN),
    ("shell-status-guard.py", 'cmd > log 2>&1; echo "EXIT=$?"', QUIET),
    ("write-then-remote-guard.py", "cat > /tmp/a.txt <<'EOF'\nx\nEOF\ngit push origin work", WARN),
    ("write-then-remote-guard.py", "cat > /tmp/a.txt <<'EOF'\nx\nEOF\n", QUIET),
    ("write-then-remote-guard.py", "git push origin work", QUIET),
]

# Where the repository is: (command, repository or None for refused).
LANDS_IN = [
    ("git -C /lit commit -m x", "/lit"),
    ("cd /lit && git push origin main", "/lit"),
    # A folder named by a variable or a substitution is refused, even a plain one:
    # the hook asks for the real path rather than reading shell text to guess it.
    ("W=/a/r; git -C $W commit -m x", None),
    ('W=/a/r; git -C "$W" push origin main', None),
    ("R=/a/r; cd $R && git commit -m x", None),
    ("R=/a/r; cd $R && git push origin main", None),
    ('set -e; D=/a/r; echo "D=$D"; git -C $D commit', None),
    ("T=$(mktemp -d /tmp/x.XXXX); cd $T && git commit -m i", None),
    ('cd -- "$W" && git commit -m x', None),
    ("W=/s; if false; then W=/c; fi; git -C $W commit", None),
    ("W=/s; (W=/c); git -C $W commit", None),
    ("if true; then R=/s; else R=/c; fi; cd $R && git commit", None),
    ("W=/s; W+=/x; git -C $W commit", None),
    ("cd $GUARDS_TEST_UNSET_NAME && git commit -m x", None),
    ("git -C $GUARDS_TEST_UNSET_NAME commit -m x", None),
    ("for p in /x/*; do git -C $p push; done", None),
]

# A glob after a quoted or escaped folder name is read the way the shell reads it. These rows
# run in their own folder holding `My Folder/a.txt`: (command, what the warning must say,
# or None for quiet). "certain" is the plain no-match warning, "may" the one that names an
# earlier part of the command that can create what the glob matches.
QUOTED_GLOB = [
    ('ls "My Folder"/*', None),
    ("ls 'My Folder'/*", None),
    ("ls My\\ Folder/*", None),
    ('ls "No Such Folder"/*', "certain"),
    ("ls missing/*", "certain"),
    ("echo start && ls missing/*", "certain"),
    ("mkdir -p made && ls made/*", "may"),
    ("mkdir -p made && cp x made/ && wc -l made/*", "may"),
]
QUOTED_GLOB_SAYS = {"certain": "matches NOTHING in the current directory", "may": "may match nothing"}


def warning_text(hook: str, command: str, home: str) -> str:
    payload = {"hook_event_name": "PreToolUse", "tool_name": "Bash", "session_id": "ci", "cwd": home,
               "tool_input": {"command": command}}
    env = dict(os.environ, HOME=home, USERPROFILE=home, SHELL="/bin/zsh")
    done = subprocess.run([sys.executable, str(HOOKS / hook)], input=json.dumps(payload), capture_output=True,
                          text=True, encoding="utf-8", env=env, cwd=home)
    return done.stdout


# A filter-repo rewrite with no --refs gets the warning that names the --refs limit; a limited
# or read-only call keeps the plain history-rewrite warning.
FILTER_REPO_TEXT = [
    ("git -C repo filter-repo --invert-paths --path old-folder/", True),
    ("git -C repo filter-repo --refs abc123~1..main --invert-paths --path old-folder/", False),
    ("git filter-repo --version", False),
]


def verdict(hook: str, command: str, home: str, shell: str = "/bin/zsh") -> str:
    payload = {"hook_event_name": "PreToolUse", "tool_name": "Bash", "session_id": "ci", "cwd": home,
               "tool_input": {"command": command}}
    # The `=word` and glob warnings describe zsh, so each row names its shell.
    env = dict(os.environ, HOME=home, USERPROFILE=home, SHELL=shell)
    env.pop("CLAUDE_CODE_SHELL", None)
    done = subprocess.run([sys.executable, str(HOOKS / hook)], input=json.dumps(payload), capture_output=True,
                          text=True, encoding="utf-8", env=env, cwd=home)
    if done.returncode == 2:
        return BLOCK
    if done.returncode != 0:
        return "crash %d: %s" % (done.returncode, done.stderr[-120:])
    return WARN if "additionalContext" in done.stdout else QUIET


def load_secret_scan():
    sys.path.insert(0, str(HOOKS))
    spec = importlib.util.spec_from_file_location("_secret_scan_git", HOOKS / "secret-scan-git.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def lands_in(mod, command: str):
    calls = mod._git_calls(command, "/c", ("commit", "push"))
    if len(calls) != 1:
        return "%d calls" % len(calls)
    call = calls[0]
    if call["repo"] is None:
        return None if call["shape"] else "no refusal"
    return os.path.normpath(call["repo"]).replace(os.sep, "/")


def main() -> int:
    failed = []
    with tempfile.TemporaryDirectory() as home:
        for hook, command, want in ROWS:
            got = verdict(hook, command, home)
            if got != want:
                failed.append("%s %r: got %s, want %s" % (hook, command, got, want))
        got = verdict("chain-abort-guard.py", "echo ====", home, shell="/bin/bash")
        if got != QUIET:
            failed.append("chain-abort-guard.py 'echo ====' under bash: got %s, want %s" % (got, QUIET))
        for command, names_refs in FILTER_REPO_TEXT:
            text = warning_text("destructive-command-guard.py", command, home)
            if ("additionalContext" not in text
                    or ("--refs $FIRST" in text) != names_refs):
                failed.append("destructive-command-guard.py %r: --refs advice %s, want %s"
                              % (command, "--refs $FIRST" in text, names_refs))
    with tempfile.TemporaryDirectory() as home:
        (Path(home) / "My Folder").mkdir()
        (Path(home) / "My Folder" / "a.txt").write_text("x", encoding="utf-8")
        for command, says in QUOTED_GLOB:
            text = warning_text("chain-abort-guard.py", command, home)
            if says is None:
                ok = "additionalContext" not in text
            else:
                ok = "additionalContext" in text and QUOTED_GLOB_SAYS[says] in text
            if not ok:
                failed.append("chain-abort-guard.py %r: want %s, got %s"
                              % (command, says or "quiet", text.strip()[:160] or "quiet"))
    os.environ.pop("GUARDS_TEST_UNSET_NAME", None)
    mod = load_secret_scan()
    for command, want in LANDS_IN:
        got = lands_in(mod, command)
        if got != want:
            failed.append("secret-scan-git %r: got %s, want %s" % (command, got, want))
    total = len(ROWS) + 1 + len(FILTER_REPO_TEXT) + len(QUOTED_GLOB) + len(LANDS_IN)
    for line in failed:
        print("FAIL", line)
    print("%d of %d passed" % (total - len(failed), total))
    return 1 if failed or not total else 0


if __name__ == "__main__":
    sys.exit(main())
