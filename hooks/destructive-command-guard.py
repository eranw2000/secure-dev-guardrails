#!/usr/bin/env python3
"""Destructive Command Guard: a PreToolUse hook on Bash.

Blocks the small set of commands that destroy UNRECOVERABLE work, warns on the
larger set that is merely dangerous, and stays silent on the very large set that
only looks dangerous.

WHY THE BANDS ARE WHERE THEY ARE. The line is recoverability, not scariness.
Losing an uncommitted working tree is unrecoverable by any means. Discarding a
local commit is recoverable from the reflog. So a tree-discard against a DIRTY
tree blocks, while the same command against a clean tree only warns.

When several sessions share a repository, a dirty file can be another session's
live work, and `git checkout -- .` destroys it with no undo.

PROTOCOL (both halves are load-bearing and easy to get wrong):
  block = exit code 2 with the reason on stderr. The stdout {"decision":"block"}
          form is NOT honored and fails OPEN.
  warn  = exit 0 plus stdout JSON carrying hookSpecificOutput.hookEventName,
          which is required or the context is silently dropped.

FAIL-OPEN ON INTERNAL ERROR, deliberately: a crashing guard that blocked every
Bash call would wedge the session entirely. A crash warns loudly instead, so the
failure is visible rather than silent.

BYPASS: append `#allow-destructive` to the command, or set
CLAUDE_ALLOW_DESTRUCTIVE=1. Same shape as the push guard's `#allow-push-main`.

Stdlib only, no PEP 604 syntax, so it runs under any python3 on the machine.
"""

import json
import os
import re
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
try:
    # The shared quote-aware parser. Without it the words below are split on
    # whitespace, which reads a quoted value with a space as two words.
    from _bash_command_parse import cd_target as _parse_cd_target
    from _bash_command_parse import strip_prefixes as _parse_strip_prefixes
    from _bash_command_parse import tokenize as _parse_tokenize
except Exception:  # noqa: BLE001 - the helper ships beside this file
    _parse_tokenize = None
try:
    import _bash_command_parse as _parse_module
except Exception:  # noqa: BLE001 - the helper ships beside this file
    _parse_module = None

HOME = os.path.expanduser("~")

# Repositories where a history or tree rewrite needs an explicit decision,
# because someone else's branch lives there.
# Add the folder names of your own shared repositories, for example
# PROTECTED_REPOS = ["team-shared-repo"].
PROTECTED_REPOS = []

# Paths where destruction is the normal, intended operation.
SAFE_ROOTS = [
    os.path.join(HOME, ".claude", "jobs"),
    "/tmp/",
    "/private/tmp/",
    "/var/folders/",
    os.environ.get("TMPDIR") or "\x00never",
]

# Directory names that are always regenerable.
SAFE_BASENAMES = (
    "node_modules", "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache",
    "dist", "build", ".next", "target", "htmlcov", ".tox", "venv", ".venv",
)

# A destructive-looking string inside one of these is DATA, not execution.
READ_ONLY_HEADS = (
    "grep", "rg", "ag", "ack", "echo", "printf", "cat", "less", "head", "tail",
    "awk", "comm", "diff", "sort", "uniq", "wc", "jq", "find", "ls", "man",
)

BYPASS_MARKER = "#allow-destructive"


HEREDOC_RE = re.compile(r"<<-?\s*([\'\"]?)(\w+)\1")


def strip_heredoc_bodies(command):
    """Split a command into (shell text, [(intro_line, body), ...]).

    A heredoc body is CONTENT, not commands: writing a test file that quotes
    `rm -rf render` must not read as deleting render. The bodies are returned
    rather than discarded so the inline-script scan can still see them, which
    is where a body piped into an interpreter genuinely is execution.
    """
    lines = command.split("\n")
    shell, bodies = [], []
    i = 0
    while i < len(lines):
        line = lines[i]
        shell.append(line)
        m = HEREDOC_RE.search(line)
        if m:
            marker = m.group(2)
            i += 1
            body = []
            while i < len(lines) and lines[i].strip() != marker:
                body.append(lines[i])
                i += 1
            bodies.append((line, "\n".join(body)))
        i += 1
    return "\n".join(shell), bodies


def split_segments(command):
    """Split a compound command into segments, respecting quotes.

    Every segment is evaluated on its own, so burying a command in a chain
    cannot hide it.
    """
    segs = []
    buf = []
    quote = None
    i = 0
    while i < len(command):
        ch = command[i]
        if quote:
            buf.append(ch)
            if ch == "\\" and i + 1 < len(command):
                buf.append(command[i + 1])
                i += 2
                continue
            if ch == quote:
                quote = None
            i += 1
            continue
        if ch in ("'", '"'):
            quote = ch
            buf.append(ch)
            i += 1
            continue
        if ch == "\n" or ch == ";":
            segs.append("".join(buf))
            buf = []
            i += 1
            continue
        if command[i:i + 2] in ("&&", "||"):
            segs.append("".join(buf))
            buf = []
            i += 2
            continue
        if ch == "|":
            segs.append("".join(buf))
            buf = []
            i += 1
            continue
        buf.append(ch)
        i += 1
    segs.append("".join(buf))
    return [s.strip() for s in segs if s.strip()]


def strip_prefixes(segment):
    """Drop wrappers that hide the real command from a naive head-token read.

    `sudo rm -rf /` and `FOO=1 rm -rf /` are still rm. Without this the guard
    reads the head as `sudo` or as the assignment and waves both through.
    """
    s = segment.strip()
    while True:
        m = re.match(r"^(sudo|command|env|nohup|time|nice)\s+(-[-\w]+\s+)*", s)
        if m and m.end() > 0:
            s = s[m.end():]
            continue
        # A value may be quoted and hold spaces: `FOO="a b" rm -rf x` is still rm.
        m = re.match(r"^\w+=(?:\"[^\"]*\"|'[^']*'|[^\s\"'])*\s+", s)
        if m:
            s = s[m.end():]
            continue
        return s


OPENS_A_COMMAND = re.compile(r"^(?:[({]\s*|(?:!|if|then|elif|else|while|until|do|time)\s+)")
# The last `)` of the segment, with nothing after it but a redirection.
CLOSES_A_BRACKET = re.compile(r"\)(?=\s*(?:(?:\d|&)?[<>][^)]*)?$)")


def bare_command(segment):
    """The command inside a bracket or block: `(rm -rf x)` and `then rm -rf x` are still rm.

    One closing bracket goes for each opening one removed, or `(rm -rf dist)` would read as a
    folder named `dist)`. A bracket this did not open stays, so `rm -rf $(<out/dist)` keeps its
    target as written and is judged on it. A command with no bracket or block word in front
    reads as it always did.
    """
    s = segment.strip()
    m = OPENS_A_COMMAND.match(s)
    while m:
        s = s[m.end():]
        if m.group(0)[0] == "(":
            s = CLOSES_A_BRACKET.sub("", s, count=1)
        m = OPENS_A_COMMAND.match(s)
    return s.rstrip()


def words_of(segment):
    """The segment's words after wrappers and assignments, read quote-aware.

    Falls back to a whitespace split when the parser is missing or the text has an
    unbalanced quote.
    """
    if _parse_tokenize is not None:
        try:
            return _parse_strip_prefixes(_parse_tokenize(segment))
        except Exception:  # noqa: BLE001 - fall back to the split below
            pass
    return [t.strip("'\"") for t in strip_prefixes(segment).split()]


def head_token(segment):
    m = re.match(r"^([A-Za-z0-9_./-]+)", strip_prefixes(segment))
    return m.group(1).rsplit("/", 1)[-1] if m else ""


PIPE_TO_INTERPRETER = re.compile(
    r"\|\s*(?:sudo\s+)?(?:bash|sh|zsh|ksh|dash|python3?|perl|ruby|node)\b[^|;&]*")

# The flag that hands an interpreter its program differs per interpreter, and
# guessing one spelling for all of them would cry wolf on `node -e`. Name them.
PROGRAM_FLAGS = {
    "python": {"-c", "-m"}, "python3": {"-c", "-m"}, "python2": {"-c", "-m"},
    "perl": {"-e", "-E"},
    "ruby": {"-e"},
    "node": {"-e", "-p", "--eval", "--print"},
}
SCRIPT_FILE = re.compile(r"[^\s|;&<>-][^\s|;&<>]*\.(?:py|pl|rb|js|mjs|cjs)$")

# The one way this exception could hand back what it just excused: a supplied
# program that runs its own stdin. Scanned over the WHOLE command, because the
# giveaway usually sits past the first `;` and this must not be the half-check.
RUNS_ITS_STDIN = re.compile(
    r"os\.system|subprocess|popen|\beval\s*\(|\bexec\s*\(|\bsystem\s*\(")


def stdin_is_data(pipe_segment):
    """True when this pipe's consumer READS stdin rather than RUNNING it.

    An interpreter already holding its program consumes what arrives as DATA:
    `| python3 -c '<prog>'`, `| perl -e '<prog>'`, `| node -e '<prog>'`,
    `| python3 -m json.tool`, `| python3 parse.py`. A bare `| python3` and an
    explicit `| python3 -` DO run stdin, and a shell always does.

    This enumerates the SAFE side positively, which is the only way to narrow a
    guard without failing open: whatever it does not positively recognise stays
    flagged.
    """
    tokens = pipe_segment.lstrip("|").split()
    while tokens and (tokens[0] == "sudo" or "=" in tokens[0]):
        tokens.pop(0)
    if not tokens:
        return False
    flags = PROGRAM_FLAGS.get(tokens[0].rsplit("/", 1)[-1])
    if flags is None:            # a shell, or something unrecognised
        return False
    for tok in tokens[1:]:
        if tok == "-":           # explicit "the program is on stdin"
            return False
        if tok in flags or SCRIPT_FILE.match(tok):
            return True
        if not tok.startswith("-"):
            return False         # an argument this cannot account for
    return False                 # bare interpreter: stdin IS the program


def pipes_into_interpreter(shell_text):
    """True when some pipe hands stdin to something that RUNS it."""
    if RUNS_ITS_STDIN.search(shell_text):
        return bool(PIPE_TO_INTERPRETER.search(shell_text))
    for m in PIPE_TO_INTERPRETER.finditer(shell_text):
        if not stdin_is_data(m.group(0)):
            return True
    return False


def is_data_context(segment, piped_to_interpreter=False):
    """True when the segment only MENTIONS a destructive string.

    A pipe into an interpreter turns the mention back into execution:
    `echo "rm -rf /" | bash` would otherwise read as data because the head
    token is `echo`. When the command pipes into a shell, nothing is data.
    """
    if piped_to_interpreter:
        return False
    return head_token(segment) in READ_ONLY_HEADS


def collect_vars(segments, upto):
    """VAR=value assignments made earlier in the same command.

    Command substitutions are skipped rather than guessed: `D=$(mktemp -d)`
    has no value until the shell runs it, and inventing one would be worse
    than admitting the target is unknown.
    """
    vals = {}
    for seg in segments[:upto]:
        for m in re.finditer(r"(?:^|\s)(\w+)=([^\s;&|]+)", seg):
            value = m.group(2).strip("'\"")
            if re.match(r"^\$\(mktemp\b", value) or "$(mktemp" in seg:
                # mktemp always returns a fresh path under the system temp
                # dir, so the target is safe by construction even though the
                # exact name is unknowable before the shell runs.
                vals[m.group(1)] = (os.environ.get("TMPDIR") or "/tmp") \
                    .rstrip("/") + "/mktemp-placeholder"
                continue
            if "$(" in value or "`" in value:
                continue
            vals[m.group(1)] = value
    return vals


def expand_vars(path, vals):
    """Expand $VAR / ${VAR} from vals, then the environment.

    Returns (expanded, resolved). `resolved` is False when a variable is
    still present, and the caller must NOT treat an unresolved path as safe:
    that is the direction in which an allowlist fails open.
    """
    out = path
    for _ in range(3):
        prev = out

        def sub(m):
            name = m.group(1) or m.group(2)
            if name in vals:
                return vals[name]
            if name in os.environ:
                return os.environ[name]
            return m.group(0)

        out = re.sub(r"\$\{(\w+)\}|\$(\w+)", sub, out)
        if out == prev:
            break
    return out, ("$" not in out)


def resolve_cwd(segments, index, default_cwd):
    """Best-effort cwd for a segment, honoring earlier `cd` in the same command."""
    cwd = default_cwd
    for seg in segments[:index]:
        target = None
        if _parse_tokenize is not None:
            try:
                tokens = _parse_tokenize(seg.strip().lstrip("{( "))
                target = _parse_cd_target(tokens)
                if target and target.startswith("-") and len(tokens) > 2:
                    target = tokens[-1]
            except Exception:  # noqa: BLE001 - use the regex below
                target = None
        if target is None:
            m = re.match(r"^[{(\s]*cd\s+(?:-[-\w]+\s+)*([^\s;&|]+)", seg.strip())
            target = m.group(1).strip("'\"") if m else None
        if target:
            target, _ok = expand_vars(target, collect_vars(segments, index))
            target = os.path.expanduser(target)
            cwd = target if os.path.isabs(target) else os.path.normpath(
                os.path.join(cwd, target))
    return cwd


def git_target_dir(segment, seg_cwd, segments, index):
    """The directory `git -C <path>` points this segment at, or None.

    Without this the guard measures the SESSION's repository and reports on it while
    the command targets another one, so the guard measures the repository the
    command targets.

    Only a `-C` that appears BEFORE the subcommand counts. `git commit -C HEAD`
    reuses a commit message and names no directory at all.
    """
    tokens = words_of(segment)
    while tokens and tokens[0] in ("(", "{"):
        tokens = tokens[1:]
    if not tokens or os.path.basename(tokens[0]) != "git":
        return None
    seg_vars = collect_vars(segments, index)

    def absolute(path, base):
        path, _ok = expand_vars(path, seg_vars)
        path = os.path.expanduser(path)
        return path if os.path.isabs(path) else os.path.normpath(os.path.join(base, path))

    # git applies each -C to the one before it: `git -C a -C b` runs in a/b.
    target = None
    work_tree = None
    i = 1
    while i < len(tokens):
        tok = tokens[i]
        if tok == "-C" and i + 1 < len(tokens):
            target = absolute(tokens[i + 1], target or seg_cwd)
            i += 2
            continue
        if tok == "--work-tree" and i + 1 < len(tokens):
            work_tree = tokens[i + 1]
            i += 2
            continue
        if tok.startswith("--work-tree="):
            work_tree = tok[len("--work-tree="):]
            i += 1
            continue
        if tok in GIT_GLOBAL_VALUE_OPTS:
            i += 2
            continue
        if tok.startswith("-"):
            i += 1
            continue
        break                      # the subcommand; any later -C is not a directory
    if work_tree:
        # The tree a discard rewrites is the work tree, wherever -C points.
        return absolute(work_tree, target or seg_cwd)
    return target


# git global options that take the NEXT word as their value. Everything else that
# starts with `-` before the subcommand is a flag on its own (`--no-pager`, `-p`,
# `--git-dir=x`).
GIT_GLOBAL_VALUE_OPTS = ("-C", "-c", "--git-dir", "--work-tree", "--namespace",
                         "--config-env", "--super-prefix")


def git_words(segment):
    """The segment as `["git", <subcommand>, <args>...]`, or None when it is not git.

    Wrappers (`command`, `sudo`, `env`, `VAR=value`), a full path to the binary and
    git's own global options (`-c k=v`, `-C dir`, `--no-pager`) all sit between the
    start of the segment and the subcommand. Every git rule below reads THIS form,
    so none of them can be stepped round by a prefix.
    """
    tokens = words_of(segment)
    while tokens and tokens[0] in ("(", "{"):
        tokens = tokens[1:]
    if not tokens or os.path.basename(tokens[0]) != "git":
        return None
    i = 1
    while i < len(tokens):
        tok = tokens[i]
        if tok in GIT_GLOBAL_VALUE_OPTS:
            i += 2
            continue
        if tok.startswith("-"):
            i += 1
            continue
        break
    return ["git"] + [t.strip("'\"") for t in tokens[i:]]


def git_text(segment):
    """`git <subcommand> <args>` for a git segment, else the prefix-stripped segment."""
    words = git_words(segment)
    return " ".join(words) if words else strip_prefixes(segment)


def restore_keeps_worktree(words):
    """True only when a `git restore` provably leaves the working tree alone.

    git's own manual (git help restore, -W/-S): "If neither option is specified,
    by default the working tree is restored. Specifying --staged will only restore
    the index. Specifying both restores both." So the SAFE side is exactly: the
    index is named and the working tree is not. Short flags cluster (`-SW`), so a
    cluster is read letter by letter, up to `s`, whose value is the rest of the
    word (`-sSTABLE` names a source, not the index). `--no-staged` and
    `--no-worktree` undo the flag before them.
    """
    staged = worktree = False
    args = words[2:]
    i = 0
    while i < len(args):
        tok = args[i]
        i += 1
        if tok == "--":
            break
        if tok in ("--source", "--pathspec-from-file", "--conflict"):
            i += 1                 # the next word is this option's value
        elif tok == "--staged":
            staged = True
        elif tok == "--no-staged":
            staged = False
        elif tok == "--worktree":
            worktree = True
        elif tok == "--no-worktree":
            worktree = False
        elif tok.startswith("-") and not tok.startswith("--"):
            for pos, ch in enumerate(tok[1:]):
                if ch == "s":
                    if pos == len(tok) - 2:
                        i += 1     # `-s` alone: the value is the next word
                    break
                if ch == "S":
                    staged = True
                elif ch == "W":
                    worktree = True
    return staged and not worktree


def under_safe_root(path):
    """True when `path`, with every `..` resolved, sits under a safe root.

    The path is compared as the system will walk it: every `..` folded and every
    symlink followed, against roots resolved the same way. So `/tmp/../opt` is
    outside, a symlink under /tmp pointing at a source tree is outside, and macOS
    `/tmp` (really `/private/tmp`) still matches its own root.
    """
    p = os.path.expanduser(path.strip("'\""))
    if not os.path.isabs(p):
        return False
    real = os.path.realpath(p)
    # The unset-TMPDIR placeholder holds a NUL, which realpath refuses.
    for root in SAFE_ROOTS:
        if "\x00" in root:
            continue
        r = os.path.realpath(root.rstrip("/") or "/")
        if real == r or real.startswith(r.rstrip("/") + "/"):
            return True
    return False


def rm_targets(segment):
    """Return the non-flag arguments of an rm, or None when it is not an rm."""
    toks = segment.split()
    if not toks:
        return None
    if head_token(segment) != "rm":
        return None
    # `docker run --rm`, `--rm` as anyone else's flag: not our rm.
    args = []
    skip_next = False
    for t in toks[1:]:
        if skip_next:
            skip_next = False
            continue
        if t.startswith("-"):
            continue
        # A redirection is not a deletion target: in `rm -rf "$WT" 2>/dev/null`
        # the `2>/dev/null` is not a path.
        if re.match(r"^\d?[<>]", t):
            if t.rstrip().endswith((">", "<")):
                skip_next = True
            continue
        args.append(t)
    return args


def rm_is_recursive_force(segment):
    flags = re.findall(r"(?<!\S)-([A-Za-z]+)", segment)
    joined = "".join(flags)
    return ("r" in joined.lower()) and ("f" in joined)


def may_hold_a_repo(path):
    """False only when `path` is not a folder, or no folder from its REAL path up holds a `.git`.

    A set GIT_DIR can name a repository from anywhere, so it never proves a folder repo-free.
    """
    if os.environ.get("GIT_DIR"):
        return True
    if not os.path.isdir(path):
        return False
    here = os.path.realpath(path)
    while True:
        if os.path.exists(os.path.join(here, ".git")):
            return True
        parent = os.path.dirname(here)
        if parent == here:
            return False
        here = parent


def git_repo_root(cwd):
    try:
        p = subprocess.run(["git", "-C", cwd, "rev-parse", "--show-toplevel"],
                           stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                           timeout=3)
        if p.returncode == 0:
            return p.stdout.decode("utf-8", "replace").strip()
    except Exception:
        pass
    return None


def dirty_files(cwd):
    """Return the porcelain lines of the repo at cwd, or None when unknown."""
    try:
        p = subprocess.run(["git", "-C", cwd, "status", "--porcelain"],
                           stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                           timeout=5)
        if p.returncode != 0:
            return None
        out = p.stdout.decode("utf-8", "replace").strip()
        return [ln for ln in out.split("\n") if ln.strip()] if out else []
    except Exception:
        return None


TREE_DISCARD = [
    (re.compile(r"^git\s+(?:-C\s+\S+\s+)?reset\s+(?:.*\s)?--(hard|merge|keep)\b"),
     "git reset --hard discards every uncommitted change in the tree"),
    (re.compile(r"^git\s+(?:-C\s+\S+\s+)?checkout\s+(?:\S+\s+)?--\s+\S"),
     "git checkout -- <path> overwrites that path from the index, with no undo"),
    (re.compile(r"^git\s+(?:-C\s+\S+\s+)?checkout\s+\.(\s|$)"),
     "git checkout . overwrites the whole tree from the index, with no undo"),
    (re.compile(r"^git\s+(?:-C\s+\S+\s+)?clean\s+[-\w]*f"),
     "git clean -f deletes untracked files outright; they are in no index"),
]

# `git restore` is destructive unless it names only the index (--staged without
# --worktree); `restore_keeps_worktree` decides.
RESTORE_RE = re.compile(r"^git\s+(?:-C\s+\S+\s+)?restore\b")

WARN_RULES = [
    (re.compile(r"^git\s+(?:-C\s+\S+\s+)?branch\s+-D\b"),
     "git branch -D force-deletes a branch; recoverable from the reflog for now"),
    (re.compile(r"--force-with-lease\b"),
     "force-push with lease: safe against overwriting someone else's push, still rewrites history"),
    (re.compile(r"^git\s+(?:-C\s+\S+\s+)?stash\b(?!.*\blist\b)(?!.*\bshow\b)"),
     "git stash moves the working tree aside; a later drop/clear makes it unrecoverable"),
    (re.compile(r"\bdocker\s+(volume\s+rm|system\s+prune|image\s+prune|rm\b)"),
     "docker removal can delete a volume's data with no undo"),
    (re.compile(r"\b(DROP\s+(TABLE|DATABASE|SCHEMA)|TRUNCATE\s+TABLE)\b", re.I),
     "SQL DDL that destroys a table or database"),
    (re.compile(r"\bDELETE\s+FROM\b(?!.*\bWHERE\b)", re.I),
     "DELETE FROM with no WHERE clause removes every row"),
    (re.compile(r"^(chmod|chown)\s+-R\b"),
     "a recursive permission change can make a tree unusable, including a mounted disk"),
    (re.compile(r"\b(pkill|killall)\b|\bkill\s+-9\b"),
     "signalling by name can hit processes this session did not start"),
    (re.compile(r"\bgh\s+repo\s+delete\b"),
     "deleting a GitHub repository is immediate and permanent"),
    (re.compile(r"\bgit\s+(filter-branch|filter-repo)\b"),
     "history rewrite: every downstream clone diverges"),
    (re.compile(r"\bmv\s+"),
     "mv overwrites the destination silently when it already exists"),
]

# A filter-repo run with no --refs rewrites every commit from the root. GitHub signs the
# commits it makes (squash merges), filter-repo drops those signatures, so every signed
# commit gets a new id and loses its Verified mark even where its content is unchanged.
FILTER_REPO_RE = re.compile(r"^git\s+filter-repo\b")
FILTER_REPO_LIMITED = re.compile(r"\s--refs(\s|=)")
FILTER_REPO_READ_ONLY = re.compile(r"\s(--version|--help|-h|--analyze|--dry-run)(\s|$)")
UNLIMITED_FILTER_REPO = (
    "UNLIMITED history rewrite: with no --refs, filter-repo rewrites every commit from the "
    "root. Commits GitHub signed lose their signature, so each one gets a new id and loses "
    "its Verified mark even where nothing in it changed. Limit it to the commits that "
    "hold what you remove: FIRST=$(git log --format=%h -- <path> | tail -1), then add "
    "--refs $FIRST~1..main. Run it on a clone of a saved bundle, and push with "
    "--force-with-lease.")

INLINE_DESTRUCTIVE = re.compile(
    r"(shutil\.rmtree|os\.removedirs|os\.remove|os\.unlink|Path\([^)]*\)\.unlink"
    r"|\.unlink\(|rmdir\(|fs\.rmSync|fs\.unlinkSync|rimraf)")


def check_segment(seg, cwd, all_segs, idx, piped_to_interpreter=False, fixed_cwd=False):
    """Return (verdict, reason) where verdict is 'block', 'warn' or None.

    `fixed_cwd` judges the segment in `cwd` itself, whatever `cd` came before it. It is for a
    folder the command only might run in, so a folder with no repository is not a risk: a
    discard there would fail and destroy nothing.
    """
    if is_data_context(seg, piped_to_interpreter):
        return None, None

    seg_cwd = cwd if fixed_cwd else resolve_cwd(all_segs, idx, cwd)
    # `git -C <repo>` retargets the command, so it must retarget every question the
    # guard asks about the tree as well.
    seg_cwd = git_target_dir(seg, seg_cwd, all_segs, idx) or seg_cwd

    # Every git rule reads the canonical `git <subcommand> ...` form, so a wrapper,
    # an assignment or a git global option in front cannot hide the subcommand.
    words = git_words(seg)
    gseg = git_text(seg)

    # 0. Anything tree- or history-shaped inside a protected repository. Asked
    # FIRST: a clean tree only lowers a discard to a warning, and in a shared
    # repository that warning would wave the reset through.
    if words and PROTECTED_REPOS and re.search(
            r"^git\s+(reset|push\b.*(--force|-f\b)|filter-branch|filter-repo)", gseg):
        repo_name = os.path.basename(git_repo_root(seg_cwd) or "")
        if repo_name in PROTECTED_REPOS:
            return "block", (
                repo_name + " is a shared repository where someone else's branch lives, "
                "so a reset or a force-push there can destroy work that is not yours.\n"
                "Merge instead, or re-run with " + BYPASS_MARKER + " if you have agreed it.")

    # 1. Working-tree discards. Blocks only when there is something to lose.
    discard_reason = None
    if words:
        for rx, why in TREE_DISCARD:
            if rx.search(gseg):
                discard_reason = why
                break
        if discard_reason is None and RESTORE_RE.search(gseg) \
                and not restore_keeps_worktree(words):
            discard_reason = "git restore <path> overwrites that path from the index, with no undo"
    if discard_reason:
        dirty = dirty_files(seg_cwd)
        if dirty is None and fixed_cwd and not may_hold_a_repo(seg_cwd):
            # A folder the command only might run in, proven to hold no repository: the git
            # command would fail there. Any other unknown status falls through and blocks.
            return None, None
        if dirty is None and "$" not in seg_cwd and not os.path.exists(seg_cwd):
            # The folder does not exist yet (an earlier clause clones or creates
            # it), so it cannot hold uncommitted work.
            return "warn", (discard_reason + ", in " + seg_cwd + ", which does not "
                            "exist yet, so it holds no uncommitted work")
        if dirty is None:
            # An unknown status is not a clean tree. `git status` failed or timed
            # out, so there may be uncommitted work this command would destroy.
            return "block", (
                discard_reason + ".\nThe guard could not read `git status` at " + seg_cwd
                + ", so it cannot tell whether uncommitted work is at risk.\n"
                "Run `git status` yourself first, then re-run with " + BYPASS_MARKER
                + " once you are sure.")
        if dirty:
            listed = ", ".join(d[3:].strip() for d in dirty[:4])
            more = "" if len(dirty) <= 4 else " and %d more" % (len(dirty) - 4)
            return "block", (
                discard_reason + ".\nThe working tree at " + seg_cwd + " has "
                + str(len(dirty)) + " uncommitted change(s): " + listed + more
                + ".\nWith parallel sessions running, some of these may be another "
                "session's live work, and this command has no undo.\n"
                "Reconcile first (git status, git stash push -m 'name', or commit), "
                "or re-run with " + BYPASS_MARKER + " once you are sure.")
        return "warn", (discard_reason
                        + ", but the tree is clean, so only committed state is at risk "
                          "and the reflog can recover it")

    # 2. rm -rf outside the places where deleting is the point.
    seg = strip_prefixes(bare_command(seg))
    targets = rm_targets(seg)
    if targets is not None and rm_is_recursive_force(seg):
        seg_vars = collect_vars(all_segs, idx + 1)
        for t in targets:
            raw = t.strip("'\"")
            resolved, fully = expand_vars(raw, seg_vars)
            expanded = os.path.expanduser(resolved)
            # `norm` folds `..` only to NAME the root or home (`/tmp/..` is the root).
            # Every allowance below reads the path the system will really walk, so
            # a symlink before a `..` is followed before the `..` is applied.
            norm = os.path.normpath(expanded) if expanded else expanded
            real = os.path.realpath(expanded) if os.path.isabs(expanded) else None

            # ORDER IS LOAD-BEARING. The unresolvable and catastrophic cases are
            # decided BEFORE any allowlist, so a path the guard could not resolve is
            # never treated as safe just because the cwd sits under a safe root.
            if raw in ("/", "/*", "~", "~/", "$HOME", "${HOME}", "$HOME/", "~/*") \
                    or expanded.rstrip("/") in ("", HOME) or expanded == "/" \
                    or norm in ("/", HOME) or real in ("/", os.path.realpath(HOME)):
                return "block", ("rm -rf against " + raw
                                 + " would delete your home directory or the filesystem root")
            bare_var = re.match(r"^\$\{?\w+\}?/?\*?$", raw)
            if bare_var and not fully:
                return "block", (
                    "rm -rf against the bare variable " + raw + " deletes the wrong "
                    "tree entirely when that variable is empty or unset, which is the "
                    "classic form of this accident. Expand it to a literal path, or "
                    "guard it with ${VAR:?} so the shell refuses when it is unset.")

            base = os.path.basename(expanded.rstrip("/"))
            if base in SAFE_BASENAMES and ".." not in expanded.split("/"):
                continue
            if under_safe_root(expanded if os.path.isabs(expanded)
                               else os.path.join(seg_cwd, expanded)):
                continue
            if not fully:
                return "block", (
                    "rm -rf against " + raw + " contains a variable the guard cannot "
                    "resolve, so it cannot tell whether the target is safe. Expand it "
                    "first, or re-run with " + BYPASS_MARKER + ".")
            return "block", (
                "rm -rf against " + raw + " is outside the paths where deleting is "
                "expected (the Claude Code background-job folder, the temp folders, "
                "and regenerable build dirs).\n"
                "If this is genuinely intended, re-run with " + BYPASS_MARKER + ".")

    # 3. A plain --force push. --force-with-lease is handled in the warn band.
    if re.search(r"^git\s+push\b", gseg) and \
            re.search(r"(--force(?!-with-lease)|(?<!\S)-f(?!\S))", gseg):
        return "block", (
            "git push --force can overwrite commits someone else pushed, and on a "
            "shared branch that loss is not yours to undo.\n"
            "Use --force-with-lease, which refuses when the remote moved under you.")

    # 4. The protected-repository rule is step 0 above, before any warning.

    # 5. Destructive filesystem calls hidden in an inline script or heredoc.
    if re.search(r"(python3?|node|ruby|perl)\s+(-c|-e)\b", seg) or "<<" in seg:
        if INLINE_DESTRUCTIVE.search(seg):
            return "warn", (
                "an inline script deletes files; confirm the path it targets "
                "before relying on the result")

    if (words and FILTER_REPO_RE.search(gseg) and not FILTER_REPO_LIMITED.search(gseg)
            and not FILTER_REPO_READ_ONLY.search(gseg)):
        return "warn", UNLIMITED_FILTER_REPO

    for rx, why in WARN_RULES:
        if rx.search(gseg if words else seg):
            return "warn", why

    if re.search(r"\b(dd\s+if=|mkfs|shred)\b", seg):
        return "warn", "a raw device or overwrite utility"

    if piped_to_interpreter and re.match(r"^(curl|wget)\b", seg):
        return "warn", (
            "this pipes a downloaded script straight into an interpreter, so whatever "
            "the server returns runs unread, and the content can differ between the "
            "request you inspected and this one. Download it, read it, then run it.")

    return None, None


def main():
    try:
        raw = sys.stdin.read()
    except Exception:
        return 0
    try:
        data = json.loads(raw) if raw.strip() else {}
    except Exception:
        return 0

    command = ((data.get("tool_input") or {}).get("command") or "")
    if not isinstance(command, str) or not command.strip():
        return 0

    if BYPASS_MARKER in command or os.environ.get("CLAUDE_ALLOW_DESTRUCTIVE") == "1":
        return 0

    cwd = data.get("cwd") or os.getcwd()
    shell_text, heredoc_bodies = strip_heredoc_bodies(command)
    segs = split_segments(shell_text)
    # Compute this on the SHELL TEXT, never the whole command: a heredoc body
    # that merely CONTAINS the characters "| bash" (a test fixture, a doc, a
    # patch script) would otherwise flip the flag and drag the body back in as
    # live commands. That is the data-versus-execution confusion one level down.
    piped = pipes_into_interpreter(shell_text)

    # What a heredoc body IS depends on what consumes it: `bash <<EOF` is shell,
    # `python3 - <<EOF` is Python (covered by the inline scan), and `cat > f <<EOF`
    # is a file being written, which is data and must not be analyzed at all.
    inline_bodies = []
    run_as_shell = [command]    # the raw text, since shell_text keeps a heredoc's opener alone
    for intro, body in heredoc_bodies:
        consumer = head_token(intro)
        if consumer in ("bash", "sh", "zsh", "ksh", "dash"):
            segs.extend(split_segments(body))
            run_as_shell.append(body)
        elif consumer in ("python", "python3", "node", "perl", "ruby"):
            inline_bodies.append(body)
    if piped:
        for _intro, body in heredoc_bodies:
            segs.extend(split_segments(body))
            run_as_shell.append(body)

    # When the command pipes into an interpreter, the text an `echo` or `printf`
    # emits IS the script that runs. Analyze that payload as commands in its own
    # right, or `echo "rm -rf /path" | bash` passes: the outer segment's head is
    # `echo`, so no filesystem rule ever looks inside the quotes.
    if piped:
        for seg in list(segs):
            if head_token(seg) not in ("echo", "printf", "cat"):
                continue
            for m in re.finditer(r'"([^"]*)"|\'([^\']*)\'', seg):
                payload = m.group(1) or m.group(2) or ""
                if payload.strip():
                    segs.extend(split_segments(payload))
                    run_as_shell.append(payload)

    blocks = []
    warns = []
    for i, seg in enumerate(segs):
        verdict, reason = check_segment(seg, cwd, segs, i, piped)
        if verdict == "block":
            blocks.append((seg, reason))
        elif verdict == "warn":
            warns.append((seg, reason))

    # A `cd` inside brackets or a block may not move the shell, so such a command is also judged
    # in every folder it could run in. These come after the reading above, so they only add.
    reader = getattr(_parse_module, "extra_folders", None)
    every_folder = []
    for text in run_as_shell if reader else []:
        every_folder += [f for f in reader(text, cwd) if f not in every_folder]
    seen = set(warns)
    for folder in every_folder:
        for i, seg in enumerate(segs):
            verdict, reason = check_segment(seg, folder, segs, i, piped, fixed_cwd=True)
            if verdict == "block":
                blocks.append((seg, reason + "\n\nThis command holds a `cd` inside brackets or a "
                               "block, so it is judged in every folder it could run in. An absolute "
                               "path names the target whatever the `cd` does."))
            elif verdict == "warn" and (seg, reason) not in seen:
                seen.add((seg, reason))
                warns.append((seg, reason))

    for body in inline_bodies:
        if INLINE_DESTRUCTIVE.search(body):
            warns.append(("(heredoc script)",
                          "an inline script deletes files; confirm the path it "
                          "targets before relying on the result"))

    if blocks:
        seg, reason = blocks[0]
        sys.stderr.write(
            "BLOCKED by destructive-command-guard\n\n"
            "  " + seg.strip()[:200] + "\n\n" + reason + "\n")
        return 2

    if warns:
        lines = []
        for seg, reason in warns[:3]:
            lines.append("  " + seg.strip()[:120] + "\n    " + reason)
        json.dump({"hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "additionalContext":
                "DESTRUCTIVE-COMMAND WARNING (not blocked, proceed if intended):\n"
                + "\n".join(lines)
                + "\nConfirm the target is what you mean before relying on the result."
        }}, sys.stdout)
        sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:  # fail open, but loudly
        try:
            json.dump({"hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "additionalContext":
                    "destructive-command-guard failed to run (" + type(exc).__name__
                    + "), so this command was NOT checked. The guard is failing open "
                      "by design; fix it rather than trusting the silence."
            }}, sys.stdout)
        except Exception:
            pass
        sys.exit(0)
