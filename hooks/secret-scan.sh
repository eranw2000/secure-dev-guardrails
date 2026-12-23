#!/bin/bash
# Hard-block hook. Enforces SEC-SECRET-01 and SEC-SECRET-02.
#
# Wired as a PreToolUse hook on both Edit/Write and Bash:
#   - Edit/Write: scans the content about to be written for hardcoded credentials and blocks
#     the write before it lands. Also blocks creating credential-bearing files (.env, *.pem,
#     keys, service-account JSON). That branch lives HERE and is unchanged.
#   - Bash: handed to hooks/secret-scan-git.py, which decides whether the command really
#     runs `git commit` or `git push` from the shared quote-aware parse rather than from a
#     regex, resolves WHICH repository, and scans the right subject in it: the index for a
#     commit, the index plus the worktree changes for `commit -a`, and the commits that
#     would leave for a push. See that file's header for why, and for the eight holes
#     review round A closed in it on 2026-09-11.
#
# This file keeps the registration, so settings.json needs no change: it names only
# secret-scan.sh, for both matchers.
#
# Protocol: read JSON from stdin. A PreToolUse hook BLOCKS only via exit code 2 with the
# message on stderr. The stdout {"decision":"block"} / permissionDecision form (without
# hookEventName) is NOT honored for PreToolUse and fails OPEN.
# See https://code.claude.com/docs/en/hooks.md.
#
# Bypass for a genuine false positive: append #allow-secret to the command/edit is NOT honored
# here on purpose. Suppress via standards/baseline.yml (owner,
# expiry and the repo's directory name), so suppressions are auditable instead of inline and
# invisible.

set -u

INPUT=$(cat)
# Without jq, or with input jq cannot read, the tool name would come back empty and
# every call would fall through to "allow". That is a scan that never ran, so block.
if ! command -v jq >/dev/null 2>&1; then
  printf '%s\n' "scanner error: jq is not installed, so this secret scan could not read the tool call. This is not a clean result. Install jq (a command you run yourself with \`! brew install jq\` on macOS, \`! winget install jqlang.jq\` on Windows, or your package manager, runs outside this hook) and re-run." >&2
  exit 2
fi
if ! TOOL=$(printf '%s' "$INPUT" | jq -er '.tool_name // ""' 2>/dev/null); then
  printf '%s\n' "scanner error: the hook input is not readable JSON, so this secret scan could not run. This is not a clean result." >&2
  exit 2
fi

# ---- secret value patterns (kept tight to limit false positives) ----
# The live patterns are the two greps in scan_text_for_secrets() below: a case-sensitive set of
# token signatures, and a case-insensitive assignment pattern (key-like name + quoted value of
# reasonable length, so prose and short values pass). Edit them there.

# grep -E lacks (?i); emulate by lowercasing a copy for the case-insensitive line.
scan_text_for_secrets() {
  local text="$1"
  local path="${2:-}"
  local hit=""
  # In a CODE file a value written without quotes is code: a variable, a constant or an
  # attribute, never a literal secret, which code must quote. So there, a plain name (letters,
  # underscores and dots, no digits) right after = or : is dropped before the assignment grep.
  # A dict entry mapping a secret-named key to a constant's NAME is code, not a secret.
  # Config and shell files are NOT code here: YAML, .env, compose and export lines
  # carry real secrets without quotes.
  local name_sed='s/^//'
  # Also in a CODE file, prose in a comment: after `#` or `//`, a colon or = followed by words
  # joined by a slash and then MORE words (keyword, colon, `before/after are shown`) is a
  # sentence, not a value. A comment value with digits, or with no words after it, still matches.
  local prose_sed='s/^//'
  local ss_code=0
  case "$(printf '%s' "${path##*/}" | tr 'A-Z' 'a-z')" in
    *.py|*.pyi|*.js|*.mjs|*.cjs|*.jsx|*.ts|*.tsx|*.go|*.java|*.kt|*.kts|*.cs|*.rb|*.php|*.swift|*.rs|*.scala|*.dart)
      # A plain name followed by ANOTHER assignment ("A_KEY=x B_KEY=x") is marked with @ first,
      # because dropping it would make the second assignment read as the first one's value. Twice,
      # since each match consumes the next assignment's = and three in a row need a second pass.
      # A name that is ITSELF the target of an assignment after a : (`if x == "p":
      # settings.SECRET_KEY = "<literal>"`) is marked the same way, so the key survives the drop
      # below and the final grep still sees `secret_key = "<literal>"`. Only after a colon, only a name
      # with no digit, and only with a space on BOTH sides of the =: that is exactly a name the drop
      # below would remove, so the mark can only block more, never less.
      name_sed='s/(:)[[:space:]]*([a-z_][a-z_.]*[[:space:]]+=[[:space:]])/\1@\2/g;s/([:=])[[:space:]]*[a-z_][a-z_.]*([[:space:]]+[a-z_][a-z0-9_.]*[:=])/\1@\2/g;s/([:=])[[:space:]]*[a-z_][a-z_.]*([[:space:]]+[a-z_][a-z0-9_.]*[:=])/\1@\2/g;s/([:=])[[:space:]]*[a-z_][a-z_.]*([^a-z0-9_./+=-]|$)/\1\2/g'
      prose_sed='s~((#|//).*[:=])[[:space:]]*[a-z]+(/[a-z]+)+[[:space:]]+[a-z]+~\1~g'
      ss_code=1 ;;
  esac
  # Case-sensitive token patterns.
  if printf '%s' "$text" | grep -Eq '\-\-\-\-\-BEGIN ([A-Z]+ )?PRIVATE KEY\-\-\-\-\-|AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|gh[opsu]_[0-9A-Za-z]{36}|github_pat_[0-9A-Za-z_]{22,}|xox[baprs]-[0-9A-Za-z-]{10,}|xapp-[0-9A-Za-z-]{10,}|AIza[0-9A-Za-z_-]{35}|sk_live_[0-9A-Za-z]{24,}|rk_live_[0-9A-Za-z]{24,}|sk-ant-[0-9A-Za-z_-]{20,}|sk-[A-Za-z0-9]{32,}|eyJ[A-Za-z0-9_=-]{8,}\.[A-Za-z0-9_=-]{8,}\.[A-Za-z0-9_=-]{8,}'; then
    hit="token"
  fi
  # Case-insensitive assignment pattern, on the lines that are NOT reading the value from the
  # environment or a secret store. Measured over 120 real files: every false positive was
  # `api_key = os.environ.get("SOME_NAME")`, where the quoted variable NAME looks like a value.
  # The token signatures above still run over the whole text, so a real credential used as a
  # fallback on an env line is caught there rather than lost here.
  # The sed drops a FUNCTION NAME that directly follows = or : and precedes (, because
  # a call is code, not a literal: `secret = mapnodes.add_node(...)` blocked a test on
  # 2026-09-22. Unquoted literals still match. Board: hooks/tests/test_secret_scan_assignment.py.
  # A Django test settings override (`self.settings(`, `override_settings(`, `modify_settings(`)
  # is skipped like a `settings.` read: a test's fake value there is not a secret.
  # A real token on such a line is still caught above.
  # The env and secret-store skip reads only VALUE sides. Each credential assignment on the line (the same key words as the final grep,
  # then = or :) owns the text up to the next one; a line is skipped only when EVERY such value
  # reads the environment or a secret store. A `#` or `//` after a space ends a value only
  # outside quotes, so `"prefix # " + settings.X` still reads settings.
  # A LATER key whose = or : sits INSIDE quotes is string content, not a second assignment, so
  # `"prefix password=" + settings.X` is one value. The FIRST key on the line always counts, quoted
  # or not. A JSON or YAML
  # key counts anyway: its colon comes after the closing quote. The apostrophe and the backtick open
  # a quote only in a code file, where they delimit strings; in YAML or a shell line an
  # apostrophe is often a word's, and in Markdown a backtick marks inline code.
  # In a code file an unquoted value made of one name (`secret=SECRET_V2,`) is code, never a
  # literal, so it neither breaks the skip nor earns it: the line still needs one real env or
  # secret-store read. A line holding only such names is not skipped here.
  # Two override lists skip a line wherever the shape sits on it, because a test writes a fake
  # value INTO the environment or settings there. OVERRIDE holds shapes that only a test can be
  # (`self.settings(`, `override_settings(`, `mock.patch.dict(os.environ, ...)` with the target
  # as a name or a string), plus a copy of the environment built for a child process
  # (`dict(os.environ, X="...")`, `{**os.environ, ...}`). TEST_OVERRIDE holds shapes that also occur in real code
  # (`os.environ.update(`, `settings.configure(`, `process.env.X = `, a `settings.X = ` line),
  # so it applies only to a file whose path is a test's. A real token on any of these lines is
  # still caught by the token check above.
  # ENV_READ is the one copy of the list; secret-scan-git.py reads it out of this file by name.
  # CRED_KEY must equal the key group of the final grep.
  # awk gets the patterns through ENVIRON, which applies no escape processing to them, and the
  # program uses no [[:space:]] class, which mawk 1.3.3 lacks.
  local ENV_READ='os\.environ|os\.getenv|getenv\(|process\.env|Deno\.env|System\.getenv|GetEnvironmentVariable|dotenv|load_dotenv|config\(|settings\.|\.settings\(|override_settings\(|modify_settings\(|get_secret|SecretClient|KeyVault|secretsmanager'
  local CRED_KEY='(api[_-]?key|secret([_-]?key)?|client[_-]?secret|access[_-]?key|auth[_-]?token|private[_-]?key|refresh[_-]?token|bearer[_-]?token|signing[_-]?key|encryption[_-]?key|session[_-]?secret|connection[_-]?string|password|passwd|pwd)'
  local OVERRIDE='\.settings\(|override_settings\(|modify_settings\(|patch\.dict\([ 	]*["'"'"']?os\.environ|dict\([ 	]*os\.environ|\*\*os\.environ'
  local TEST_OVERRIDE=''
  case "/$(printf '%s' "$path" | tr 'A-Z' 'a-z')" in
    */tests/*|*/test/*|*/__tests__/*|*/test_*.py|*_test.py|*/conftest.py|*.test.[jt]s|*.test.[jt]sx|*.test.mjs|*.spec.[jt]s|*.spec.[jt]sx)
      TEST_OVERRIDE='os\.environ\.(update|setdefault)\(|settings\.configure\(|process\.env\.[A-Za-z_][A-Za-z0-9_]*[ 	]*=[^=]|^[ 	]*settings\.[A-Za-z_][A-Za-z0-9_]*[ 	]*=[^=]' ;;
  esac
  if printf '%s' "$text" \
      | SS_ENV_READ="$ENV_READ" SS_KEY="${CRED_KEY}[\"' ]*[:=]" SS_OVERRIDE="$OVERRIDE" \
        SS_TEST_OVERRIDE="$TEST_OVERRIDE" SS_CODE="$ss_code" awk \
          'function cut_comment(v,   i, n, c, q, p) {
             q = ""; p = ""; n = length(v)
             for (i = 1; i <= n; i++) {
               c = substr(v, i, 1)
               if (q != "") {
                 if (c == "\\") { i++; p = ""; continue }
                 if (c == q) q = ""
                 p = c; continue
               }
               if (c == "\"" || c == "\047" || c == "`") { q = c; p = c; continue }
               if ((p == " " || p == "\t") && (c == "#" || (c == "/" && substr(v, i + 1, 1) == "/")))
                 return substr(v, 1, i - 1)
               p = c
             }
             return v
           }
           function inq(v, k,   i, c, q) {
             q = ""
             for (i = 1; i < k; i++) {
               c = substr(v, i, 1)
               if (q != "") {
                 if (c == "\\") { i++; continue }
                 if (c == q) q = ""
                 continue
               }
               if (c == "\"" || ((c == "`" || c == "\047") && ENVIRON["SS_CODE"] == "1")) q = c
             }
             return q != ""
           }
           function nextkey(lo, from, any,   e) {
             while (from <= length(lo) && match(substr(lo, from), ENVIRON["SS_KEY"])) {
               e = from + RSTART + RLENGTH - 1
               if (any || !inq(lo, e - 1)) { KS = from + RSTART - 1; return e }
               from = e
             }
             return 0
           }
           { if ($0 ~ ENVIRON["SS_OVERRIDE"]) next
             if (ENVIRON["SS_TEST_OVERRIDE"] != "" && $0 ~ ENVIRON["SS_TEST_OVERRIDE"]) next
             lo = tolower($0); nk = 0; ok = 1; env = 0
             vs = nextkey(lo, 1, 1)
             while (vs > 0) {
               nk++
               nx = nextkey(lo, vs, 0)
               ve = (nx > 0) ? KS : length($0) + 1
               v = cut_comment(substr($0, vs, ve - vs))
               if (v ~ ENVIRON["SS_ENV_READ"]) env = 1
               else if (!(ENVIRON["SS_CODE"] == "1" && v ~ /^[ \t]*[A-Za-z_][A-Za-z0-9_.]*[]) \t,;}]*$/)) { ok = 0; break }
               vs = nx
             }
             if (nk > 0 && ok && env) next
             print }' \
      | tr 'A-Z' 'a-z' \
      | sed -E 's/([:=])[[:space:]]*[a-z_][a-z0-9_.]*\(/\1(/g' \
      | sed -E "$name_sed" \
      | sed -E "$prose_sed" \
      | grep -Eq '(api[_-]?key|secret([_-]?key)?|client[_-]?secret|access[_-]?key|auth[_-]?token|private[_-]?key|refresh[_-]?token|bearer[_-]?token|signing[_-]?key|encryption[_-]?key|session[_-]?secret|connection[_-]?string|password|passwd|pwd)["'"'"' ]*[:=]["'"'"' ]*[a-z0-9/+_=.-]{12,}'; then
    hit="${hit:+$hit,}assignment"
  fi
  printf '%s' "$hit"
}

# Filenames that must never be committed (SEC-SECRET-02). Example/sample/template variants pass.
forbidden_path() {
  local p="$1"
  local base
  base=$(basename "$p")
  case "$base" in
    *.example|*.sample|*.template|*.dist) return 1 ;;
  esac
  case "$base" in
    .env|.env.*) return 0 ;;
    *.pem|*.key|*.p12|*.pfx|*.keystore|*.jks) return 0 ;;
    id_rsa|id_dsa|id_ecdsa|id_ed25519) return 0 ;;
    *service-account*.json|*serviceaccount*.json|credentials.json|gcloud-*.json) return 0 ;;
  esac
  return 1
}

deny() {
  # $1 = short reason, $2 = detailed context.
  # A PreToolUse hook blocks ONLY via exit code 2 with the message on stderr. The stdout
  # {"decision":"block"} / permissionDecision form (without hookEventName) is NOT honored
  # for PreToolUse and fails OPEN. See https://code.claude.com/docs/en/hooks.md.
  { printf '%s\n\n%s\n' "$1" "$2"; } >&2
  exit 2
}

# There is deliberately NO warn() helper any more. Every path in this hook either
# allows in silence or blocks with exit 2: a non-blocking advisory was the shape that
# let a missing scanner read as a clean scan (S4, 2026-09-11), and a dead fail-open
# helper sitting in a fail-closed hook is an invitation to reuse it.

case "$TOOL" in
  Edit|Write|MultiEdit)
    FILE_PATH=$(echo "$INPUT" | jq -r '.tool_input.file_path // ""')
    # Content differs by tool: Write uses .content, Edit uses .new_string, MultiEdit uses edits[].new_string.
    CONTENT=$(echo "$INPUT" | jq -r '
      ( .tool_input.content // empty ),
      ( .tool_input.new_string // empty ),
      ( .tool_input.edits[]?.new_string // empty )
    ' 2>/dev/null)

    if [ -n "$FILE_PATH" ] && forbidden_path "$FILE_PATH"; then
      deny \
        "Blocked (SEC-SECRET-02): writing a credential-bearing file ($(basename "$FILE_PATH")) into the repo." \
        "SEC-SECRET-02: files like .env, *.pem, *.key, keystores, and service-account JSON must never be committed. Put this path in .gitignore and load the value from a secret manager or injected env var at runtime. If this is a non-secret template, name it with a .example / .sample / .template suffix."
    fi

    if [ -n "$CONTENT" ]; then
      KINDS=$(scan_text_for_secrets "$CONTENT" "$FILE_PATH")
      if [ -n "$KINDS" ]; then
        deny \
          "Blocked (SEC-SECRET-01): the content being written looks like a hardcoded credential ($KINDS)." \
          "SEC-SECRET-01: hardcoded secrets are a Blocker. Move the value to a secret manager or an injected env var and read it at runtime. If this is a confirmed false positive (e.g. a public test key or a documented example), add an entry to standards/baseline.yml with an owner, an expiry and repo: <directory name of the repo> rather than committing the value. The register REFUSES an entry that names no repo, because a path is not unique across the estate."
      fi
    fi
    exit 0
    ;;

  Bash)
    # The whole Bash branch is delegated. Two reasons it is not done here:
    #   - deciding whether a command runs git needs the shared quote-aware parse in
    #     hooks/_bash_command_parse.py, so `git -C <repo> commit`, `cd <dir> && git` and
    #     `bash -c "git ..."` all resolve to the right repository. A regex over the raw
    #     text missed all three, and read the hook process's own directory as the repo.
    #   - a commit and a push have DIFFERENT subjects. A commit's secret is in the index;
    #     a push's secret can be in a committed-but-unpushed commit while the index is
    #     empty, which the old single `--staged` scan reported as clean.
    #
    # The interpreter: SECRET_SCAN_PYTHON when set, else the first that runs of python3,
    # python and /usr/bin/python3, else py -3. PATH comes first so a working Homebrew or venv python wins
    # over a system stub that only asks to install developer tools. The Python hook is run, not exec'd, so its status can be read:
    # 0 allows, 2 blocks, and ANYTHING else (a crash, a missing or stub interpreter)
    # blocks too, because it means no verdict. The here-string avoids a pipe, whose
    # status would be the last stage's rather than the work's.
    PY_HOOK="${0%/*}/secret-scan-git.py"
    [ -f "$PY_HOOK" ] || PY_HOOK="$HOME/.claude/hooks/secret-scan-git.py"
    if [ -f "$PY_HOOK" ]; then
      PY="${SECRET_SCAN_PYTHON:-}"
      if [ -z "$PY" ]; then
        # A Windows PATH can hold a python3 that only offers to install Python, so
        # a candidate counts only when it runs.
        for CANDIDATE in python3 python /usr/bin/python3; do
          if command -v "$CANDIDATE" >/dev/null 2>&1 && "$CANDIDATE" -c '' >/dev/null 2>&1; then
            PY=$(command -v "$CANDIDATE")
            break
          fi
        done
        if [ -z "$PY" ] && command -v py >/dev/null 2>&1 && py -3 -c '' >/dev/null 2>&1; then
          PY=$(command -v py)
          PY_FLAG=-3
        fi
      fi
      if [ -z "$PY" ]; then
        deny \
          "scanner error: no working Python found, so the git commit / push secret scan did NOT run. This is not a clean result." \
          "Install Python 3, or set SECRET_SCAN_PYTHON to its path, and re-run."
      fi
      "$PY" ${PY_FLAG:-} "$PY_HOOK" <<< "$INPUT"
      STATUS=$?
      case "$STATUS" in
        0|2) exit "$STATUS" ;;
      esac
      deny \
        "scanner error: the git commit / push secret scan stopped with status $STATUS, so it produced no verdict. This is not a clean result." \
        "Interpreter: $PY. Check that it runs (\`$PY --version\`), or set SECRET_SCAN_PYTHON to a working python3, and re-run."
    fi
    # The Python half is missing. BLOCK, exactly as a missing gitleaks binary does.
    # This used to warn and exit 0, on the reasoning that a missing hook file is a
    # harness problem rather than evidence of a secret. That reasoning is wrong about
    # the consequence: silence here is indistinguishable from a clean scan, which is
    # the one failure this hook exists to prevent, and nothing else checks the staged
    # change or the outgoing commits. Review round A, 2026-09-11 (S4).
    deny \
      "scanner error: secret-scan-git.py missing, so the git commit / push secret scan did NOT run. This is not a clean result." \
      "Nothing checked the staged change or the outgoing commits: this hook's write branch only sees the content of an Edit or a Write, never what is already staged or committed. Looked for it at $PY_HOOK and at \$HOME/.claude/hooks/secret-scan-git.py. Restore the file and re-run."
    ;;

  *)
    exit 0
    ;;
esac
