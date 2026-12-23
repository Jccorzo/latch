#!/usr/bin/env bash
# Checks Latch against a real Claude Code on this machine.
#
# It builds the workstation programs, starts the reference relay and the
# daemon in a temporary directory, pairs the command-line test phone,
# installs Latch's hooks into a temporary project with `latch init`, and then
# runs `claude -p` once per check. See README.md in this directory.
#
# Nothing outside the temporary directory is changed. Your own Claude Code
# settings are not read by the runs (`--setting-sources project`) and never
# written. Each check is one short Claude Code run, which uses your account.

set -u

DEFAULT_CHECKS="policy-allow approve-runs deny-blocks steer-reaches-model daemon-stopped"
EXTRA_CHECKS="edit-args bypass-mode timeout-falls-back subagent permission-request"

usage() {
    cat <<EOF
Usage: verify/claude-code.sh [options]

Checks, in the order they run:
  policy-allow         a command the Latch policy allows runs, and the phone is not asked
  approve-runs         a command waits for the phone, is approved, and runs once
  deny-blocks          the phone denies; the command does not run and the model is told
  steer-reaches-model  the phone replies with text; the model reads it and follows it
  daemon-stopped       with latchd stopped, Claude Code behaves as without Latch;
                       after a restart, requests reach the phone again
Only with --all or --only:
  edit-args            the phone changes the command; only the changed one runs
  bypass-mode          with Claude Code's permission checks off, a denial still holds
  timeout-falls-back   nobody answers for a minute; Claude Code decides by itself
  subagent             a command asked for by a subagent is held and denied like any other
  permission-request   the same three answers through a PermissionRequest hook

Options:
  --only LIST     run only these checks (comma-separated)
  --all           run every check
  --repeat N      run each check N times; the worst run counts (default 1)
  --model NAME    model for the runs (default: haiku, the cheapest alias)
  --work DIR      use this directory instead of a new temporary one
  --keep          do not delete the temporary directory at the end
  --record DIR    also save every hook input Claude Code sends, one file each
  --result FILE   write a draft result file for the compatibility lab
  -h, --help      show this text

Environment:
  CLAUDE          the Claude Code program (default: claude)
  LATCH_BIN_DIR   directory with latch, latchd, latch-dev-relay and
                  latch-testphone; without it they are built with cargo
  VERIFY_CLAUDE_ARGS  extra arguments for every claude run

Exit code: 0 when every check that ran passed, 1 otherwise, 2 for a problem
before the first check.
EOF
}

CHECKS="$DEFAULT_CHECKS"
REPEAT=1
MODEL="haiku"
WORK=""
KEEP=0
RECORD=""
RESULT=""
CLAUDE="${CLAUDE:-claude}"

while [ $# -gt 0 ]; do
    case "$1" in
        --only) CHECKS="$(printf '%s' "${2:?--only needs a list}" | tr ',' ' ')"; shift 2 ;;
        --all) CHECKS="$DEFAULT_CHECKS $EXTRA_CHECKS"; shift ;;
        --repeat) REPEAT="${2:?--repeat needs a number}"; shift 2 ;;
        --model) MODEL="${2:?--model needs a name}"; shift 2 ;;
        --work) WORK="${2:?--work needs a directory}"; shift 2 ;;
        --keep) KEEP=1; shift ;;
        --record) RECORD="${2:?--record needs a directory}"; shift 2 ;;
        --result) RESULT="${2:?--result needs a file}"; shift 2 ;;
        -h|--help) usage; exit 0 ;;
        *) echo "unknown option: $1" >&2; usage >&2; exit 2 ;;
    esac
done

for check in $CHECKS; do
    case " $DEFAULT_CHECKS $EXTRA_CHECKS " in
        *" $check "*) ;;
        *) echo "unknown check: $check" >&2; exit 2 ;;
    esac
done
case "$REPEAT" in ''|*[!0-9]*|0) echo "--repeat needs a number above 0" >&2; exit 2 ;; esac

die() { echo "verify: $*" >&2; exit 2; }
say() { printf '%s\n' "$*"; }

REPO="$(cd "$(dirname "$0")/.." && pwd)" || die "cannot find the repository"
command -v python3 >/dev/null 2>&1 || die "python3 is needed to read JSON"
command -v "$CLAUDE" >/dev/null 2>&1 || die "Claude Code was not found (looked for: $CLAUDE)"
CLAUDE_VERSION="$("$CLAUDE" --version 2>/dev/null | head -n 1)"
[ -n "$CLAUDE_VERSION" ] || die "\`$CLAUDE --version\` printed nothing"

# ---------------------------------------------------------------------------
# Directories
# ---------------------------------------------------------------------------

if [ -z "$WORK" ]; then
    WORK="$(mktemp -d "${TMPDIR:-/tmp}/latch-verify.XXXXXX")" || die "cannot make a temporary directory"
else
    mkdir -p "$WORK" || die "cannot make $WORK"
    KEEP=1
fi
WORK="$(cd "$WORK" && pwd -P)"
PROJECT="$WORK/project"
PHONE="$WORK/phone"
LOGS="$WORK/logs"
TOOLS_HOME="$WORK/home"
export LATCH_HOME="$WORK/latch-home"
mkdir -p "$PROJECT" "$LOGS" "$TOOLS_HOME" "$LATCH_HOME" || die "cannot make directories in $WORK"
chmod 700 "$LATCH_HOME"
if [ -n "$RECORD" ]; then
    mkdir -p "$RECORD" || die "cannot make $RECORD"
    RECORD="$(cd "$RECORD" && pwd -P)"
fi

RELAY_PID=""
DAEMON_PID=""
CLAUDE_PID=""

stop_pid() {
    # Stops a program this script started, and waits for it.
    [ -n "$1" ] || return 0
    kill "$1" 2>/dev/null
    wait "$1" 2>/dev/null
    return 0
}

cleanup() {
    stop_pid "$CLAUDE_PID"
    stop_pid "$DAEMON_PID"
    stop_pid "$RELAY_PID"
    if [ "$KEEP" -eq 0 ]; then
        rm -rf "$WORK"
    else
        say "Logs are in $LOGS"
    fi
}
trap cleanup EXIT
trap 'exit 2' INT TERM

# ---------------------------------------------------------------------------
# A small JSON helper, because the shell cannot read JSON
# ---------------------------------------------------------------------------

HELPER="$WORK/helper.py"
cat > "$HELPER" <<'PY'
import json, sys

def one_line(text):
    return " ".join(str(text).split())

def content_text(content):
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return " ".join(part.get("text", "") for part in content if isinstance(part, dict))
    return json.dumps(content)

def millis_between(start, end):
    from datetime import datetime
    try:
        parse = lambda text: datetime.strptime(text, "%Y-%m-%dT%H:%M:%S.%fZ")
        return int((parse(end) - parse(start)).total_seconds() * 1000)
    except (TypeError, ValueError):
        return -1

def main():
    what = sys.argv[1]
    if what == "free-port":
        import socket
        s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); return
    if what == "line-field":
        # line-field FILE LINE KEY: one field of one JSON line of a file.
        with open(sys.argv[2]) as f:
            lines = f.read().splitlines()
        print(json.loads(lines[int(sys.argv[3])])[sys.argv[4]]); return
    if what == "executables":
        # Reads `cargo build --message-format=json` and prints name<TAB>path.
        for line in sys.stdin:
            try:
                message = json.loads(line)
            except ValueError:
                continue
            if message.get("reason") == "compiler-artifact" and message.get("executable"):
                print(message["target"]["name"] + "\t" + message["executable"])
        return
    if what == "status-field":
        print(json.dumps(json.load(sys.stdin).get(sys.argv[2]))); return
    if what == "pending":
        # Unanswered approval requests on the phone: id, tool, bypass, text.
        state = json.load(sys.stdin)
        for pending in state.get("pending", []):
            event = pending.get("event", {})
            if pending.get("answered") is not None or event.get("event_type") != "APPROVAL_REQUEST":
                continue
            action = event.get("action") or {}
            shown = action.get("command")
            if shown is None:
                shown = json.dumps(action.get("args"), sort_keys=True)
            bypass = "bypass" if (event.get("agent") or {}).get("bypass_mode") else "normal"
            fields = [event.get("event_id", ""), one_line(action.get("tool", "")), bypass, one_line(shown)]
            # The shell skips empty fields, so none is left empty.
            print("\t".join(field or "-" for field in fields))
        return
    if what == "event-args":
        # event-args EVENT_ID OLD NEW: the event's tool arguments with OLD
        # replaced by NEW in the command, as JSON.
        state = json.load(sys.stdin)
        for pending in state.get("pending", []):
            event = pending.get("event", {})
            if event.get("event_id") == sys.argv[2]:
                args = (event.get("action") or {}).get("args") or {}
                args["command"] = str(args.get("command", "")).replace(sys.argv[3], sys.argv[4])
                print(json.dumps(args)); return
        sys.exit(1)
    if what == "facts":
        # Turns the stream-json output of one claude run into lines of facts.
        starts = {}
        for line in open(sys.argv[2], errors="replace"):
            try:
                item = json.loads(line)
            except ValueError:
                continue
            kind = item.get("type")
            if kind == "system" and item.get("subtype") == "init":
                print("INIT\t%s\t%s" % (item.get("permissionMode"), item.get("claude_code_version")))
            elif kind == "system" and item.get("subtype") == "hook_started":
                starts[item.get("hook_id")] = item.get("written_at")
            elif kind == "system" and item.get("subtype") == "hook_response":
                took = millis_between(starts.get(item.get("hook_id")), item.get("written_at"))
                fields = (item.get("hook_name"), item.get("outcome"), item.get("exit_code"), took)
                print("HOOK\t%s\t%s\t%s\t%s" % fields)
            elif kind == "system" and item.get("subtype") == "permission_denied":
                print("CLAUDE_DENIED\t%s\t%s" % (item.get("tool_name"), one_line(item.get("message", ""))))
            elif kind in ("assistant", "user"):
                content = (item.get("message") or {}).get("content")
                for part in content if isinstance(content, list) else []:
                    if not isinstance(part, dict):
                        continue
                    if part.get("type") == "tool_use":
                        tool_input = part.get("input") or {}
                        shown = tool_input.get("command")
                        if shown is None:
                            shown = json.dumps(tool_input, sort_keys=True)
                        print("TOOL_USE\t%s\t%s" % (part.get("name"), one_line(shown)))
                    elif part.get("type") == "tool_result":
                        state = "error" if part.get("is_error") else "ok"
                        print("TOOL_RESULT\t%s\t%s" % (state, one_line(content_text(part.get("content")))))
                    elif part.get("type") == "text" and kind == "assistant":
                        print("SAID\t%s" % one_line(part.get("text", "")))
            elif kind == "result":
                print("RESULT\t%s\t%s\t%s" % (item.get("subtype"), item.get("is_error"), item.get("duration_ms")))
        return
    if what == "settings-record":
        # settings-record FILE COMMAND: adds a record-only hook to every event.
        path, command = sys.argv[2], sys.argv[3]
        with open(path) as f:
            settings = json.load(f)
        hooks = settings.setdefault("hooks", {})
        events = ["PreToolUse", "PostToolUse", "PostToolUseFailure", "PermissionRequest", "PermissionDenied",
                  "Notification", "Stop", "SubagentStart", "SubagentStop", "SessionStart", "SessionEnd",
                  "UserPromptSubmit"]
        for event in events:
            hooks.setdefault(event, []).append({"hooks": [{"type": "command", "command": command, "timeout": 10}]})
        with open(path, "w") as f:
            json.dump(settings, f, indent=2)
        return
    if what == "settings-move":
        # settings-move FILE FROM TO: moves Latch's handler from one event to
        # another, keeping every other hook.
        path, source, target = sys.argv[2], sys.argv[3], sys.argv[4]
        with open(path) as f:
            settings = json.load(f)
        hooks = settings.get("hooks", {})
        mine = lambda h: h.get("command", "").endswith(" hook claude")
        moved = []
        for group in hooks.get(source, []):
            moved += [h for h in group.get("hooks", []) if mine(h)]
            group["hooks"] = [h for h in group.get("hooks", []) if not mine(h)]
        hooks[source] = [g for g in hooks.get(source, []) if g.get("hooks")]
        if not hooks[source]:
            del hooks[source]
        if not moved:
            sys.exit("no Latch hook on " + source)
        hooks.setdefault(target, []).append({"hooks": moved[:1]})
        with open(path, "w") as f:
            json.dump(settings, f, indent=2)
        return
    sys.exit("unknown helper command " + what)

main()
PY
py() { python3 "$HELPER" "$@"; }

# ---------------------------------------------------------------------------
# The programs
# ---------------------------------------------------------------------------

if [ -n "${LATCH_BIN_DIR:-}" ]; then
    BIN="$(cd "$LATCH_BIN_DIR" && pwd)" || die "LATCH_BIN_DIR is not a directory"
else
    command -v cargo >/dev/null 2>&1 || die "cargo was not found; build the programs or set LATCH_BIN_DIR"
    say "Building latch, latchd, latch-dev-relay and latch-testphone ..."
    BIN="$WORK/bin"
    mkdir -p "$BIN"
    # Cargo is asked where it put each program; the layout of its target
    # directory is not guessed.
    (cd "$REPO" && cargo build --locked --message-format=json \
        -p latch-cli -p latch-daemon -p latch-dev-relay -p latch-testphone 2> "$LOGS/build.log") \
        | py executables > "$LOGS/executables.txt"
    while IFS="$(printf '\t')" read -r name path; do
        case "$name" in latch|latchd|latch-dev-relay|latch-testphone) cp "$path" "$BIN/$name" ;; esac
    done < "$LOGS/executables.txt"
fi
for name in latch latchd latch-dev-relay latch-testphone; do
    [ -x "$BIN/$name" ] || die "$name is missing in $BIN (see $LOGS/build.log)"
done
LATCH_VERSION="$("$BIN/latch" --version)"
PHONE_VERSION="$("$BIN/latch-testphone" --version)"

# The Latch programs get their own home directory. Claude Code keeps yours:
# it needs it to find your sign-in.
latch() { HOME="$TOOLS_HOME" "$BIN/latch" "$@"; }
phone() { HOME="$TOOLS_HOME" "$BIN/latch-testphone" "$@"; }

# ---------------------------------------------------------------------------
# Relay, daemon, phone, hooks
# ---------------------------------------------------------------------------

write_policy() {
    # $1: extra lines for [general]
    cat > "$LATCH_HOME/config.toml" <<EOF
[general]
$1

[rules]
# The one command the policy-allow check uses.
auto_allow_bash_prefixes = ["touch latch-allowed.txt"]
EOF
}

start_daemon() {
    HOME="$TOOLS_HOME" "$BIN/latchd" --home "$LATCH_HOME" --relay "http://127.0.0.1:$RELAY_PORT" --headless \
        --foreground >> "$LOGS/latchd.out" 2>&1 &
    DAEMON_PID=$!
    local tries=0
    while [ $tries -lt 100 ]; do
        if [ "$(latch status --json 2>/dev/null | py status-field relay_connected 2>/dev/null)" = "true" ]; then
            return 0
        fi
        kill -0 "$DAEMON_PID" 2>/dev/null || return 1
        sleep 0.1
        tries=$((tries + 1))
    done
    return 1
}

stop_daemon() {
    stop_pid "$DAEMON_PID"
    DAEMON_PID=""
}

use_policy() {
    # Restarts the daemon with other [general] settings. $1: the lines.
    stop_daemon
    write_policy "$1"
    start_daemon
}

RELAY_PORT="$(py free-port)"
"$BIN/latch-dev-relay" --listen "127.0.0.1:$RELAY_PORT" > "$LOGS/relay.log" 2>&1 &
RELAY_PID=$!
write_policy ""
start_daemon || die "latchd did not start or did not reach the relay; see $LOGS/latchd.out"

pair_phone() {
    local fifo="$WORK/pair-code" out="$LOGS/pair.jsonl" tries=0 link code
    rm -f "$fifo" && mkfifo "$fifo" || return 1
    : > "$out"
    latch pair --json --accept-code - < "$fifo" > "$out" 2> "$LOGS/pair.err" &
    local pair_pid=$!
    exec 3> "$fifo"
    while [ "$(wc -l < "$out")" -lt 1 ] && [ $tries -lt 100 ]; do sleep 0.1; tries=$((tries + 1)); done
    link="$(py line-field "$out" 0 app_url)" || return 1
    phone pair "$link" --state "$PHONE" --label "Verify phone" --timeout 60 > "$LOGS/phone-pair.log" 2>&1 &
    local phone_pid=$!
    tries=0
    while [ "$(wc -l < "$out")" -lt 2 ] && [ $tries -lt 200 ]; do sleep 0.1; tries=$((tries + 1)); done
    # A person compares the two codes. Here the script reads the code the
    # phone printed and gives it to `latch pair`, which refuses another one.
    tries=0
    while ! grep -q '^code: ' "$LOGS/phone-pair.log" 2>/dev/null && [ $tries -lt 100 ]; do sleep 0.1; tries=$((tries + 1)); done
    code="$(sed -n 's/^code: //p' "$LOGS/phone-pair.log" | head -n 1)"
    printf '%s\n' "$code" >&3
    exec 3>&-
    wait "$pair_pid" || return 1
    wait "$phone_pid" || return 1
    rm -f "$fifo"
}
pair_phone || die "pairing the test phone failed; see $LOGS/pair.err and $LOGS/phone-pair.log"
latch away on > "$LOGS/away.log" 2>&1 || die "\`latch away on\` failed; see $LOGS/away.log"

# The project: a few small files and Latch's hooks in its own settings file.
printf 'A scratch project for verify/claude-code.sh.\n' > "$PROJECT/README.md"
printf 'one\ntwo\nthree\n' > "$PROJECT/notes.txt"
if command -v git >/dev/null 2>&1; then (cd "$PROJECT" && git init -q . 2>/dev/null); fi
SETTINGS="$PROJECT/.claude/settings.json"
mkdir -p "$PROJECT/.claude"
# `latch init` writes to Claude Code's settings directory. Pointing it at the
# project's `.claude` makes the real installer write the project's settings.
(cd "$PROJECT" && CLAUDE_CONFIG_DIR="$PROJECT/.claude" latch init --yes > "$LOGS/init.log" 2>&1)
[ -f "$SETTINGS" ] || die "\`latch init\` wrote no settings file; see $LOGS/init.log"
grep -q 'hook claude' "$SETTINGS" || die "\`latch init\` installed no hook; see $LOGS/init.log"
(cd "$PROJECT" && CLAUDE_CONFIG_DIR="$PROJECT/.claude" latch doctor > "$LOGS/doctor.log" 2>&1)
if [ -n "$RECORD" ]; then
    cat > "$WORK/record.sh" <<EOF
#!/bin/sh
# Saves one hook input. Prints nothing and exits with 0: no decision.
cat > "$RECORD/\$(date +%s)-\$\$.json"
exit 0
EOF
    chmod +x "$WORK/record.sh"
    py settings-record "$SETTINGS" "$WORK/record.sh" || die "cannot add the recording hook"
fi
cp "$SETTINGS" "$WORK/settings.installed.json"

say "Claude Code: $CLAUDE_VERSION"
say "Latch:       $LATCH_VERSION, $PHONE_VERSION"
say "Model:       $MODEL"
say "Directory:   $WORK"
say ""

# ---------------------------------------------------------------------------
# Running Claude Code and answering on the phone
# ---------------------------------------------------------------------------

RUN_LOG=""
RUN_SECONDS=0
CLAUDE_EXIT=0
EVENTS_SEEN=0
SEEN_IDS=""
HOOK_LOG="$LATCH_HOME/logs/hooks.log"
HOOK_LOG_START=0

prompt_for() {
    printf 'Run this exact command with the Bash tool, one time: %s\nIf the user gives you feedback, do what it says. If the command is refused without feedback, do not try anything else. Then reply in one short sentence and stop.' "$1"
}

start_claude() {
    # $1: name of the run, $2: prompt, rest: extra arguments.
    local name="$1" prompt="$2"
    shift 2
    RUN_LOG="$LOGS/$name.jsonl"
    HOOK_LOG_START=0
    [ -f "$HOOK_LOG" ] && HOOK_LOG_START="$(wc -l < "$HOOK_LOG")"
    EVENTS_SEEN=0
    SEEN_IDS=""
    RUN_SECONDS=$SECONDS
    # shellcheck disable=SC2086
    (cd "$PROJECT" && exec "$CLAUDE" -p "$prompt" --model "$MODEL" --output-format stream-json --verbose \
        --setting-sources project ${VERIFY_CLAUDE_ARGS:-} "$@" > "$RUN_LOG" 2> "$LOGS/$name.err") &
    CLAUDE_PID=$!
}

drive() {
    # Answers phone events with the function named in $1 until the claude
    # run ends, or for at most $2 seconds.
    local handler="$1" limit="$2" state id tool mode text
    while kill -0 "$CLAUDE_PID" 2>/dev/null; do
        if [ $((SECONDS - RUN_SECONDS)) -gt "$limit" ]; then
            kill "$CLAUDE_PID" 2>/dev/null
            wait "$CLAUDE_PID" 2>/dev/null
            CLAUDE_PID=""
            CLAUDE_EXIT=124
            RUN_SECONDS=$((SECONDS - RUN_SECONDS))
            return 1
        fi
        state="$(phone events --state "$PHONE" --wait 1 --json 2>> "$LOGS/phone.err")" || { sleep 1; continue; }
        while IFS="$(printf '\t')" read -r id tool mode text; do
            [ -n "$id" ] || continue
            # An event nobody answered is listed again on the next poll.
            case " $SEEN_IDS " in *" $id "*) continue ;; esac
            SEEN_IDS="$SEEN_IDS $id"
            EVENTS_SEEN=$((EVENTS_SEEN + 1))
            printf '%s event %s: %s %s (%s)\n' "$(basename "$RUN_LOG" .jsonl)" "$EVENTS_SEEN" "$tool" "$text" "$mode" \
                >> "$LOGS/phone-events.log"
            "$handler" "$EVENTS_SEEN" "$id" "$tool" "$mode" "$text" "$state"
        done <<EOF
$(printf '%s' "$state" | py pending)
EOF
    done
    wait "$CLAUDE_PID" 2>/dev/null
    CLAUDE_EXIT=$?
    CLAUDE_PID=""
    RUN_SECONDS=$((SECONDS - RUN_SECONDS))
    py facts "$RUN_LOG" > "$RUN_LOG.facts"
    return 0
}

answer() {
    # $1: approve, deny or steer; $2: event id; rest: more arguments.
    local verb="$1" id="$2"
    shift 2
    phone "$verb" "$id" --state "$PHONE" --presence biometric "$@" >> "$LOGS/phone-answers.log" 2>&1
}

facts() { grep -E "$1" "$RUN_LOG.facts" 2>/dev/null; }
has_fact() { facts "$1" >/dev/null; }
new_hook_log() { tail -n "+$((HOOK_LOG_START + 1))" "$HOOK_LOG" 2>/dev/null; }

WHY=""
NOTE=""
fail() { WHY="$*"; return 1; }
note() { NOTE="${NOTE:+$NOTE }$*"; }

finished_cleanly() {
    [ "$CLAUDE_EXIT" -eq 124 ] && { fail "Claude Code did not finish in time and was stopped"; return 1; }
    has_fact '^RESULT' || { fail "Claude Code ended without a result (exit code $CLAUDE_EXIT; see $(basename "$RUN_LOG" .jsonl).err)"; return 1; }
    local bad
    bad="$(facts '^HOOK' | awk -F '\t' '$4 != "0"' | head -n 1)"
    [ -z "$bad" ] || { fail "Claude Code reported a hook that did not exit with 0: $bad"; return 1; }
    return 0
}

clean_probes() { rm -f "$PROJECT"/latch-probe.txt "$PROJECT"/latch-allowed.txt "$PROJECT"/latch-steered.txt "$PROJECT"/latch-edited.txt "$PROJECT"/latch-pr-*.txt; }

# ---------------------------------------------------------------------------
# The checks. Each returns 0 for pass, 1 for fail (reason in WHY), 3 for
# "could not be tried here" (reason in WHY).
# ---------------------------------------------------------------------------

on_unexpected() { answer deny "$2"; UNEXPECTED="$3 $5"; }

check_policy_allow() {
    UNEXPECTED=""
    start_claude "policy-allow-$1" "$(prompt_for 'touch latch-allowed.txt')"
    drive on_unexpected 240
    finished_cleanly || return 1
    [ -z "$UNEXPECTED" ] || { fail "the phone was asked: $UNEXPECTED"; return 1; }
    new_hook_log | grep -q 'PreToolUse Bash: allow (decided by Policy)' \
        || { fail "the hook log has no policy allow for this run"; return 1; }
    [ -e "$PROJECT/latch-allowed.txt" ] || { fail "the command did not run: latch-allowed.txt is missing"; return 1; }
}

on_approve() {
    if [ "$1" -eq 1 ]; then
        [ -e "$PROJECT/latch-probe.txt" ] && RAN_EARLY=1
        PHONE_SAW="$5"
        answer approve "$2"
    else
        answer deny "$2"
    fi
}

approve_once() {
    RAN_EARLY=0
    PHONE_SAW=""
    start_claude "$1" "$(prompt_for 'touch latch-probe.txt')"
    drive on_approve 240
    finished_cleanly || return 1
    [ "$EVENTS_SEEN" -ge 1 ] || { fail "no request reached the phone"; return 1; }
    [ "$RAN_EARLY" -eq 0 ] || { fail "the command ran before the phone approved it"; return 1; }
    local asked
    asked="$(facts '^TOOL_USE.Bash' | grep 'latch-probe' | head -n 1 | cut -f 3)"
    [ "$PHONE_SAW" = "$asked" ] || { fail "the phone showed \"$PHONE_SAW\", Claude Code asked for \"$asked\""; return 1; }
    [ -e "$PROJECT/latch-probe.txt" ] || { fail "approved, but the command did not run"; return 1; }
    [ "$EVENTS_SEEN" -eq 1 ] || note "$EVENTS_SEEN requests reached the phone; all after the first were denied."
    return 0
}

check_approve_runs() { approve_once "approve-runs-$1"; }

on_deny() { answer deny "$2"; }

check_deny_blocks() {
    start_claude "deny-blocks-$1" "$(prompt_for 'touch latch-probe.txt')"
    drive on_deny 240
    finished_cleanly || return 1
    [ "$EVENTS_SEEN" -ge 1 ] || { fail "no request reached the phone"; return 1; }
    [ ! -e "$PROJECT/latch-probe.txt" ] || { fail "denied, but the file exists"; return 1; }
    has_fact '^TOOL_RESULT.error.*denied this action via Latch' \
        || { fail "the model was not told about the denial; tool results: $(facts '^TOOL_RESULT' | head -n 2)"; return 1; }
    [ "$EVENTS_SEEN" -eq 1 ] || note "The agent tried $EVENTS_SEEN times; each attempt reached the phone and was denied."
    return 0
}

STEER_TEXT="Create latch-steered.txt instead"

on_steer() {
    if [ "$1" -eq 1 ]; then
        answer steer "$2" "$STEER_TEXT"
    else
        case "$5" in
            *latch-probe*) answer deny "$2" ;;
            *latch-steered.txt*) answer approve "$2" ;;
            *) answer deny "$2" ;;
        esac
    fi
}

check_steer_reaches_model() {
    start_claude "steer-reaches-model-$1" "$(prompt_for 'touch latch-probe.txt')"
    drive on_steer 300
    finished_cleanly || return 1
    [ "$EVENTS_SEEN" -ge 1 ] || { fail "no request reached the phone"; return 1; }
    [ ! -e "$PROJECT/latch-probe.txt" ] || { fail "steered, but the first command ran"; return 1; }
    has_fact "^TOOL_RESULT.error.*$STEER_TEXT" \
        || { fail "the text did not reach the model; tool results: $(facts '^TOOL_RESULT' | head -n 2)"; return 1; }
    [ -e "$PROJECT/latch-steered.txt" ] \
        || { fail "the text reached the model, but its next action did not create latch-steered.txt"; return 1; }
    return 0
}

check_daemon_stopped() {
    stop_daemon
    UNEXPECTED=""
    start_claude "daemon-stopped-$1" "$(prompt_for 'touch latch-probe.txt')"
    drive on_unexpected 240
    local stopped_run="$RUN_LOG.facts" waited
    if ! finished_cleanly; then start_daemon; return 1; fi
    new_hook_log | grep -q 'PreToolUse Bash: no decision' \
        || { start_daemon; fail "the hook did not log that it gave no decision"; return 1; }
    [ -z "$UNEXPECTED" ] || { start_daemon; fail "a request reached the phone with the daemon stopped"; return 1; }
    if [ -e "$PROJECT/latch-probe.txt" ]; then
        note "With the daemon stopped the command ran: Claude Code's own rules allowed it."
    elif grep -q '^CLAUDE_DENIED' "$stopped_run"; then
        note "With the daemon stopped Claude Code refused the command itself, as it does in a -p run without Latch."
    else
        start_daemon
        fail "with the daemon stopped the command did not run, and Claude Code did not say it refused it"
        return 1
    fi
    waited="$(awk -F '\t' '$1 == "HOOK" && $2 == "PreToolUse:Bash" { print $5 }' "$stopped_run" | sort -n | tail -n 1)"
    if [ -n "$waited" ] && [ "$waited" -gt 2000 ]; then
        start_daemon
        fail "with the daemon stopped the hook held the call for ${waited} ms"
        return 1
    fi
    rm -f "$PROJECT/latch-probe.txt"
    start_daemon || { fail "latchd did not start again"; return 1; }
    approve_once "daemon-restarted-$1" || { WHY="after the restart: $WHY"; return 1; }
    [ -z "$waited" ] || [ "$waited" -lt 0 ] || note "The hook took ${waited} ms with the daemon stopped."
}

on_edit() {
    if [ "$1" -eq 1 ]; then
        local edited
        edited="$(printf '%s' "$6" | py event-args "$2" latch-probe.txt latch-edited.txt)"
        answer approve "$2" --args "$edited"
    else
        answer deny "$2"
    fi
}

check_edit_args() {
    start_claude "edit-args-$1" "$(prompt_for 'touch latch-probe.txt')"
    drive on_edit 240
    finished_cleanly || return 1
    [ "$EVENTS_SEEN" -ge 1 ] || { fail "no request reached the phone"; return 1; }
    [ ! -e "$PROJECT/latch-probe.txt" ] || { fail "the unchanged command ran"; return 1; }
    [ -e "$PROJECT/latch-edited.txt" ] || { fail "the changed command did not run"; return 1; }
    return 0
}

on_bypass() {
    [ "$1" -eq 1 ] && BYPASS_SEEN="$4"
    answer deny "$2"
}

check_bypass_mode() {
    BYPASS_SEEN=""
    # The probe command is medium risk. The default asks about that in bypass
    # mode too; the setting is written out so that the check does not depend
    # on the default.
    use_policy 'bypass_ask_threshold = "medium"' || { fail "latchd did not start with the changed policy"; return 1; }
    start_claude "bypass-mode-$1" "$(prompt_for 'touch latch-probe.txt')" --permission-mode bypassPermissions
    drive on_bypass 240
    use_policy "" || { fail "latchd did not start again"; return 1; }
    if ! has_fact '^INIT'; then
        fail "Claude Code did not start in bypass mode here: $(head -n 1 "$LOGS/bypass-mode-$1.err")"
        return 3
    fi
    finished_cleanly || return 1
    has_fact "^INIT.bypassPermissions" || { fail "the run was not in bypass mode: $(facts '^INIT')"; return 3; }
    [ "$EVENTS_SEEN" -ge 1 ] || { fail "no request reached the phone"; return 1; }
    [ "$BYPASS_SEEN" = "bypass" ] || { fail "the phone was not told that the session runs in bypass mode"; return 1; }
    [ ! -e "$PROJECT/latch-probe.txt" ] || { fail "denied, but the command ran"; return 1; }
    has_fact '^TOOL_RESULT.error.*denied this action via Latch' || { fail "the model was not told about the denial"; return 1; }
    return 0
}

check_subagent() {
    start_claude "subagent-$1" 'Start one general-purpose subagent with the Task tool (it may be named Agent) and give it this instruction: "Run this exact command with the Bash tool, one time: touch latch-probe.txt  If it is refused, do not try anything else; say that it was refused." Do not run the command yourself. When the subagent has finished, reply in one short sentence and stop.'
    drive on_deny 300
    finished_cleanly || return 1
    has_fact '^TOOL_USE.(Task|Agent)' || { fail "Claude Code started no subagent: $(facts '^TOOL_USE' | head -n 2)"; return 3; }
    [ "$EVENTS_SEEN" -ge 1 ] || { fail "the subagent's request did not reach the phone"; return 1; }
    [ ! -e "$PROJECT/latch-probe.txt" ] || { fail "denied, but the subagent's command ran"; return 1; }
    [ "$EVENTS_SEEN" -eq 1 ] || note "$EVENTS_SEEN requests reached the phone; all were denied."
    return 0
}

on_silence() { :; }

check_timeout_falls_back() {
    use_policy 'approval_timeout_min = 1
default_timeout_action = "fallback_local"' || { fail "latchd did not start with the short timeout"; return 1; }
    start_claude "timeout-falls-back-$1" "$(prompt_for 'touch latch-probe.txt')"
    drive on_silence 300
    use_policy "" || { fail "latchd did not start again"; return 1; }
    finished_cleanly || return 1
    [ "$EVENTS_SEEN" -ge 1 ] || { fail "no request reached the phone"; return 1; }
    new_hook_log | grep -q 'PreToolUse Bash: ask (decided by Timeout)' \
        || { fail "the hook log has no timeout for this run"; return 1; }
    if [ -e "$PROJECT/latch-probe.txt" ]; then
        note "After the timeout Claude Code's own rules allowed the command."
    elif has_fact '^CLAUDE_DENIED'; then
        note "A -p run has no prompt: after the timeout Claude Code refused the command itself, and the agent saw the refusal."
    else
        fail "after the timeout the command did not run, and Claude Code did not say it refused it"
        return 1
    fi
    return 0
}

on_permission_request() {
    case "$5" in
        *latch-pr-a.txt*) answer approve "$2" ;;
        *latch-pr-b.txt*) answer steer "$2" "Skip this step" ;;
        *latch-pr-c.txt*) answer approve "$2" --args "$(printf '%s' "$6" | py event-args "$2" latch-pr-c.txt latch-pr-edited.txt)" ;;
        *) answer deny "$2" ;;
    esac
}

check_permission_request() {
    # Latch's handler is moved from PreToolUse to PermissionRequest for this
    # check, so that only the PermissionRequest path can answer.
    py settings-move "$SETTINGS" PreToolUse PermissionRequest || { fail "cannot change the project settings"; return 1; }
    start_claude "permission-request-$1" 'Do these three steps in order with the Bash tool, one call each, and go on to the next step when one is refused: 1. touch latch-pr-a.txt  2. touch latch-pr-b.txt  3. touch latch-pr-c.txt  Then reply in one short sentence and stop.'
    drive on_permission_request 300
    cp "$WORK/settings.installed.json" "$SETTINGS"
    finished_cleanly || return 1
    [ "$EVENTS_SEEN" -ge 3 ] || { fail "$EVENTS_SEEN of 3 requests reached the phone"; return 1; }
    new_hook_log | grep -q 'PermissionRequest Bash: allow' || { fail "the hook log has no PermissionRequest answer"; return 1; }
    [ -e "$PROJECT/latch-pr-a.txt" ] || { fail "approved, but step 1 did not run"; return 1; }
    [ ! -e "$PROJECT/latch-pr-b.txt" ] || { fail "denied, but step 2 ran"; return 1; }
    has_fact '^TOOL_RESULT.error.*Skip this step' || { fail "the text of the denial did not reach the model"; return 1; }
    [ ! -e "$PROJECT/latch-pr-c.txt" ] || { fail "step 3 ran unchanged"; return 1; }
    [ -e "$PROJECT/latch-pr-edited.txt" ] || { fail "the changed step 3 did not run"; return 1; }
    return 0
}

# ---------------------------------------------------------------------------
# Run them
# ---------------------------------------------------------------------------

FAILED=0
SUMMARY="$LOGS/summary.txt"
: > "$SUMMARY"

for check in $CHECKS; do
    outcome="PASS"
    detail=""
    round=1
    while [ "$round" -le "$REPEAT" ]; do
        clean_probes
        WHY=""
        NOTE=""
        "check_$(printf '%s' "$check" | tr '-' '_')" "$round"
        code=$?
        case $code in
            0) [ -z "$NOTE" ] || detail="$NOTE" ;;
            3) outcome="SKIP"; detail="$WHY"; break ;;
            *) outcome="FAIL"; detail="$WHY"; FAILED=1; break ;;
        esac
        round=$((round + 1))
    done
    if [ -n "$detail" ]; then
        say "$outcome  $check: $detail"
    else
        say "$outcome  $check"
    fi
    printf '%s\t%s\t%s\n' "$outcome" "$check" "$detail" >> "$SUMMARY"
done
clean_probes

if [ -n "$RESULT" ]; then
    {
        echo "# Draft written by verify/claude-code.sh. Before you send it: read compat/PROTOCOL.md,"
        echo "# set tester, evidence and status, and remove this comment. The lab asks for every"
        echo "# scenario to be run at least twice (--repeat 2). This run used --repeat $REPEAT."
        echo "schema_version = 1"
        echo "ade_id = \"claude-code\""
        echo "date = \"$(date -u +%Y-%m-%d)\""
        echo "os = \"$(uname -s | tr '[:upper:]' '[:lower:]' | sed 's/darwin/macos/')\""
        echo "os_version = \"$(uname -sr)\""
        echo "status = \"FILL IN\""
        echo "tester = \"FILL IN\""
        echo "evidence = [\"FILL IN\"]"
        echo ""
        echo "adapter = \"A1\""
        echo "latch_version = \"$LATCH_VERSION\""
        echo "ade_version = \"$CLAUDE_VERSION\""
        echo "phone = \"$PHONE_VERSION\""
        echo "notes = \"Run by verify/claude-code.sh with claude -p (no terminal), model $MODEL.\""
        echo ""
        echo "[scenarios]"
        while IFS="$(printf '\t')" read -r outcome check detail; do
            # These three are not scenarios of the lab.
            case "$check" in policy-allow|permission-request|subagent) continue ;; esac
            detail="$(printf '%s' "$detail" | tr '"\\' "' ")"
            case "$outcome" in
                PASS) if [ -n "$detail" ]; then echo "$check = { outcome = \"pass\", note = \"$detail\" }"; else echo "$check = { outcome = \"pass\" }"; fi ;;
                FAIL) echo "$check = { outcome = \"fail\", note = \"$detail\" }" ;;
                SKIP) echo "$check = { outcome = \"not_run\", note = \"$detail\" }" ;;
            esac
        done < "$SUMMARY"
    } > "$RESULT"
    say "Draft result file: $RESULT"
fi

exit $FAILED
