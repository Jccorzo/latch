#!/usr/bin/env python3
"""Makes a hook input recorded by `claude-code.sh --record` safe to commit.

    verify/scrub-hook-input.py RECORDED.json > crates/latch-adapters/tests/fixtures/claude/captured_NAME.json

What it changes:

- `session_id`, `prompt_id`, `tool_use_id` and `agent_id` become fixed values.
- `transcript_path` and `agent_transcript_path` become made-up paths.
- The directory in `cwd` becomes `/home/dev/src/latch-verify` wherever it
  appears.
- `prompt` and `last_assistant_message`, which hold conversation text, become
  a placeholder.

Everything else is kept, so that the file still shows what Claude Code sent.
The script refuses to print a result that still holds a path outside the
project. Read the output before you commit it: a tool input or a tool result
can hold anything.
"""

import json
import sys

SESSION = "0b7f6c1e-3a52-4d0e-9f1b-6f2f4c8a9d10"
PROMPT = "7c9e6679-7425-40de-944b-e07fc1f90ae7"
TOOL_USE = "toolu_01AbCdEfGhIjKlMnOpQrStUv"
AGENT = "a0123456789abcdef"
PROJECT = "/home/dev/src/latch-verify"
TRANSCRIPTS = "/home/dev/.claude/projects/-home-dev-src-latch-verify/" + SESSION
REMOVED = "(text removed)"
SUSPECT = ("/tmp/", "/root", "/Users/", "/home/", "/var/", "C:\\")


def replace_paths(value, old):
    if isinstance(value, str):
        return value.replace(old, PROJECT) if old else value
    if isinstance(value, list):
        return [replace_paths(item, old) for item in value]
    if isinstance(value, dict):
        return {key: replace_paths(item, old) for key, item in value.items()}
    return value


def strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, list):
        for item in value:
            yield from strings(item)
    elif isinstance(value, dict):
        for item in value.values():
            yield from strings(item)


def scrub(recorded):
    cwd = recorded.get("cwd") or ""
    out = replace_paths(recorded, cwd)
    fixed = {
        "session_id": SESSION,
        "prompt_id": PROMPT,
        "tool_use_id": TOOL_USE,
        "agent_id": AGENT,
        "transcript_path": TRANSCRIPTS + ".jsonl",
        "agent_transcript_path": TRANSCRIPTS + "/subagents/agent-" + AGENT + ".jsonl",
        "prompt": REMOVED,
        "last_assistant_message": REMOVED,
    }
    for key, value in fixed.items():
        if key in out and out[key] is not None:
            out[key] = value
    response = out.get("tool_response")
    if isinstance(response, dict) and "agentId" in response:
        # The result of a subagent: its report, token counts and more.
        out["tool_response"] = {"agentId": AGENT, "agentType": response.get("agentType"), "content": REMOVED}
    return out


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    with open(sys.argv[1]) as source:
        out = scrub(json.load(source))
    for text in strings(out):
        rest = text.replace(PROJECT, "").replace(TRANSCRIPTS, "")
        if any(mark in rest for mark in SUSPECT):
            sys.exit("refusing: a path outside the project is left in the input: " + text[:80])
    json.dump(out, sys.stdout, indent=2)
    sys.stdout.write("\n")


main()
