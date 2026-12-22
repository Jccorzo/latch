#!/usr/bin/env python3
"""Runs verify/claude-code.sh and records what the lab needs as evidence.

The checks are the ones of verify/claude-code.sh; nothing is tested here. That
script writes no time and no commit per round, so this one starts it once for
every scenario and round, notes how each run ended, and writes the draft
result with its log. Every run is a new daemon, a new pairing and a new
project.

Claude Code gets a new configuration directory through CLAUDE_CONFIG_DIR, so
your settings and your sign-in are not used. It needs a key from the
environment.
"""

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_lib"))
from recipe import REPO, checkout, local_endpoints, now, one_line, os_version, write_result  # noqa: E402

SCRIPT = REPO / "verify/claude-code.sh"
KEYS = ("ANTHROPIC_API_KEY", "CLAUDE_CODE_OAUTH_TOKEN")
SCENARIOS = ("approve-runs", "deny-blocks", "timeout-falls-back", "daemon-stopped", "steer-reaches-model",
             "bypass-mode", "edit-args")


def main():
    parser = argparse.ArgumentParser(description="Records runs of verify/claude-code.sh as evidence for the lab")
    parser.add_argument("--result", required=True, help="the draft result file to write, ending in .toml")
    parser.add_argument("--repeat", type=int, default=2, help="rounds per scenario (default 2)")
    parser.add_argument("--only", help="only these scenarios (comma-separated)")
    parser.add_argument("--model", default="haiku", help="model for the runs (default haiku)")
    parser.add_argument("--all", action="store_true", help="every scenario; this is the default")
    options = parser.parse_args()
    scenarios = options.only.split(",") if options.only else SCENARIOS
    if set(scenarios) - set(SCENARIOS) or options.repeat < 2 or not options.result.endswith(".toml"):
        parser.error(f"scenarios are {', '.join(SCENARIOS)}; --repeat is 2 or more; --result ends in .toml")
    if os.environ.get("LATCH_BIN_DIR"):
        parser.error("unset LATCH_BIN_DIR: a result needs programs built from this commit")
    if local_endpoints():
        parser.error(f"a result needs a real model, but {', '.join(local_endpoints())} points to this machine")
    claude = os.environ.get("CLAUDE", "claude")
    if not shutil.which(claude):
        parser.error("Claude Code was not found")
    if not any(os.environ.get(key) for key in KEYS):
        parser.error(f"set {' or '.join(KEYS)}: the runs use a new configuration, so a sign-in you have is not found")
    version = subprocess.run([claude, "--version"], capture_output=True, text=True).stdout.strip()

    commit, clean = checkout()
    started, head, summary, rounds, lines = now(), None, [], [], []
    for scenario in scenarios:
        outcomes, note = [], ""
        for number in range(1, options.repeat + 1):
            begun, clock = now(), time.time()
            with tempfile.TemporaryDirectory(prefix="latch-recipe.") as scratch:
                work = Path(scratch, "work")
                draft = Path(scratch, "draft.toml")
                config = Path(scratch, "claude-config")
                work.mkdir()
                config.mkdir()
                done = subprocess.run([SCRIPT, "--only", scenario, "--model", options.model, "--work", work, "--result",
                                       draft], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                                      stdin=subprocess.DEVNULL, env={**os.environ, "CLAUDE_CONFIG_DIR": str(config)})
                said = re.search(rf"^(PASS|FAIL|SKIP) +{scenario}(?:: (.*))?$", done.stdout, re.M)
                if not said or not draft.is_file():
                    sys.exit(f"{SCRIPT.name} did not finish {scenario}:\n{done.stdout[-1500:]}")
                values = dict(re.findall(r'^(latch_version|phone) = "(.*)"$', draft.read_text(), re.M))
                seen = work / "logs/phone-events.log"
                requests = len(seen.read_text().splitlines()) if seen.is_file() else 0
            if not head:
                head = {"what": "recipe", "ade_id": "claude-code", "adapter": "A1", "ade_version": version,
                        "latch_version": values["latch_version"], "latch_commit": commit, "clean_checkout": clean,
                        "built_by_script": True, "phone": values["phone"], "model": options.model,
                        "os_version": os_version(), "started_at": started}
                lines.append(json.dumps(head, sort_keys=True))
            outcome, detail = {"PASS": "pass", "FAIL": "fail"}.get(said[1], "not_run"), one_line(said[2] or "")
            print(f"{said[1]}  {scenario}, round {number}{': ' + detail if detail else ''}", flush=True)
            if outcome == "not_run":
                outcomes, note = [], detail or "the script skipped it"
                rounds = [r for r in rounds if r["scenario"] != scenario]
                break
            entry = {"scenario": scenario, "round": number, "outcome": outcome, "started_at": begun,
                     "seconds": round(time.time() - clock, 1), "requests": requests}
            rounds.append(entry)
            if outcome == "fail" or not note:
                note = detail
            outcomes.append(outcome)
        worst = "fail" if "fail" in outcomes else "pass" if outcomes else "not_run"
        summary.append((scenario, worst, note))
        lines += [json.dumps({"what": "round", "detail": note, **r}, sort_keys=True) for r in rounds
                  if r["scenario"] == scenario]
    if checkout() != (commit, clean):
        sys.exit("the checkout changed during the run; nothing was written")
    finished = now()
    lines.append(json.dumps({"what": "end", "finished_at": finished}))
    write_result(Path(options.result), head, (), summary, rounds, lines, finished)
    return 0 if all(outcome == "pass" for _, outcome, _ in summary) else 1


if __name__ == "__main__":
    sys.exit(main())
