#!/usr/bin/env python3
"""Runs the lab's scenarios against a real GitHub Copilot CLI. See recipe.toml and --help."""

import sys
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_lib"))
from recipe import Tool, main, quoted, write_json  # noqa: E402


class Copilot(Tool):
    id = "github-copilot"
    name = "GitHub Copilot CLI"
    program = "copilot"
    hook = "copilot"
    keys = ("COPILOT_GITHUB_TOKEN", "COPILOT_PROVIDER_API_KEY")
    checks = ("approve-runs", "deny-blocks", "steer-reaches-model", "daemon-stopped", "timeout-falls-back",
              "bypass-mode", "edit-args", "run-complete", "relay-unreachable")
    config_env = {"COPILOT_HOME": ".copilot", "COPILOT_CACHE_HOME": ".cache/copilot"}

    def install(self, lab):
        command = f"{quoted([lab.bin / 'latch', 'hook', 'copilot'])} || true"
        events = {"PreToolUse": 600, "Stop": 10, "notification": 10}
        write_json(lab.home / ".copilot/hooks/latch.json", {"version": 1, "hooks": {
            event: [{"type": "command", "bash": command, "timeoutSec": limit}] for event, limit in events.items()}})

    def command(self, lab, prompt, bypass):
        words = [lab.program, "--prompt", prompt, "--output-format", "json", "--no-auto-update"]
        if bypass:
            words.append("--allow-all-tools")
        return [*words, "--model", lab.model] if lab.model else words

    def scripted(self, lab, url):
        return {"COPILOT_PROVIDER_BASE_URL": f"{url}/v1", "COPILOT_PROVIDER_TYPE": "openai",
                "COPILOT_PROVIDER_API_KEY": "none", "COPILOT_MODEL": "scripted", "COPILOT_OFFLINE": "true"}


if __name__ == "__main__":
    sys.exit(main(Copilot()))
