#!/usr/bin/env python3
"""Runs the lab's scenarios against a real Crush. See recipe.toml and --help."""

import sys
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_lib"))
from recipe import Tool, main, quoted, write_json  # noqa: E402


class Crush(Tool):
    id = "crush"
    name = "Crush"
    program = "crush"
    hook = "crush"
    keys = ("ANTHROPIC_API_KEY", "OPENAI_API_KEY", "GEMINI_API_KEY", "OPENROUTER_API_KEY")
    model = "anthropic/claude-haiku-4-5"
    checks = ("approve-runs", "deny-blocks", "steer-reaches-model", "daemon-stopped", "timeout-falls-back",
              "bypass-mode", "edit-args", "run-complete", "relay-unreachable")
    config_env = {"CRUSH_GLOBAL_CONFIG": ".config/crush", "CRUSH_GLOBAL_DATA": ".local/share/crush"}
    extra_env = {"CRUSH_DISABLE_METRICS": "1"}
    note = "`crush run` approves every call by itself, so all runs are ones without Crush's own prompts."

    def write(self, lab, hooks=None):
        config = {"$schema": "https://charm.land/crush.json", "options": {"disable_metrics": True}}
        if lab.options.scripted_model:
            config["providers"] = {"scripted": {"type": "openai-compat", "base_url": self.url, "api_key": "none",
                                                "models": [{"id": "scripted", "name": "scripted", "context_window": 100000,
                                                            "default_max_tokens": 1000}]}}
        if hooks:
            config["hooks"] = hooks
        write_json(lab.home / ".config/crush/crush.json", config)

    def prepare(self, lab):
        self.write(lab)

    def install(self, lab):
        command = quoted([lab.bin / "latch", "hook", "crush"])
        events = {"PreToolUse": 600, "PermissionRequest": 10, "TurnEnd": 10}
        self.write(lab, {event: [{"name": "latch", "command": command, "timeout": limit}]
                         for event, limit in events.items()})

    def command(self, lab, prompt, bypass):
        return [lab.program, "run", "--quiet", "--data-dir", lab.home / "crush-data", "--model", lab.model, prompt]

    def scripted(self, lab, url):
        self.url = f"{url}/v1"
        lab.model = "scripted/scripted"
        return {}


if __name__ == "__main__":
    sys.exit(main(Crush()))
