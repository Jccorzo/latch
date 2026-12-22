#!/usr/bin/env python3
"""Runs the lab's scenarios against a real Pi. See recipe.toml and --help."""

import sys
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_lib"))
from recipe import Tool, main, write_json  # noqa: E402


class Pi(Tool):
    id = "pi"
    name = "Pi"
    adapter = "A3"
    program = "pi"
    keys = ("ANTHROPIC_API_KEY", "OPENAI_API_KEY", "GEMINI_API_KEY", "OPENROUTER_API_KEY")
    model = "anthropic/claude-haiku-4-5"
    # Pi has no prompts of its own, so every run is one without checks.
    checks = ("approve-runs", "deny-blocks", "steer-reaches-model", "daemon-stopped", "timeout-falls-back",
              "bypass-mode", "edit-args", "run-complete", "relay-unreachable")
    config_env = {"PI_CODING_AGENT_DIR": ".pi/agent"}

    def install(self, lab):
        lab.plugin("pi")

    def command(self, lab, prompt, bypass):
        words = [lab.program, "--print", "--mode", "json", "--no-session", "--model", lab.model]
        if lab.options.scripted_model:
            words.append("--offline")
        return [*words, prompt]

    def scripted(self, lab, url):
        write_json(lab.home / ".pi/agent/models.json", {"providers": {"scripted": {
            "baseUrl": f"{url}/v1", "api": "openai-completions", "apiKey": "none", "models": [{"id": "scripted"}]}}})
        lab.model = "scripted/scripted"
        return {}


if __name__ == "__main__":
    sys.exit(main(Pi()))
