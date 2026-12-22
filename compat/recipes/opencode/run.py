#!/usr/bin/env python3
"""Runs the lab's scenarios against a real OpenCode. See recipe.toml and --help."""

import sys
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_lib"))
from recipe import Tool, main, write_json  # noqa: E402


class OpenCode(Tool):
    id = "opencode"
    name = "OpenCode"
    program = "opencode"
    keys = ("ANTHROPIC_API_KEY", "OPENAI_API_KEY", "OPENROUTER_API_KEY")
    model = "anthropic/claude-haiku-4-5"
    checks = ("approve-runs", "deny-blocks", "steer-reaches-model", "daemon-stopped", "timeout-falls-back",
              "bypass-mode", "edit-args", "run-complete", "relay-unreachable")
    # OpenCode follows the XDG variables. The recipe sets all of them; this one holds the plugins.
    config_env = {"XDG_CONFIG_HOME": ".config"}
    extra_env = {"OPENCODE_DISABLE_AUTOUPDATE": "1"}

    def prepare(self, lab):
        self.write(lab, "ask")

    def write(self, lab, bash):
        config = {"$schema": "https://opencode.ai/config.json", "share": "disabled", "autoupdate": False,
                  "permission": {"bash": bash}}
        if lab.options.scripted_model:
            config["provider"] = {"scripted": {"npm": "@ai-sdk/openai-compatible", "name": "scripted",
                                               "options": {"baseURL": self.url, "apiKey": "none"},
                                               "models": {"scripted": {"name": "scripted", "tool_call": True}}}}
        write_json(lab.home / ".config/opencode/opencode.json", config)

    def install(self, lab):
        lab.plugin("opencode")

    def command(self, lab, prompt, bypass):
        self.write(lab, "allow" if bypass else "ask")
        words = [lab.program, "run", "--format", "json", "--model", lab.model]
        # OpenCode 2 keeps a server running between runs unless this is given.
        if self.version(lab) >= 2:
            words.append("--standalone")
        return [*words, prompt]

    @staticmethod
    def version(lab):
        digits = [word for word in lab.tool_version.replace("v", " ").split() if word[0].isdigit()]
        return int(digits[0].split(".")[0]) if digits else 0

    def scripted(self, lab, url):
        self.url = f"{url}/v1"
        lab.model = "scripted/scripted"
        return {"OPENCODE_DISABLE_MODELS_FETCH": "1"}


if __name__ == "__main__":
    sys.exit(main(OpenCode()))
