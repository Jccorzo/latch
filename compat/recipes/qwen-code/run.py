#!/usr/bin/env python3
"""Runs the lab's scenarios against a real Qwen Code. See recipe.toml and --help."""

import sys
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_lib"))
from recipe import Tool, main, quoted, write_json  # noqa: E402


class Qwen(Tool):
    id = "qwen-code"
    name = "Qwen Code"
    program = "qwen"
    hook = "qwen"
    keys = ("OPENAI_API_KEY",)
    checks = ("approve-runs", "deny-blocks", "steer-reaches-model", "daemon-stopped", "timeout-falls-back",
              "bypass-mode", "edit-args", "run-complete", "relay-unreachable")
    config_env = {"QWEN_HOME": ".qwen"}
    limits = ("Without a person at the terminal, Qwen Code 0.31.0 offers the model no shell tool unless it runs with "
              "--approval-mode yolo, so its own dialog was not part of the test.",)
    note = "OPENAI_API_KEY, OPENAI_BASE_URL and OPENAI_MODEL choose an OpenAI-compatible provider. Every run uses --approval-mode yolo."

    def settings(self, hooks=None):
        settings = {"privacy": {"usageStatisticsEnabled": False}, "general": {"enableAutoUpdate": False}}
        return {**settings, "hooks": hooks} if hooks else settings

    def prepare(self, lab):
        write_json(lab.home / ".qwen/settings.json", self.settings())

    def install(self, lab):
        command = quoted([lab.bin / "latch", "hook", "qwen"])
        events = {"PermissionRequest": 600, "PreToolUse": 600, "Stop": 10, "Notification": 10}
        hooks = {event: [{"hooks": [{"type": "command", "name": "latch", "command": command, "timeout": limit}]}]
                 for event, limit in events.items()}
        write_json(lab.home / ".qwen/settings.json", self.settings(hooks))

    def command(self, lab, prompt, bypass):
        words = [lab.program, "--output-format", "stream-json", "--auth-type", "openai", "--approval-mode", "yolo"]
        return [*words, "--model", lab.model, prompt] if lab.model else [*words, prompt]

    def scripted(self, lab, url):
        return {"OPENAI_API_KEY": "none", "OPENAI_BASE_URL": f"{url}/v1"}


if __name__ == "__main__":
    sys.exit(main(Qwen()))
