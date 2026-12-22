#!/usr/bin/env python3
"""Runs the lab's scenarios against a real Gemini CLI. See recipe.toml and --help."""

import sys
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_lib"))
from recipe import Tool, main, quoted, write_json  # noqa: E402


class Gemini(Tool):
    id = "gemini-cli"
    name = "Gemini CLI"
    program = "gemini"
    hook = "gemini"
    keys = ("GEMINI_API_KEY",)
    checks = ("approve-runs", "deny-blocks", "steer-reaches-model", "daemon-stopped", "timeout-falls-back",
              "bypass-mode", "run-complete", "relay-unreachable")
    # Gemini CLI makes a directory `.gemini` inside this one.
    config_env = {"GEMINI_CLI_HOME": "gemini-home"}
    limits = ("A hook can refuse a call but not approve it, so Gemini CLI has to run with --approval-mode yolo.",)
    note = "Every run uses --approval-mode yolo: a hook of Gemini CLI can refuse a call, but not approve it."

    def settings(self, hooks=None):
        settings = {"security": {"auth": {"selectedType": "gemini-api-key"}},
                    "privacy": {"usageStatisticsEnabled": False}, "general": {"enableAutoUpdate": False}}
        return {**settings, "hooks": hooks} if hooks else settings

    def prepare(self, lab):
        write_json(lab.home / "gemini-home/.gemini/settings.json", self.settings())

    def install(self, lab):
        command = quoted([lab.bin / "latch", "hook", "gemini"])
        events = {"BeforeTool": 600_000, "AfterAgent": 10_000, "Notification": 10_000}
        hooks = {event: [{"hooks": [{"type": "command", "name": "latch", "command": command, "timeout": limit}]}]
                 for event, limit in events.items()}
        write_json(lab.home / "gemini-home/.gemini/settings.json", self.settings(hooks))

    def command(self, lab, prompt, bypass):
        words = [lab.program, "--prompt", prompt, "--output-format", "stream-json", "--approval-mode", "yolo",
                 "--skip-trust"]
        return [*words, "--model", "gemini-2.5-flash" if lab.options.scripted_model else lab.model] if lab.model else words

    def scripted(self, lab, url):
        return {"GOOGLE_GEMINI_BASE_URL": url, "GEMINI_API_KEY": "none"}


if __name__ == "__main__":
    sys.exit(main(Gemini()))
