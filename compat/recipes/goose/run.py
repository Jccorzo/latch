#!/usr/bin/env python3
"""Runs the lab's scenarios against a real Goose. See recipe.toml and --help."""

import sys
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_lib"))
from recipe import Tool, main, quoted, write_json  # noqa: E402


class Goose(Tool):
    id = "goose"
    name = "Goose"
    program = "goose"
    hook = "goose"
    keys = ("ANTHROPIC_API_KEY", "OPENAI_API_KEY", "GOOGLE_API_KEY", "OPENROUTER_API_KEY")
    model = "anthropic/claude-haiku-4-5"
    checks = ("approve-runs", "deny-blocks", "steer-reaches-model", "daemon-stopped", "timeout-falls-back",
              "bypass-mode", "run-complete", "relay-unreachable")
    config_env = {"GOOSE_PATH_ROOT": "goose"}
    extra_env = {"GOOSE_DISABLE_KEYRING": "1", "GOOSE_MODE": "auto", "GOOSE_TELEMETRY_ENABLED": "false"}
    limits = ("A hook can refuse a call but not approve it, so Goose has to run with GOOSE_MODE=auto.",)
    note = "Every run uses GOOSE_MODE=auto: a hook of Goose can refuse a call, but not approve it."

    def install(self, lab):
        # The plugin directory of the project, so that nothing outside of it is needed.
        plugin = lab.project / ".agents/plugins/latch"
        command = quoted([lab.bin / "latch", "hook", "goose"])
        write_json(plugin / "plugin.json", {"name": "latch", "version": "1.0.0", "description": "Asks Latch."})
        write_json(plugin / "hooks/hooks.json", {"hooks": {
            event: [{"hooks": [{"type": "command", "command": command, "timeout": limit}]}]
            for event, limit in {"PreToolUse": 600, "Stop": 10}.items()}})

    def command(self, lab, prompt, bypass):
        provider, _, model = lab.model.partition("/")
        return [lab.program, "run", "--text", prompt, "--no-session", "--output-format", "stream-json",
                "--provider", provider, "--model", model]

    def scripted(self, lab, url):
        lab.model = "openai/scripted"
        return {"OPENAI_HOST": url, "OPENAI_API_KEY": "none"}


if __name__ == "__main__":
    sys.exit(main(Goose()))
