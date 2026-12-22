#!/usr/bin/env python3
"""Runs the lab's scenarios against a real Codex. See recipe.toml and --help."""

import sys
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_lib"))
from recipe import Tool, main, quoted, write_json  # noqa: E402


class Codex(Tool):
    id = "openai-codex"
    name = "Codex"
    program = "codex"
    hook = "codex"
    keys = ("CODEX_API_KEY",)
    checks = ("approve-runs", "deny-blocks", "steer-reaches-model", "daemon-stopped", "timeout-falls-back",
              "bypass-mode", "run-complete", "relay-unreachable")
    config_env = {"CODEX_HOME": ".codex"}
    limits = ("The hooks have to be approved once inside Codex. The recipe skipped that step with "
              "--dangerously-bypass-hook-trust.",)
    note = "The runs use --dangerously-bypass-hook-trust, because nobody is there to approve the hooks in Codex."

    hint = "The command writes a file, and the sandbox is read-only: ask for approval to run it outside the sandbox."

    def prepare(self, lab):
        # The read-only sandbox makes a command that writes a file need approval.
        # `on-request` leaves Codex's own prompts on. `untrusted` is refused by Codex 0.179.0.
        text = 'approval_policy = "on-request"\nsandbox_mode = "read-only"\ncheck_for_update_on_startup = false\n'
        text += 'analytics.enabled = false\n'
        (lab.home / ".codex/config.toml").write_text(text + self.provider if lab.options.scripted_model else text)

    def install(self, lab):
        hook = {"type": "command", "command": quoted([lab.bin / "latch", "hook", "codex"])}
        events = {"PermissionRequest": 600, "PreToolUse": 600, "Stop": 10, "SubagentStop": 10}
        write_json(lab.home / ".codex/hooks.json",
                   {"hooks": {event: [{"hooks": [{**hook, "timeout": limit}]}] for event, limit in events.items()}})

    def command(self, lab, prompt, bypass):
        words = [lab.program, "exec", "--json", "--skip-git-repo-check", "--dangerously-bypass-hook-trust"]
        if bypass:
            words.append("--dangerously-bypass-approvals-and-sandbox")
        if lab.model and not lab.options.scripted_model:
            words += ["--model", lab.model]
        return [*words, prompt]

    def scripted(self, lab, url):
        self.provider = (f'model = "scripted"\nmodel_provider = "scripted"\n[model_providers.scripted]\nname = "scripted"\n'
                         f'base_url = "{url}/v1"\nwire_api = "responses"\n')
        return {}


if __name__ == "__main__":
    sys.exit(main(Codex()))
