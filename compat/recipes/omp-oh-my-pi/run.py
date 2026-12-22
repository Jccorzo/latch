#!/usr/bin/env python3
"""Runs the lab's scenarios against a real omp. See recipe.toml and --help."""

import sys
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_lib"))
from recipe import Tool, main  # noqa: E402


class Omp(Tool):
    id = "omp-oh-my-pi"
    name = "omp"
    adapter = "A3"
    program = "omp"
    keys = ("ANTHROPIC_API_KEY", "OPENAI_API_KEY", "GEMINI_API_KEY", "OPENROUTER_API_KEY")
    model = "anthropic/claude-haiku-4-5"
    checks = ("approve-runs", "deny-blocks", "steer-reaches-model", "daemon-stopped", "timeout-falls-back",
              "bypass-mode", "edit-args", "run-complete", "relay-unreachable")
    config_env = {"PI_CODING_AGENT_DIR": ".omp/agent"}
    # omp stops waiting for an extension after 30 seconds unless the first setting in `config`
    # is raised; the extension then has to be told as well.
    extra_env = {"LATCH_GATE_TIMEOUT_MS": "590000"}
    limits = ("The recipe raised extensionHandlers.toolCallTimeoutMs and LATCH_GATE_TIMEOUT_MS. "
              "Without that, an answer has to come within 25 seconds.",)

    def prepare(self, lab):
        (lab.home / ".omp/agent/config.yml").write_text(
            "extensionHandlers:\n  toolCallTimeoutMs: 600000\n")

    def install(self, lab):
        lab.plugin("pi", "--harness", "omp")

    def command(self, lab, prompt, bypass):
        return [lab.program, "--print", "--mode", "json", "--no-session", "--model", lab.model,
                "--approval-mode", "yolo", prompt]

    def scripted(self, lab, url):
        (lab.home / ".omp/agent/models.yml").write_text(
            f"providers:\n  scripted:\n    baseUrl: {url}/v1\n    api: openai-completions\n    apiKey: none\n"
            "    models:\n      - id: scripted\n        name: scripted\n")
        lab.model = "scripted/scripted"
        return {}


if __name__ == "__main__":
    sys.exit(main(Omp()))
