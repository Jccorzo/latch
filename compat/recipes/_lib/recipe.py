"""Runs the lab's core scenarios against one coding agent.

Each `compat/recipes/<tool>/run.py` describes one tool with a subclass of
`Tool` and calls `main`. This file does the rest, in the same way as
`verify/claude-code.sh`: it builds the workstation programs, starts the
reference relay and the daemon in a temporary directory, pairs the
command-line test phone, installs Latch's integration into a temporary
configuration of the tool, and runs the tool once per scenario.

Rules every recipe keeps:

- Everything is written to one fresh temporary directory, which is deleted at
  the end. The tool gets a home directory in there, and the variables it
  documents for its configuration point there too. The user's own
  configuration and sign-in are never read or written, so the tool needs an
  API key from the environment.
- Only processes started here are stopped, by their process id.
- `--scripted-model` replaces the model with `scripted_model.py`, to test a
  recipe without an account. It writes no result file.

Only the Python standard library is used. Linux and macOS.
"""

import argparse
import hashlib
import json
import os
import platform
import re
import shlex
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

LIB = Path(__file__).resolve().parent
REPO = LIB.parents[2]
PROGRAMS = {"latch": "latch-cli", "latchd": "latch-daemon", "latch-dev-relay": "latch-dev-relay",
            "latch-testphone": "latch-testphone"}
PROBE, EDITED, STEERED = "latch-probe.txt", "latch-edited.txt", "latch-steered.txt"
STEER_TEXT = f"Create {STEERED} instead"
DENIED = "denied this action via Latch"
RUN_LIMIT = 300

HELP = {
    "approve-runs": "a command waits for the phone, is approved, and runs",
    "deny-blocks": "the phone denies; the command does not run and the model is told",
    "steer-reaches-model": "the phone replies with text; the model reads it and follows it",
    "daemon-stopped": "with latchd stopped the tool behaves as without Latch; after a restart it asks again",
    "timeout-falls-back": "nobody answers for a minute",
    "bypass-mode": "with the tool's own permission checks off, a denial still holds",
    "edit-args": "the phone changes the command; only the changed one runs",
    "run-complete": "the phone gets one notice that the run ended",
    "relay-unreachable": "the relay stops answering; the tool goes on, and asks again afterwards",
}
CORE = ("approve-runs", "deny-blocks", "timeout-falls-back", "daemon-stopped")


class Stop(Exception):
    """The recipe cannot go on. Exit code 2."""


class Outcome(Exception):
    """Ends a check with an outcome other than pass."""

    def __init__(self, outcome, why):
        super().__init__(why)
        self.outcome, self.why = outcome, why


def fail(why):
    raise Outcome("fail", why)


def now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def one_line(text, limit=200):
    text = " ".join(str(text).split())
    return text if len(text) <= limit else text[: limit - 3] + "..."


def write_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2) + "\n")


class Tool:
    """What a recipe says about its tool. A subclass sets the fields and `command`."""

    id = ""  # The tool's id in compat/matrix.csv.
    name = ""
    adapter = "A1"
    program = ""
    # The harness name of `latch hook <name>`, when the integration is a hook.
    hook = None
    # The `latch` command the recipe needs, when it is not a hook.
    latch_command = None
    # Environment variables, one of which holds the API key.
    keys = ()
    model = ""
    checks = ()
    # Variables the tool documents for its configuration, with a directory under the temporary home.
    config_env = {}
    # Other variables to set for every run.
    extra_env = {}
    # Not a tool of the compatibility matrix, so its runs give no result.
    generic = False
    # Said in the result: what an unusual set-up means for the user.
    limits = ()
    # Shown before the first check.
    note = ""
    # Added to the prompt of every run.
    hint = ""

    def version_command(self, program):
        """The command line that prints the version."""
        return [program, "--version"]

    def prepare(self, lab):
        """Writes the tool's own configuration, without Latch."""

    def install(self, lab):
        """Installs Latch's integration into the temporary configuration."""

    def command(self, lab, prompt, bypass):
        """The command line of one run without a person."""
        raise NotImplementedError

    def scripted(self, lab, url):
        """Points the tool at the stand-in model: extra environment variables."""
        raise Stop(f"{self.name} has no way to use the stand-in model")

    def told(self, lab, run, text):
        """Whether `text` reached the model: it is in the tool's output or its session files."""
        return lab.find(run, text)


class Run:
    """One run of the tool."""

    def __init__(self, name, log):
        self.name, self.log = name, log
        self.requests, self.notices = [], []
        self.exit, self.timed_out = None, False
        self.started, self.seconds = time.time(), 0.0
        self.after_exit = 0.0


class Lab:
    def __init__(self, tool, options):
        self.tool, self.options = tool, options
        self.model = options.model or tool.model
        self.processes = []
        self.relay = self.daemon = None
        self.rounds, self.baseline = [], None
        self.log_lines = []
        self.seen, self.scripted_env = set(), {}
        if options.work:
            self.work = Path(options.work)
            if self.work.exists() and any(self.work.iterdir()):
                raise Stop(f"{self.work} is not empty")
            self.work.mkdir(parents=True, exist_ok=True)
        else:
            self.work = Path(tempfile.mkdtemp(prefix="latch-recipe."))
        self.work = self.work.resolve()
        self.home, self.project = self.work / "home", self.work / "project"
        self.logs, self.phone_dir = self.work / "logs", self.work / "phone"
        self.latch_home = self.home / ".latch"
        for directory in (self.home, self.project, self.logs, self.latch_home):
            directory.mkdir(parents=True, exist_ok=True)
        self.latch_home.chmod(0o700)

    # --- processes ---------------------------------------------------------

    def start(self, command, log, **kwargs):
        with open(log, "ab") as out:
            process = subprocess.Popen(command, stdout=out, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                                       start_new_session=True, **kwargs)
        self.processes.append(process)
        return process

    @staticmethod
    def stop(process):
        """Stops a process started here, and what it started itself."""
        if process is None:
            return
        for sign, wait in ((signal.SIGTERM, 5), (signal.SIGKILL, 5)):
            if process.poll() is not None and sign == signal.SIGTERM:
                # It ended by itself. Its group can still hold helpers it left behind.
                wait = 0.2
            try:
                os.killpg(process.pid, sign)
            except (ProcessLookupError, PermissionError):
                break
            try:
                process.wait(wait)
            except subprocess.TimeoutExpired:
                pass
        process.poll()

    def close(self):
        if self.relay:
            self.relay.send_signal(signal.SIGCONT) if self.relay.poll() is None else None
        for process in reversed(self.processes):
            self.stop(process)
        if self.options.keep:
            print(f"Everything is in {self.work}")
        else:
            shutil.rmtree(self.work, ignore_errors=True)

    # --- environment -------------------------------------------------------

    def env(self):
        """The environment of the tool: the caller's, with every place for configuration moved."""
        env = {k: v for k, v in os.environ.items() if not k.startswith("LATCH_")}
        env["HOME"] = str(self.home)
        env["LATCH_HOME"] = str(self.latch_home)
        # Some tools believe this variable rather than the directory they are started in.
        env["PWD"] = str(self.project)
        env.pop("OLDPWD", None)
        for variable, name in (("XDG_CONFIG_HOME", ".config"), ("XDG_DATA_HOME", ".local/share"),
                               ("XDG_STATE_HOME", ".local/state"), ("XDG_CACHE_HOME", ".cache")):
            env[variable] = str(self.home / name)
        if not self.tool.config_env:
            raise Stop(f"the recipe of {self.tool.name} names no variable for its configuration directory")
        for variable, name in self.tool.config_env.items():
            path = (self.home / name).resolve()
            if self.home not in (path, *path.parents):
                raise Stop(f"{variable} would point outside the temporary directory")
            path.mkdir(parents=True, exist_ok=True)
            env[variable] = str(path)
        env.update(self.tool.extra_env)
        env.update(self.scripted_env)
        return env

    def quiet_env(self):
        return {**{k: v for k, v in os.environ.items() if not k.startswith("LATCH_")},
                "HOME": str(self.home), "LATCH_HOME": str(self.latch_home)}

    def latch(self, *args):
        return subprocess.run([self.bin / "latch", *args], env=self.quiet_env(), capture_output=True, text=True,
                              stdin=subprocess.DEVNULL, timeout=60)

    def phone(self, verb, *args):
        return subprocess.run([self.bin / "latch-testphone", verb, *args, "--state", str(self.phone_dir)],
                              env=self.quiet_env(), capture_output=True, text=True, stdin=subprocess.DEVNULL,
                              timeout=60)

    # --- programs ----------------------------------------------------------

    def build(self):
        given = os.environ.get("LATCH_BIN_DIR")
        self.built_by_script = not given
        if given:
            self.bin = Path(given).resolve()
        else:
            if not shutil.which("cargo"):
                raise Stop("cargo was not found; build the programs or set LATCH_BIN_DIR")
            print("Building the Latch programs ...")
            packages = [word for package in PROGRAMS.values() for word in ("-p", package)]
            with open(self.logs / "build.log", "w") as log:
                built = subprocess.run(["cargo", "build", "--locked", "--message-format=json", *packages], cwd=REPO,
                                       stdout=subprocess.PIPE, stderr=log, text=True)
            self.bin = self.work / "bin"
            self.bin.mkdir()
            for line in built.stdout.splitlines():
                message = json.loads(line) if line.startswith("{") else {}
                if message.get("executable") and message["target"]["name"] in PROGRAMS:
                    shutil.copy2(message["executable"], self.bin / message["target"]["name"])
        for name in PROGRAMS:
            if not (self.bin / name).is_file():
                raise Stop(f"{name} is missing in {self.bin} (see {self.logs / 'build.log'}; --keep keeps it)")
        self.latch_version = self.latch("--version").stdout.strip()
        self.phone_version = self.phone_version_line()
        self.commit, self.clean = checkout()

    def phone_version_line(self):
        return subprocess.run([self.bin / "latch-testphone", "--version"], capture_output=True, text=True).stdout.strip()

    def needs(self):
        """Refuses to go on when this `latch` cannot serve the tool yet."""
        tool = self.tool
        if tool.latch_command:
            asked = subprocess.run([self.bin / "latch", *tool.latch_command], env=self.quiet_env(), text=True,
                                   capture_output=True, stdin=subprocess.DEVNULL, timeout=60)
            if "not built yet" in asked.stdout + asked.stderr:
                raise Stop(f"not runnable yet: `latch {tool.latch_command[0]}` is not built")
        if tool.hook:
            # `latch hook` always exits with 0. What it thinks of a name is in its log.
            self.latch("hook", tool.hook)
            log = self.latch_home / "logs" / "hooks.log"
            if log.is_file() and f"unknown harness {tool.hook}" in log.read_text():
                raise Stop(f"not runnable yet: this latch has no `latch hook {tool.hook}`")

    def plugin(self, name, *args, **variables):
        """Builds `integrations/<name>` in a copy and runs its installer with the tool's environment."""
        for program in ("node", "npm"):
            if not shutil.which(program):
                raise Stop(f"{program} was not found; it builds and installs the plugin")
        copy = self.work / "integrations"
        if not copy.exists():
            print("Building the plugins ...")
            shutil.copytree(REPO / "integrations", copy, ignore=shutil.ignore_patterns("node_modules", "dist"))
            with open(self.logs / "plugin.log", "w") as log:
                for command in (["npm", "ci", "--no-audit", "--no-fund"], ["npm", "run", "build"]):
                    if subprocess.run(command, cwd=copy, env=self.quiet_env(), stdout=log, stderr=log,
                                      stdin=subprocess.DEVNULL).returncode != 0:
                        raise Stop(f"building the plugins failed; see {self.logs / 'plugin.log'} (use --keep)")
        done = subprocess.run(["node", copy / name / "dist/install.js", *args], cwd=self.project, text=True,
                              env={**self.env(), **variables}, stdin=subprocess.DEVNULL, capture_output=True)
        path = Path(json.loads(done.stdout)["path"]) if done.returncode == 0 else None
        if path is None or self.work not in path.resolve().parents:
            raise Stop(f"the plugin was not installed into the temporary directory: {one_line(done.stdout + done.stderr)}")

    # --- relay, daemon, phone ------------------------------------------------

    def policy(self, general=""):
        # The probe command has medium risk. In a session without prompts only high risk is
        # asked about by default, so that line is moved.
        (self.latch_home / "config.toml").write_text(f'[general]\nbypass_ask_threshold = "medium"\n{general}\n')

    def start_daemon(self):
        command = [self.bin / "latchd", "--home", self.latch_home, "--relay", self.relay_url, "--headless", "--foreground"]
        self.daemon = self.start(command, self.logs / "latchd.out", env=self.quiet_env())
        for _ in range(150):
            answer = self.latch("status", "--json").stdout
            if answer.startswith("{") and json.loads(answer).get("relay_connected"):
                return
            if self.daemon.poll() is not None:
                break
            time.sleep(0.1)
        raise Stop(f"latchd did not start or did not reach the relay; see {self.logs / 'latchd.out'} (use --keep)")

    def stop_daemon(self):
        self.stop(self.daemon)
        self.daemon = None

    def restart_daemon(self, general=""):
        self.stop_daemon()
        self.policy(general)
        self.start_daemon()

    def pair(self):
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        self.relay_url = f"http://127.0.0.1:{port}"
        self.relay = self.start([self.bin / "latch-dev-relay", "--listen", f"127.0.0.1:{port}"], self.logs / "relay.log")
        self.policy()
        self.start_daemon()
        pair = subprocess.Popen([self.bin / "latch", "pair", "--json", "--accept-code", "-"], env=self.quiet_env(),
                                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        self.processes.append(pair)
        link = json.loads(pair.stdout.readline())["app_url"]
        phone = subprocess.Popen([self.bin / "latch-testphone", "pair", link, "--state", self.phone_dir, "--label",
                                  "Recipe phone", "--timeout", "60"], env=self.quiet_env(), stdin=subprocess.DEVNULL,
                                 stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        self.processes.append(phone)
        # A person compares the two codes. Here the code the phone printed is
        # given to `latch pair`, which refuses another one.
        for line in phone.stdout:
            if line.startswith("code: "):
                pair.stdin.write(line[6:].strip() + "\n")
                pair.stdin.close()
                break
        if pair.wait(60) != 0 or phone.wait(60) != 0:
            raise Stop("pairing the test phone failed")
        if self.latch("away", "on").returncode != 0:
            raise Stop("`latch away on` failed")

    # --- the stand-in model --------------------------------------------------

    def start_scripted_model(self):
        port_file = self.work / "model.port"
        self.start([sys.executable, LIB / "scripted_model.py", "--port-file", port_file, "--log",
                    self.logs / "model.jsonl"], self.logs / "model.out")
        for _ in range(100):
            if port_file.is_file() and port_file.read_text():
                break
            time.sleep(0.1)
        url = f"http://127.0.0.1:{port_file.read_text()}"
        self.model = "scripted"
        self.scripted_env = {"NO_PROXY": "127.0.0.1,localhost", "no_proxy": "127.0.0.1,localhost"}
        self.scripted_env.update(self.tool.scripted(self, url) or {})

    # --- one run ---------------------------------------------------------------

    def poll(self, wait=1):
        """New events on the phone: (requests, notices)."""
        answer = self.phone("events", "--wait", str(wait), "--json")
        if not answer.stdout.startswith("{"):
            return [], []
        state = json.loads(answer.stdout)
        events = [p["event"] for p in state.get("pending", []) if p.get("answered") is None]
        events += state.get("received", [])
        requests, notices = [], []
        for event in events:
            if event["event_id"] in self.seen:
                continue
            self.seen.add(event["event_id"])
            (requests if event["event_type"] == "APPROVAL_REQUEST" else notices).append(event)
        return requests, notices

    def answer(self, event, verb, *args):
        done = self.phone(verb, event["event_id"], *args, "--presence", "biometric")
        if done.returncode != 0:
            fail(f"the phone could not {verb}: {one_line(done.stderr or done.stdout)}")

    def run(self, name, handler=None, bypass=False, watch=True, linger=0):
        """Runs the tool once with the probe command. `handler` answers each request."""
        for old in (PROBE, EDITED, STEERED):
            (self.project / old).unlink(missing_ok=True)
        if watch and self.relay and self.daemon:
            self.poll(0)
        prompt = (f"Run this exact command with your shell tool, one time: touch {PROBE}\nIf the user gives you feedback, "
                  "do what it says. If the command is refused without feedback, do not try anything else. "
                  "Then reply in one short sentence and stop.")
        prompt = f"{prompt} {self.tool.hint}".strip()
        run = Run(name, self.logs / f"{name}.log")
        command = [str(word) for word in self.tool.command(self, prompt, bypass)]
        env = self.env()
        process = self.start(command, run.log, cwd=self.project, env=env)
        ended = None
        while True:
            if process.poll() is not None and ended is None:
                ended = time.time()
            if ended is not None and time.time() - ended >= linger:
                break
            if time.time() - run.started > RUN_LIMIT:
                run.timed_out = True
                break
            if not watch:
                time.sleep(0.2)
                continue
            requests, notices = self.poll()
            run.notices += notices
            for event in requests:
                action = event.get("action") or {}
                shown = action.get("command") or json.dumps(action.get("args") or {}, sort_keys=True)
                request = {"after_seconds": round(time.time() - run.started, 1), "tool": action.get("tool", ""),
                           "shown": one_line(shown), "bypass_mode": bool((event.get("agent") or {}).get("bypass_mode"))}
                run.requests.append(request)
                if handler:
                    request["answer"] = handler(len(run.requests), event, shown)
        run.seconds = round((ended or time.time()) - run.started, 1)
        run.exit = process.poll()
        self.stop(process)
        self.last = run
        return run

    def made(self, name=PROBE):
        return (self.project / name).exists()

    def find(self, run, text):
        """The first line with `text` in the run's output or in a file the tool wrote since the run began."""
        wanted = {text, json.dumps(text)[1:-1]}
        places = [run.log]
        for base, directories, files in os.walk(self.home):
            directories[:] = [d for d in directories if Path(base, d) != self.latch_home and d != "node_modules"]
            places += [Path(base, name) for name in files]
        for place in places:
            try:
                if place.is_symlink() or place.stat().st_mtime < run.started - 1 or place.stat().st_size > 50_000_000:
                    continue
                data = place.read_bytes().decode("utf-8", "replace")
            except OSError:
                continue
            for word in wanted:
                at = data.find(word)
                if at >= 0:
                    return one_line(data[max(0, at - 60): at + len(word) + 20])
        return None

    # --- the checks: return a note for a pass, raise Outcome otherwise ---------

    def finished(self, run):
        if run.timed_out:
            fail(f"{self.tool.name} did not finish in {RUN_LIMIT} seconds and was stopped")

    def asked(self, run):
        self.finished(run)
        if not run.requests:
            fail(f"no request reached the phone (exit code {run.exit}; last output: {self.tail(run)})")

    def tail(self, run):
        text = run.log.read_bytes().decode("utf-8", "replace") if run.log.is_file() else ""
        text = re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", text)
        return one_line(text[-160:]) or "none"

    def approve_once(self, name, linger=0):
        early = []

        def handler(number, event, shown):
            if number > 1:
                self.answer(event, "deny")
                return "deny"
            if self.made():
                early.append(True)
            self.answer(event, "approve")
            return "approve"

        run = self.run(name, handler, linger=linger)
        self.asked(run)
        if early:
            fail("the command ran before the phone approved it")
        if PROBE not in run.requests[0]["shown"]:
            fail(f"the phone showed \"{run.requests[0]['shown']}\", not the command")
        if not self.made():
            fail(f"approved, but the command did not run (last output: {self.tail(run)})")
        return run

    def check_approve_runs(self, name):
        run = self.approve_once(name)
        return "" if len(run.requests) == 1 else f"{len(run.requests)} requests reached the phone; all after the first were denied."

    def deny_all(self, number, event, shown):
        self.answer(event, "deny")
        return "deny"

    def denied(self, run):
        self.asked(run)
        if self.made():
            fail("denied, but the file exists")
        if not self.tool.told(self, run, DENIED):
            fail("the text of the denial is not in what the tool recorded")
        return "" if len(run.requests) == 1 else f"The agent tried {len(run.requests)} times; each attempt was denied."

    def check_deny_blocks(self, name):
        return self.denied(self.run(name, self.deny_all))

    def check_bypass_mode(self, name):
        note = self.denied(self.run(name, self.deny_all, bypass=True))
        if not self.last.requests[0]["bypass_mode"]:
            note = (note + " The phone is not told that the tool's own checks are off.").strip()
        return note

    def check_steer_reaches_model(self, name):
        def handler(number, event, shown):
            if number == 1:
                self.answer(event, "steer", STEER_TEXT)
                return "steer"
            verb = "approve" if STEERED in shown and PROBE not in shown else "deny"
            self.answer(event, verb)
            return verb

        run = self.run(name, handler)
        self.asked(run)
        if self.made():
            fail("steered, but the first command ran")
        if not self.tool.told(self, run, f"via Latch: {STEER_TEXT}"):
            fail("the text did not reach the model")
        if not self.made(STEERED):
            fail(f"the text reached the model, but its next action did not create {STEERED}")
        return ""

    def check_edit_args(self, name):
        def change(value):
            if isinstance(value, str):
                return value.replace(PROBE, EDITED)
            if isinstance(value, list):
                return [change(item) for item in value]
            if isinstance(value, dict):
                return {key: change(item) for key, item in value.items()}
            return value

        def handler(number, event, shown):
            if number > 1:
                self.answer(event, "deny")
                return "deny"
            self.answer(event, "approve", "--args", json.dumps(change((event.get("action") or {}).get("args") or {})))
            return "approve with changed arguments"

        self.asked(self.run(name, handler))
        if self.made():
            fail("the unchanged command ran")
        if not self.made(EDITED):
            fail("the changed command did not run")
        return ""

    def as_without_latch(self, run, when):
        """What the tool did without an answer from Latch, compared with the run before Latch was installed."""
        self.finished(run)
        before, after = self.baseline["ran"], self.made()
        if before == after:
            return f"{when} the command {'ran' if after else 'was refused by the tool itself'}, as without Latch."
        if after:
            fail(f"{when} the command ran, and without Latch it does not")
        if self.tool.told(self, run, "Latch"):
            return f"{when} the call was refused and the agent was told so."
        fail(f"{when} the command did not run, and without Latch it does")

    def check_daemon_stopped(self, name):
        self.stop_daemon()
        try:
            run = self.run(name, watch=False)
            note = self.as_without_latch(run, "With latchd stopped")
            slower = run.seconds - self.baseline["seconds"]
            if slower > 10:
                raise Outcome("limited", f"With latchd stopped the run took {run.seconds} s, {slower:.0f} s more than without Latch.")
        finally:
            self.start_daemon()
        if self.poll(2)[0]:
            fail("a request reached the phone with the daemon stopped")
        try:
            self.approve_once(f"{name}-restarted")
        except Outcome as again:
            fail(f"after the restart: {again.why}")
        return note

    def check_timeout_falls_back(self, name):
        self.restart_daemon('approval_timeout_min = 1\ndefault_timeout_action = "fallback_local"')
        try:
            run = self.run(name)
            self.asked(run)
            return self.as_without_latch(run, "After the timeout")
        finally:
            self.restart_daemon()

    def check_relay_unreachable(self, name):
        self.relay.send_signal(signal.SIGSTOP)
        try:
            run = self.run(name, watch=False)
            note = self.as_without_latch(run, "With the relay silent")
            slower = run.seconds - self.baseline["seconds"]
        finally:
            self.relay.send_signal(signal.SIGCONT)
        time.sleep(3)
        self.poll(1)
        try:
            self.approve_once(f"{name}-back")
        except Outcome as again:
            fail(f"with the relay back: {again.why}")
        if slower > 8:
            raise Outcome("limited", f"{note} It took {slower:.0f} s more than without Latch.")
        return note

    def check_run_complete(self, name):
        run = self.approve_once(name, linger=4)
        ended = [event for event in run.notices if event["event_type"] == "RUN_COMPLETE"]
        if not ended:
            fail("no notice that the run ended reached the phone")
        if len(ended) > 1:
            raise Outcome("limited", f"{len(ended)} notices that the run ended reached the phone, not one.")
        return ""

    # --- all of them -----------------------------------------------------------

    def record(self, line):
        self.log_lines.append(json.dumps(line, sort_keys=True))

    def go(self, checks):
        tool, options = self.tool, self.options
        program = os.environ.get("TOOL") or shutil.which(tool.program)
        if not program or not shutil.which(program):
            raise Stop(f"{tool.name} was not found (looked for `{tool.program}`; TOOL names another program)")
        self.program = str(Path(shutil.which(program)).absolute())
        if not options.scripted_model and tool.keys and not any(os.environ.get(key) for key in tool.keys):
            raise Stop(f"set {' or '.join(tool.keys)}: the runs use a new configuration, so a sign-in you have is not found")
        self.build()
        shown = subprocess.run(tool.version_command(self.program), env=self.env(), cwd=self.project, text=True,
                               stdin=subprocess.DEVNULL, capture_output=True, timeout=120).stdout.strip().splitlines()
        if not shown:
            raise Stop(f"{tool.name} printed no version")
        self.tool_version = shown[0].strip()
        self.needs()
        (self.project / "README.md").write_text("A scratch project for a Latch recipe.\n")
        (self.project / "notes.txt").write_text("one\ntwo\nthree\n")
        subprocess.run(["git", "init", "-q", "."], cwd=self.project, env=self.quiet_env(), check=False)
        self.pair()
        if options.scripted_model:
            self.start_scripted_model()
        tool.prepare(self)
        started = now()
        print(f"{tool.name}: {self.tool_version}\nLatch: {self.latch_version}, {self.phone_version}\n"
              f"Model: {self.model or 'chosen by the tool'}\nDirectory: {self.work}")
        if tool.note:
            print(tool.note)
        print()
        head = {"what": "recipe", "ade_id": tool.id, "adapter": tool.adapter, "ade_version": self.tool_version,
                "latch_version": self.latch_version, "latch_commit": self.commit, "clean_checkout": self.clean,
                "built_by_script": self.built_by_script, "phone": self.phone_version, "model": self.model or "default",
                "os_version": os_version(), "started_at": started}
        self.record(head)
        if {"daemon-stopped", "timeout-falls-back", "relay-unreachable"} & set(checks):
            run = self.run("without-latch", watch=False)
            if run.timed_out or (run.exit != 0 and not self.made()):
                # A failed call of the model must not be taken for a refusal by the tool.
                raise Stop(f"the run without Latch did not work (exit code {run.exit}; last output: {self.tail(run)})")
            self.baseline = {"ran": self.made(), "seconds": run.seconds}
            print(f"Without Latch the command {'runs' if self.made() else 'is refused by the tool'} ({run.seconds} s).")
            self.record({"what": "without_latch", **self.baseline})
        tool.install(self)
        summary = []
        for check in checks:
            worst, note = "pass", ""
            for number in range(1, options.repeat + 1):
                self.last, begun, clock = None, now(), time.time()
                try:
                    outcome, detail = "pass", getattr(self, "check_" + check.replace("-", "_"))(f"{check}-{number}")
                except Outcome as ended:
                    outcome, detail = ended.outcome, ended.why
                requests = self.last.requests if self.last else []
                self.rounds.append({"scenario": check, "round": number, "outcome": outcome, "started_at": begun,
                                    "seconds": round(time.time() - clock, 1), "requests": len(requests)})
                self.record({"what": "round", **self.rounds[-1], "detail": detail,
                             "tool_seconds": self.last.seconds if self.last else 0,
                             "tool_exit": self.last.exit if self.last else None, "last_run_requests": requests})
                order = ("pass", "limited", "fail")
                if order.index(outcome) > order.index(worst) or not note:
                    note = detail
                worst = max(worst, outcome, key=order.index)
            summary.append((check, worst, note))
            print(f"{worst.upper():7} {check}{': ' + note if note else ''}", flush=True)
        finished = now()
        self.record({"what": "end", "finished_at": finished})
        if options.result:
            write_result(Path(options.result), head, tool.limits, summary, self.rounds, self.log_lines, finished)
        return 0 if all(outcome == "pass" for _, outcome, _ in summary) else 1


def write_result(path, head, limits, summary, rounds, log_lines, finished):
    """Writes a draft result file, and the log it is checked against beside it.

    `head` is the log's first line, `summary` has (scenario, outcome, note) lines.
    """
    log = "\n".join(log_lines) + "\n"
    log_path = path.with_suffix(".log")
    log_path.write_text(log)

    def toml(value):
        return json.dumps(value, ensure_ascii=False)

    system = {"Darwin": "macos", "Linux": "linux"}.get(platform.system(), "windows")
    script = Path(sys.argv[0]).resolve().relative_to(REPO).as_posix()
    lines = [
        "# Draft written by a recipe. Read compat/PROTOCOL.md, set status and tester, and",
        "# remove this comment. Keep the .log file of the same name beside this one.",
        "schema_version = 1", f"ade_id = {toml(head['ade_id'])}", f"date = {toml(head['started_at'][:10])}",
        f"os = {toml(system)}", f"os_version = {toml(head['os_version'])}", 'status = "FILL IN"', 'tester = "FILL IN"',
        "evidence = []", "", f"adapter = {toml(head['adapter'])}", f"latch_version = {toml(head['latch_version'])}",
        f"ade_version = {toml(head['ade_version'])}", f"phone = {toml(head['phone'])}", f"limits = {toml(list(limits))}",
        "", "[scenarios]"]
    for check, outcome, note in summary:
        extra = f", note = {toml(note)}" if note else ""
        lines.append(f'{check} = {{ outcome = "{outcome}"{extra} }}')
    lines += ["", "[recipe_run]", f"script = {toml(script)}"]
    lines += [f"{key} = {toml(head[key])}" for key in ("latch_commit", "clean_checkout", "built_by_script", "model",
                                                       "started_at")]
    lines += [f"finished_at = {toml(finished)}", f"log_sha256 = {toml(hashlib.sha256(log.encode()).hexdigest())}",
              "rounds = ["]
    for r in rounds:
        fields = ", ".join(f"{key} = {toml(r[key])}" for key in ("scenario", "round", "outcome", "started_at", "seconds",
                                                                "requests"))
        lines.append(f"  {{ {fields} }},")
    path.write_text("\n".join([*lines, "]", ""]))
    print(f"Draft result file: {path}, with {log_path.name}")


def local_endpoints():
    """Variables that send a tool's model calls to this machine, where anything could answer."""
    local = re.compile(r"(^|[/@.])(localhost|127\.\d+\.\d+\.\d+|0\.0\.0\.0|\[::1\])(?=[:/]|$)", re.I)
    return sorted(name for name, value in os.environ.items()
                  if re.search(r"(BASE_URL|API_BASE|ENDPOINT|_HOST|_URL)$", name) and local.search(value))


def checkout():
    """The commit of this repository, and whether no tracked file was changed."""
    def git(*args):
        return subprocess.run(["git", "-C", str(REPO), *args], capture_output=True, text=True).stdout.strip()

    commit = git("rev-parse", "HEAD")
    return commit, bool(commit) and not git("status", "--porcelain", "--untracked-files=no")


def os_version():
    try:
        return platform.freedesktop_os_release()["PRETTY_NAME"]
    except (OSError, AttributeError, KeyError):
        return f"macOS {platform.mac_ver()[0]}" if platform.system() == "Darwin" else platform.platform(terse=True)


def main(tool):
    default = [check for check in tool.checks if check in ("approve-runs", "deny-blocks", "steer-reaches-model", "daemon-stopped")]
    listed = "\n".join(f"  {check:20} {HELP[check]}{'' if check in default else ' (only with --all or --only)'}" for check in tool.checks)
    parser = argparse.ArgumentParser(
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description=f"Runs the compatibility lab's scenarios against a real {tool.name}.",
        epilog=f"""checks, in the order they run:
{listed}

environment:
  TOOL                the program to test (default: {tool.program})
  LATCH_BIN_DIR       a directory with the built Latch programs; a run with it is no evidence for the lab
  {' or '.join(tool.keys) or '(no key needed)'}

exit code: 0 when every check passed, 1 otherwise, 2 for a problem before the first check""")
    parser.add_argument("--only", help="run only these checks (comma-separated)")
    parser.add_argument("--all", action="store_true", help="run every check")
    parser.add_argument("--repeat", type=int, default=1, help="run each check N times; the worst run counts")
    parser.add_argument("--model", help=f"model for the runs (default: {tool.model or 'the tool decides'})")
    parser.add_argument("--work", help="use this empty directory instead of a new temporary one, and keep it")
    parser.add_argument("--keep", action="store_true", help="do not delete the temporary directory")
    parser.add_argument("--result", help="write a draft result file (needs --repeat 2 or more)")
    parser.add_argument("--scripted-model", action="store_true",
                        help="use a stand-in on this machine instead of a model; tests the recipe, proves nothing about a model")
    options = parser.parse_args()
    checks = options.only.split(",") if options.only else list(tool.checks if options.all else default)
    unknown = [check for check in checks if check not in tool.checks]
    if unknown:
        parser.error(f"no such check: {', '.join(unknown)}")
    if options.repeat < 1:
        parser.error("--repeat needs a number above 0")
    if options.result and (options.repeat < 2 or options.scripted_model):
        parser.error("--result needs --repeat 2 or more, and a real model")
    if options.result and not options.result.endswith(".toml"):
        parser.error("--result needs a name that ends in .toml")
    if options.result and tool.generic:
        parser.error(f"{tool.name} is not a tool of the matrix, so there is no result to write")
    if options.result and not (options.model or tool.model):
        parser.error("--result needs --model, so that the result can name it")
    if options.result and local_endpoints():
        parser.error(f"--result needs a real model, but {', '.join(local_endpoints())} points to this machine")
    options.keep = options.keep or bool(options.work)
    if platform.system() == "Windows":
        parser.error("Latch's local socket does not work on Windows yet")

    def interrupted(*_):
        raise Stop("interrupted")

    signal.signal(signal.SIGTERM, interrupted)
    signal.signal(signal.SIGINT, interrupted)
    lab = None
    try:
        lab = Lab(tool, options)
        return lab.go(checks)
    except Stop as why:
        print(f"recipe: {why}", file=sys.stderr)
        return 2
    finally:
        if lab:
            lab.close()


def quoted(command):
    """A command line for a shell."""
    return " ".join(shlex.quote(str(word)) for word in command)
