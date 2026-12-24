//! A workstation for the package's tests: the reference relay and a real
//! daemon, both in this process, and the operations a person at the
//! workstation would do.

use std::collections::HashMap;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use latch_daemon::config::{RelayUrl, Settings};
use latch_daemon::Daemon;
use latch_dev_relay::{Relay, RelayHandle};
use latch_proto::event::{AgentInfo, Capabilities};
use latch_proto::local::{ActionInput, Operation, Outcome};
use serde_json::{json, Value};

/// The longest any single step may take.
const STEP: Duration = Duration::from_secs(30);

type GateTask = std::thread::JoinHandle<Result<Value, String>>;

/// What runs, in the order it is started.
#[derive(Default)]
pub struct World {
    runtime: Option<tokio::runtime::Runtime>,
    relay: Option<RelayHandle>,
    daemon: Option<Daemon>,
    home: Option<tempfile::TempDir>,
    /// A pairing attempt ends with the connection that started it, so one
    /// connection carries the whole exchange.
    pairing: Option<latch_client::Client>,
    gates: HashMap<u64, GateTask>,
    next_gate: u64,
}

fn text(request: &Value, name: &str) -> Result<String, String> {
    request[name].as_str().map(str::to_owned).ok_or(format!("{name} is missing"))
}

fn error(e: impl std::fmt::Display) -> String {
    e.to_string()
}

impl World {
    fn socket(&self) -> Result<PathBuf, String> {
        Ok(self.home.as_ref().ok_or("send startDaemon first")?.path().join("latchd.sock"))
    }

    /// One request on a connection of its own.
    fn call(&self, operation: Operation) -> Result<Outcome, String> {
        let mut client = latch_client::Client::connect(&self.socket()?).map_err(error)?;
        client.call(operation, STEP).map_err(error)
    }

    fn status(&self) -> Result<Value, String> {
        match self.call(Operation::Status)? {
            Outcome::Status { status } => serde_json::to_value(status).map_err(error),
            other => Err(format!("status answered {other:?}")),
        }
    }

    fn pairing(&mut self) -> Result<&mut latch_client::Client, String> {
        self.pairing.as_mut().ok_or_else(|| "send pairStart first".to_owned())
    }

    pub fn handle(&mut self, op: &str, request: &Value) -> Result<Value, String> {
        match op {
            // Starts the relay. `publicUrl` is the address clients reach it
            // at when a proxy stands in front of it: the browser tests
            // serve the page and the relay from one origin.
            "startRelay" => {
                if self.relay.is_some() {
                    return Err("the relay runs already".into());
                }
                let runtime = tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(2)
                    .enable_all()
                    .build()
                    .map_err(error)?;
                let config = latch_dev_relay::Config {
                    public_url: request["publicUrl"].as_str().map(str::to_owned),
                    ..Default::default()
                };
                let relay = runtime.block_on(Relay::spawn(config)).map_err(error)?;
                let answer = json!({ "relayUrl": relay.base_url });
                self.runtime = Some(runtime);
                self.relay = Some(relay);
                Ok(answer)
            }
            // Starts a daemon in a new home directory, with `relayUrl` as
            // its relay, and waits until it is connected.
            "startDaemon" => {
                let runtime = self.runtime.as_ref().ok_or("send startRelay first")?;
                if self.daemon.is_some() {
                    return Err("the daemon runs already".into());
                }
                let home = tempfile::tempdir().map_err(error)?;
                let mut settings = Settings::for_home(home.path());
                settings.relay = Some(RelayUrl::parse(&text(request, "relayUrl")?).map_err(error)?);
                settings.label = Some("test workstation".into());
                settings.reconnect_min = Duration::from_millis(20);
                settings.reconnect_max = Duration::from_millis(100);
                settings.relay_connect_timeout = Duration::from_secs(5);
                settings.relay_accept_wait = Duration::from_secs(5);
                settings.log_level = latch_daemon::log::Level::Debug;
                let daemon = runtime.block_on(Daemon::start(settings)).map_err(error)?;
                let workstation_id = daemon.workstation_id().to_owned();
                self.daemon = Some(daemon);
                self.home = Some(home);
                let give_up = Instant::now() + STEP;
                while self.status()?["relay_connected"] != json!(true) {
                    if Instant::now() > give_up {
                        return Err("the daemon never connected to the relay".into());
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                Ok(json!({ "workstationId": workstation_id }))
            }
            // What `latch pair` does: start, wait for the phone's answer and
            // the code, confirm.
            "pairStart" => {
                let wait = STEP;
                let mut client =
                    latch_client::Client::connect_and_greet(&self.socket()?, "latch-crypto-web tests", wait)
                        .map_err(error)?;
                let started = client.call(Operation::PairStart { referrer: None }, STEP).map_err(error)?;
                self.pairing = Some(client);
                match started {
                    Outcome::PairStarted { slot_id, app_url, .. } => {
                        Ok(json!({ "slotId": slot_id, "appUrl": app_url }))
                    }
                    other => Err(format!("pair.start answered {other:?}")),
                }
            }
            "pairWait" => {
                let slot_id = text(request, "slotId")?;
                match self.pairing()?.call(Operation::PairWait { slot_id }, STEP).map_err(error)? {
                    Outcome::PairCode { code, device_label, .. } => {
                        Ok(json!({ "code": code, "deviceLabel": device_label }))
                    }
                    other => Err(format!("pair.wait answered {other:?}")),
                }
            }
            "pairConfirm" => {
                let slot_id = text(request, "slotId")?;
                let accept = request["accept"].as_bool().unwrap_or(true);
                let answer = self.pairing()?.call(Operation::PairConfirm { slot_id, accept }, STEP).map_err(error)?;
                self.pairing = None;
                match answer {
                    Outcome::PairDone { device, .. } => {
                        Ok(json!({ "deviceId": device.device_id, "label": device.label }))
                    }
                    other if !accept => Ok(json!({ "answer": format!("{other:?}") })),
                    other => Err(format!("pair.confirm answered {other:?}")),
                }
            }
            // An agent's hook asks whether a shell command may run. The
            // answer comes when someone decides: `gateResult` waits for it.
            // `session` names the agent's session, for a test that stops it.
            "gate" => {
                let command = text(request, "command")?;
                let operation = Operation::Gate {
                    agent: AgentInfo {
                        adapter: "test-adapter".into(),
                        harness: "claude-code".into(),
                        version: Some("0.0.0".into()),
                        session_id: request["session"].as_str().unwrap_or("session-1").to_owned(),
                        repo_name: Some("orders-api".into()),
                        worktree: None,
                        launched_by: None,
                        bypass_mode: false,
                        agent_id: None,
                        agent_type: None,
                    },
                    action: ActionInput {
                        tool: "Bash".into(),
                        args: Some(json!({ "command": command })),
                        command: Some(command),
                        cwd: None,
                    },
                    capabilities: Capabilities {
                        can_block: true,
                        can_steer: true,
                        can_edit_args: true,
                        can_cancel: false,
                    },
                    diff: None,
                    max_wait_ms: request["maxWaitMs"].as_u64(),
                    mode: Default::default(),
                    withdraw_key: None,
                    run: None,
                };
                let socket = self.socket()?;
                let task = std::thread::spawn(move || {
                    let mut client = latch_client::Client::connect(&socket).map_err(error)?;
                    match client.call(operation, STEP * 4).map_err(error)? {
                        Outcome::Gate { outcome } => serde_json::to_value(outcome).map_err(error),
                        other => Err(format!("gate answered {other:?}")),
                    }
                });
                self.next_gate += 1;
                self.gates.insert(self.next_gate, task);
                Ok(json!({ "gateId": self.next_gate }))
            }
            "gateDone" => {
                let id = request["gateId"].as_u64().ok_or("gateId is missing")?;
                let task = self.gates.get(&id).ok_or("no such gate")?;
                Ok(json!({ "done": task.is_finished() }))
            }
            "gateResult" => {
                let id = request["gateId"].as_u64().ok_or("gateId is missing")?;
                let task = self.gates.remove(&id).ok_or("no such gate")?;
                let give_up = Instant::now() + STEP;
                while !task.is_finished() {
                    if Instant::now() > give_up {
                        return Err("the gate was not answered in time".into());
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                task.join().map_err(|_| "the gate's thread failed".to_owned())?
            }
            "status" => self.status(),
            "daemonLog" => {
                let home = self.home.as_ref().ok_or("send startDaemon first")?;
                Ok(json!({ "text": std::fs::read_to_string(home.path().join("logs/latchd.log")).unwrap_or_default() }))
            }
            "relayLog" => Ok(json!({ "lines": self.relay.as_ref().ok_or("send startRelay first")?.log_lines() })),
            _ => Err(format!("no such operation: {op}")),
        }
    }

    pub fn stop(mut self) {
        self.pairing = None;
        if let Some(runtime) = self.runtime.take() {
            if let Some(daemon) = self.daemon.take() {
                runtime.block_on(daemon.shutdown());
            }
            if let Some(relay) = self.relay.take() {
                runtime.block_on(relay.shutdown());
            }
        }
    }
}
