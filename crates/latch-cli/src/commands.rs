//! `latch status`, `latch devices`, `latch approve` and `latch deny`.

use latch_adapters::claude;
use latch_adapters::hooklog::format_utc;
use latch_proto::card::{CardState, CardWork};
use latch_proto::event::RiskLevel;
use latch_proto::local::{
    AwayReason, DeviceSummary, Operation, Outcome, PendingSummary, RelayDisconnectReason, RelayProblem,
};
use serde_json::json;

use crate::daemon::{since_then, unexpected, until, Daemon, LOCAL_WAIT, RELAY_WAIT};
use crate::duration;
use crate::harness::find_claude;
use crate::ui::{safe, safe_short, wire_name, Failure, Tone, Ui};

/// Longest command shown in a list, in characters.
const COMMAND_CHARS: usize = 200;

pub fn status(ui: &Ui, json: bool) -> Result<(), Failure> {
    let status = Daemon::connect()?.status()?;
    if json {
        ui.json(&status);
        return Ok(());
    }
    let row = |name: &str, value: String| ui.line(format!("{name:<12} {value}"));
    row("Daemon", format!("{}, version {}", ui.paint(Tone::Good, "running"), safe(&status.daemon_version)));
    row("Workstation", safe(&status.workstation_id));
    let connection = match (status.relay_connected, status.relay_disconnect_reason) {
        (true, _) => ui.paint(Tone::Good, "connected"),
        (false, reason) => {
            let why = match reason {
                Some(RelayDisconnectReason::NotConfigured) => ": no relay is configured",
                Some(RelayDisconnectReason::Connecting) => ": still connecting",
                Some(RelayDisconnectReason::Unreachable) => ": the relay cannot be reached",
                Some(RelayDisconnectReason::LoginRefused) => ": the relay refused the login",
                Some(RelayDisconnectReason::Lost) => ": the connection was lost",
                None => "",
            };
            let since = match status.relay_disconnected_since_unix_ms {
                Some(since) => format!(", for {}", duration::format(since_then(since))),
                None => String::new(),
            };
            ui.paint(Tone::Bad, &format!("not connected{why}{since}"))
        }
    };
    let no_relay = status.relay_disconnect_reason == Some(RelayDisconnectReason::NotConfigured);
    if no_relay {
        let what = "none set: nothing goes to a phone. Set `relay` in daemon.toml, or start `latchd --relay URL`";
        row("Relay", ui.paint(Tone::Bad, what));
    } else {
        row("Relay", format!("{} ({connection})", safe(&status.relay)));
    }
    for problem in &status.relay_problems {
        row("", ui.paint(Tone::Bad, relay_problem(problem)));
    }
    // The daemon looks at the keyboard only with `presence = "system"`.
    // The status does not say which source it uses, so these lines say
    // what the daemon assumes and not what the keyboard did.
    let presence = match status.away_reason {
        AwayReason::ManualOn => "requests go to the phone",
        AwayReason::ManualOff => "nothing goes to the phone",
        AwayReason::Idle => "you are taken to be away, so requests go to the phone",
        AwayReason::Headless => "latchd runs with --headless, so requests go to the phone",
        AwayReason::Active => "you are taken to be at this computer, so only a session without prompts asks the phone",
    };
    let ends = match status.away_until_unix_ms {
        Some(ends) => format!(", back to auto in {}", duration::format(until(ends))),
        None => String::new(),
    };
    row("Away mode", format!("{} ({presence}{ends})", wire_name(&status.away_mode)));
    if let Some(problem) = &status.config_problem {
        row("Config", ui.paint(Tone::Bad, &safe_short(problem, 400)));
    }
    if status.devices.is_empty() {
        row("Devices", "none paired; run `latch pair`".into());
    } else {
        row("Devices", format!("{} paired", status.devices.len()));
        for device in &status.devices {
            ui.line(format!("  {}", device_line(device)));
        }
    }
    row("Agents", agents_line(status.agents.as_ref()));
    for harness in &status.not_followed {
        row("Not followed", format!("{}: {}", safe_short(harness, 80), why_not_followed(harness)));
    }
    if status.pending.is_empty() {
        row("Pending", "nothing".into());
    } else {
        row("Pending", format!("{} waiting for a decision", status.pending.len()));
        for event in &status.pending {
            ui.line(format!("  {}", pending_line(ui, event)));
        }
        ui.line("Decide with `latch approve <event>` or `latch deny <event>`.");
    }
    let quota = match status.quota {
        None if no_relay => "none: no relay is set".to_owned(),
        None => "not reported by the relay yet".to_owned(),
        Some(quota) => {
            let resets = duration::format(until(quota.resets_at_unix_ms));
            match quota.limit {
                Some(limit) => {
                    let text = format!("{} of {limit} pushes used, starts again in {resets}", quota.used);
                    if quota.used >= limit {
                        ui.paint(Tone::Bad, &text)
                    } else {
                        text
                    }
                }
                None => format!("{} pushes used, no limit", quota.used),
            }
        }
    };
    row("Quota", quota);
    Ok(())
}

/// How the agents on this computer are: what a phone's card says of it.
fn agents_line(agents: Option<&CardState>) -> String {
    let ago = |unix_ms: u64| duration::format(since_then(unix_ms));
    let at_work = |count: u32, began: u64| format!("{count} at work, for {}", ago(began));
    match agents.map(|agents| &agents.work) {
        None => "none was heard of lately".into(),
        Some(CardWork::WaitingForYou { running_count, work_began_at_unix_ms, .. }) => {
            format!("{}, and a request waits for a decision", at_work(*running_count, *work_began_at_unix_ms))
        }
        Some(CardWork::Blocked { running_count, work_began_at_unix_ms }) => {
            format!("{}, and one asked something on this computer", at_work(*running_count, *work_began_at_unix_ms))
        }
        Some(CardWork::Running { running_count, work_began_at_unix_ms }) => {
            at_work(*running_count, *work_began_at_unix_ms)
        }
        Some(CardWork::Unknown { since_unix_ms, .. }) => format!("not known since {} ago", ago(*since_unix_ms)),
        Some(CardWork::Done { since_unix_ms }) => format!("none at work, the last stopped {} ago", ago(*since_unix_ms)),
    }
}

/// Why the daemon can't say whether the agents of a harness work, and what
/// to do about it.
fn why_not_followed(harness: &str) -> String {
    if harness != claude::HARNESS {
        return "Latch does not hear of every end of its runs, so phones can't show whether they work".into();
    }
    find_claude().follow_problem().unwrap_or_else(|| {
        "a session is older than the daemon or than Latch's hooks. It is followed from its next prompt on; when that \
         does not help, restart it"
            .into()
    })
}

/// What is wrong with the relay, for `latch status` and `latch doctor`.
pub fn relay_problem(problem: &RelayProblem) -> &'static str {
    match problem {
        RelayProblem::BacklogUnfinished => {
            "the relay does not send everything it announced. A stop from a phone may be missing, so approvals \
             from phones are refused. Approve here, with `latch approve`"
        }
        RelayProblem::ClockDiffers => {
            "the relay's clock and this computer's are more than five minutes apart, so requests and answers can \
             count as too old. Check the time of this computer"
        }
    }
}

pub fn devices_list(ui: &Ui, json: bool) -> Result<(), Failure> {
    let devices = match Daemon::connect()?.call(Operation::DevicesList, LOCAL_WAIT)? {
        Outcome::Devices { devices } => devices,
        _ => return Err(unexpected("the list of devices")),
    };
    if json {
        ui.json(&json!({ "devices": devices }));
    } else if devices.is_empty() {
        ui.line("No devices are paired. Run `latch pair`.");
    } else {
        for device in &devices {
            ui.line(device_line(device));
        }
    }
    Ok(())
}

pub fn devices_revoke(ui: &Ui, json: bool, device_id: String) -> Result<(), Failure> {
    let operation = Operation::DevicesRevoke { device_id: device_id.clone() };
    Daemon::connect()?.call_ok(operation, RELAY_WAIT).map_err(|failure| match failure.code.as_str() {
        "not_found" => Failure::new("not_found", format!("no paired device has the id {}", safe(&device_id)))
            .hint("List them with `latch devices`."),
        "daemon_timeout" => failure.hint("Check with `latch devices` whether the device is still there."),
        _ => failure,
    })?;
    if json {
        ui.json(&json!({ "revoked": device_id }));
    } else {
        ui.line(format!("Revoked {}. It can no longer read or decide anything here.", safe(&device_id)));
    }
    Ok(())
}

/// Decides a pending event. Without an id, the only one there is. With
/// several pending the user must name one: "the oldest" could be another
/// event than the one the user has in mind.
pub fn resolve(ui: &Ui, event_id: Option<String>, allow: bool, reason: Option<String>) -> Result<(), Failure> {
    let mut daemon = Daemon::connect()?;
    let verb = if allow { "approve" } else { "deny" };
    let (event_id, what) = match event_id {
        Some(id) => (id, None),
        None => {
            let mut pending = daemon.status()?.pending;
            match pending.len() {
                0 => return Err(Failure::new("nothing_pending", "nothing is waiting for a decision")),
                1 => {
                    let event = pending.remove(0);
                    let what = action(&event, usize::MAX);
                    (event.event_id, Some(what))
                }
                count => {
                    let list: Vec<String> = pending.iter().map(|e| format!("  {}", pending_line(ui, e))).collect();
                    return Err(Failure::new("several_pending", format!("{count} events are waiting; say which one"))
                        .hint(format!("{}\nRun `latch {verb} <event>`.", list.join("\n"))));
                }
            }
        }
    };
    let operation = Operation::Resolve { event_id: Some(event_id.clone()), allow, reason };
    let shown = safe(&event_id);
    daemon.call_ok(operation, LOCAL_WAIT).map_err(|failure| match failure.code.as_str() {
        "not_found" => Failure::new("not_found", format!("no pending event has the id {shown}"))
            .hint("It may be decided already. See `latch status`."),
        "expired" => Failure::new("expired", format!("{shown} has expired; the decision came too late")),
        _ => failure,
    })?;
    let done = if allow { "Approved" } else { "Denied" };
    match what {
        Some(what) => ui.line(format!("{done} {shown}: {what}")),
        None => ui.line(format!("{done} {shown}.")),
    }
    Ok(())
}

fn device_line(device: &DeviceSummary) -> String {
    let day = |unix_ms: u64| {
        let text = format_utc(unix_ms);
        text.split('T').next().unwrap_or(&text).to_owned()
    };
    // The device said that it can no longer read what this workstation
    // sends. Only a new pairing mends that.
    let broken = match device.broken_since_unix_ms {
        Some(since) => format!("  BROKEN since {}: pair this phone again with `latch pair`", day(since)),
        None if device.card_needs_pairing => {
            "  paired before phones could show the agents: pair it again with `latch pair` for that".into()
        }
        None => String::new(),
    };
    format!(
        "{}  {}  {}  paired {}{broken}",
        safe(&device.device_id),
        safe_short(&device.label, 80),
        wire_name(&device.platform),
        day(device.paired_at_unix_ms)
    )
}

fn pending_line(ui: &Ui, event: &PendingSummary) -> String {
    let risk = wire_name(&event.risk_level);
    let risk = match &event.risk_level {
        RiskLevel::Low => risk,
        RiskLevel::Medium => ui.paint(Tone::Warn, &risk),
        RiskLevel::High | RiskLevel::Critical | RiskLevel::Unknown(_) => ui.paint(Tone::Bad, &risk),
    };
    // Where the request comes from: the repository when the adapter named
    // one, else the working directory.
    let place = match event.repository.as_deref().or(event.cwd.as_deref()) {
        Some(place) => format!(" in {}", safe_short(place, 60)),
        None => String::new(),
    };
    format!(
        "{}  {risk}  {}{place}  {}  (expires in {})",
        safe(&event.event_id),
        safe_short(&event.harness, 40),
        action(event, COMMAND_CHARS),
        duration::format(until(event.expires_at_unix_ms))
    )
}

fn action(event: &PendingSummary, max: usize) -> String {
    let tool = safe_short(&event.tool, 60);
    match &event.command {
        Some(command) => format!("{tool}: {}", safe_short(command, max)),
        None => tool,
    }
}
