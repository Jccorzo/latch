//! `latch-testphone`: the test phone on the command line.

use std::fmt::Write as _;
use std::io::Read as _;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use clap::{Args, Parser, Subcommand, ValueEnum};
use latch_proto::command::{CommandOutcome, CommandRefusal};
use latch_proto::decision::{DecisionKind, DecisionRef, GrantScope, PatternGrant, UserPresence};
use latch_proto::event::{Event, EventType, RiskLevel};
use latch_proto::phone::{DecisionOutcome, EndedBy, RefusalReason};
use latch_proto::text::is_hidden;
use latch_testphone::auto::{self, AutoOptions, Policy, Report, Verb};
use latch_testphone::{AgentSession, DecideOptions, Error, Item, TestPhone};

const POLL_INTERVAL: Duration = Duration::from_millis(500);

/// Most bytes `push` reads. No push service carries as much.
const MAX_PUSH_BODY: u64 = 64 * 1024;

/// A stand-in for the Latch phone app, for development and CI. Its keys are
/// plain files: do not use it to approve real work.
#[derive(Parser)]
#[command(name = "latch-testphone", version)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Args)]
struct StateArg {
    /// Directory that holds this phone's keys and session.
    #[arg(long, value_name = "DIR")]
    state: PathBuf,
}

/// Options shared by the commands that send a decision.
#[derive(Args)]
struct Target {
    event_id: String,
    #[command(flatten)]
    state: StateArg,
    /// How the phone claims its owner confirmed the decision.
    #[arg(long, value_enum, default_value = "unlocked")]
    presence: Presence,
}

#[derive(Subcommand)]
enum Command {
    /// Answer a pairing link, print the six-digit code, and wait until the
    /// workstation accepts.
    Pair {
        /// The link in the QR code, in either form.
        link: String,
        #[command(flatten)]
        state: StateArg,
        /// Name shown on the workstation.
        #[arg(long, default_value = "Test phone")]
        label: String,
        /// Seconds to wait. A pairing slot lasts five minutes.
        #[arg(long, default_value_t = 300)]
        timeout: u64,
        /// The device identifier this phone had in an earlier pairing with
        /// the same workstation. The workstation removes that device when
        /// the new pairing is confirmed.
        #[arg(long, value_name = "DEVICE_ID")]
        replaces: Option<String>,
    },
    /// Print the events that wait for a decision.
    Events {
        #[command(flatten)]
        state: StateArg,
        /// Wait up to this many seconds for an unanswered event.
        #[arg(long, value_name = "SECONDS")]
        wait: Option<u64>,
        /// Print one JSON object with `pending`, `received`, `resolved`,
        /// `results`, `commands` and `failed`.
        #[arg(long)]
        json: bool,
    },
    /// Handle the body of a push, read from standard input, as an app's
    /// push handler would, and print what it brought.
    Push {
        #[command(flatten)]
        state: StateArg,
    },
    /// Ask for the card, the state of the workstation's agents that a phone
    /// shows on its lock screen, and print it as one line of JSON.
    Card {
        #[command(flatten)]
        state: StateArg,
        /// Tell the relay that this phone does not want the card any more.
        #[arg(long)]
        off: bool,
        /// Wait up to this many seconds for a state.
        #[arg(long, value_name = "SECONDS", default_value_t = 5)]
        wait: u64,
    },
    /// Print an event's diff, fetching it from the relay if needed.
    Diff {
        event_id: String,
        #[command(flatten)]
        state: StateArg,
    },
    /// Approve an action or a diff, or let a detected loop continue.
    Approve {
        #[command(flatten)]
        target: Target,
        /// Also take the grant the event suggests under this number, as
        /// `events` lists them, counted from 1: matching commands are then
        /// allowed for a while without asking.
        #[arg(long, value_name = "NUMBER", conflicts_with_all = ["args", "pattern"])]
        grant: Option<usize>,
        /// For testing a workstation: send a grant with this pattern, made
        /// up here. A workstation takes only a grant its event suggested,
        /// unchanged, and refuses any other.
        #[arg(long, conflicts_with = "args")]
        pattern: Option<String>,
        /// With `--pattern`: how long the grant lasts, in seconds.
        #[arg(long, default_value_t = 900, requires = "pattern")]
        ttl: u32,
        /// With `--pattern`: how far the grant reaches.
        #[arg(long, value_enum, default_value = "session", requires = "pattern")]
        scope: Scope,
        /// Approve with these tool arguments instead, as JSON.
        #[arg(long, value_name = "JSON")]
        args: Option<String>,
    },
    /// Deny an action, request changes to a diff, or kill a detected loop.
    Deny(Target),
    /// Refuse, and tell the agent what to do instead.
    Steer {
        #[command(flatten)]
        target: Target,
        text: String,
        /// A comment on one line of the event's diff, as
        /// `PATH:SIDE:LINE:TEXT` with SIDE `old` or `new`. May be given
        /// more than once. PATH is one of the paths `show` lists.
        #[arg(long = "comment", value_name = "PATH:SIDE:LINE:TEXT")]
        comments: Vec<String>,
    },
    /// Undo the reviewed changes.
    Revert(Target),
    /// Stop the run.
    Kill(Target),
    /// Stop an agent at any time, whether or not it waits for an answer,
    /// and wait for the workstation to say what became of it.
    Stop {
        #[command(flatten)]
        state: StateArg,
        /// The agent's harness, as an event names it. Without this and
        /// `--session`: the session of the newest event this phone has
        /// opened.
        #[arg(long, value_name = "NAME", requires = "session")]
        harness: Option<String>,
        /// The agent's session, as an event names it.
        #[arg(long, value_name = "ID", requires = "harness")]
        session: Option<String>,
        /// How the phone claims its owner confirmed the stop.
        #[arg(long, value_enum, default_value = "unlocked")]
        presence: Presence,
        /// Seconds to wait for the workstation's answer.
        #[arg(long, value_name = "SECONDS", default_value_t = 10)]
        wait: u64,
    },
    /// Pause the run.
    Pause(Target),
    /// Let a detected loop go on.
    Continue(Target),
    /// Answer events without asking, for CI.
    Auto {
        #[command(flatten)]
        state: StateArg,
        /// `approve-all`, `deny-all`, or `script` followed by a file with a
        /// JSON list of rules.
        #[arg(long, num_args = 1..=2, value_names = ["POLICY", "FILE"], required = true)]
        policy: Vec<String>,
        /// Stop after this many events.
        #[arg(long, value_name = "N")]
        max_events: Option<u64>,
        /// Stop after this many seconds without an event.
        #[arg(long, value_name = "SECONDS")]
        idle_timeout: Option<u64>,
        /// Presence claimed when a rule does not name one.
        #[arg(long, value_enum, default_value = "biometric")]
        presence: Presence,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum Presence {
    None,
    Unlocked,
    Biometric,
}

impl From<Presence> for UserPresence {
    fn from(p: Presence) -> Self {
        match p {
            Presence::None => UserPresence::None,
            Presence::Unlocked => UserPresence::DeviceUnlocked,
            Presence::Biometric => UserPresence::Biometric,
        }
    }
}

#[derive(Clone, Copy, ValueEnum)]
enum Scope {
    Session,
    Repository,
    Worktree,
}

type CliResult = Result<(), Box<dyn std::error::Error>>;

fn main() -> ExitCode {
    match run(Cli::parse().command) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("latch-testphone: {}", clean(&e.to_string()));
            ExitCode::FAILURE
        }
    }
}

fn run(command: Command) -> CliResult {
    match command {
        Command::Pair { link, state, label, timeout, replaces } => {
            pair(&link, &state, &label, Duration::from_secs(timeout), replaces.as_deref())
        }
        Command::Events { state, wait, json } => events(&state, wait, json),
        Command::Push { state } => push(&state),
        Command::Card { state, off, wait } => card(&state, off, Duration::from_secs(wait)),
        Command::Diff { event_id, state } => diff(&event_id, &state),
        Command::Approve { target, grant, pattern, ttl, scope, args } => {
            if let Some(number) = grant {
                return decide_with(&target, |event| {
                    let suggestions = event.grant_suggestions();
                    let grant = number
                        .checked_sub(1)
                        .and_then(|index| suggestions.get(index))
                        .ok_or_else(|| format!("this event suggests {} grant(s)", suggestions.len()))?;
                    let options = DecideOptions { pattern_grant: Some((*grant).clone()), ..Default::default() };
                    Ok((DecisionKind::ApprovePattern, options))
                });
            }
            if let Some(pattern) = pattern {
                let scope = match scope {
                    Scope::Session => GrantScope::Session,
                    Scope::Repository => GrantScope::Repository,
                    Scope::Worktree => GrantScope::Worktree,
                };
                let grant = PatternGrant { pattern, ttl_seconds: ttl, scope };
                let options = DecideOptions { pattern_grant: Some(grant), ..Default::default() };
                return decide(&target, |_| Some(DecisionKind::ApprovePattern), options);
            }
            if let Some(args) = args {
                // Sent and signed as typed: the text is not written again.
                let args = latch_proto::json_text::JsonText::new(args)
                    .map_err(|e| format!("--args is not JSON this protocol accepts: {e}"))?;
                let options = DecideOptions { edited_args: Some(args), ..Default::default() };
                return decide(&target, |_| Some(DecisionKind::EditArgs), options);
            }
            decide_verb(&target, Verb::Approve, None)
        }
        Command::Deny(target) => decide_verb(&target, Verb::Deny, None),
        Command::Steer { target, text, comments } => {
            let comments = comments.iter().map(|text| parse_comment(text)).collect::<Result<Vec<_>, _>>()?;
            decide(
                &target,
                |event| Verb::Steer.decision_for(event),
                DecideOptions { steer_text: Some(text), comments, ..Default::default() },
            )
        }
        Command::Revert(target) => decide(&target, |_| Some(DecisionKind::Revert), DecideOptions::default()),
        Command::Kill(target) => decide_verb(&target, Verb::Kill, None),
        Command::Stop { state, harness, session, presence, wait } => {
            let session = harness.zip(session).map(|(harness, session_id)| AgentSession { harness, session_id });
            stop(&state, session, presence.into(), Duration::from_secs(wait))
        }
        Command::Pause(target) => decide_verb(&target, Verb::Pause, None),
        Command::Continue(target) => decide_verb(&target, Verb::Continue, None),
        Command::Auto { state, policy, max_events, idle_timeout, presence } => {
            let policy = read_policy(&policy)?;
            let mut phone = TestPhone::open(&state.state)?;
            let options = AutoOptions {
                max_events,
                idle_timeout: idle_timeout.map(Duration::from_secs),
                poll_interval: POLL_INTERVAL,
                presence: presence.into(),
            };
            let summary = auto::run(&mut phone, &policy, &options, print_report)?;
            println!("answered {}, unanswered {}", summary.answered, summary.unanswered);
            Ok(())
        }
    }
}

fn read_policy(words: &[String]) -> Result<Policy, String> {
    match words {
        [p] if p == "approve-all" => Ok(Policy::ApproveAll),
        [p] if p == "deny-all" => Ok(Policy::DenyAll),
        [p, file] if p == "script" => {
            let json = std::fs::read_to_string(file).map_err(|e| format!("{file}: {e}"))?;
            Policy::parse_script(&json).map_err(|e| format!("{file}: {e}"))
        }
        _ => Err("--policy must be approve-all, deny-all, or script <file>".into()),
    }
}

fn pair(link: &str, state: &StateArg, label: &str, timeout: Duration, replaces: Option<&str>) -> CliResult {
    let deadline = Instant::now() + timeout;
    let (mut phone, code) = match replaces {
        Some(earlier) => TestPhone::pair_again(link, &state.state, label, earlier)?,
        None => TestPhone::pair(link, &state.state, label)?,
    };
    println!("code: {code}");
    println!("Check that {} shows the same code.", clean(phone.workstation_label()));
    let mut relay_says_paired = false;
    loop {
        match phone.poll() {
            Ok(poll) => {
                relay_says_paired = poll.paired;
                poll.items.iter().for_each(print_item);
            }
            Err(e) if e.is_temporary() => eprintln!("{}; trying again", clean(&e.to_string())),
            Err(Error::Relay { status: status @ (401 | 403 | 404 | 410), .. }) => {
                return Err(format!("the pairing was refused or its slot expired (relay answered {status})").into());
            }
            Err(e) => return Err(e.into()),
        }
        if phone.is_paired() {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(if relay_says_paired {
                "the relay says the pairing was accepted, but the workstation sent no confirmation".into()
            } else {
                "the workstation did not accept the pairing in time".into()
            });
        }
        std::thread::sleep(POLL_INTERVAL);
    }
}

fn events(state: &StateArg, wait: Option<u64>, json: bool) -> CliResult {
    let deadline = Instant::now() + Duration::from_secs(wait.unwrap_or(0));
    let mut phone = TestPhone::open(&state.state)?;
    let mut items = Vec::new();
    loop {
        match phone.poll() {
            Ok(poll) => items.extend(poll.items),
            Err(e) if e.is_temporary() && Instant::now() < deadline => {
                eprintln!("{}; trying again", clean(&e.to_string()));
            }
            Err(e) => return Err(e.into()),
        }
        if phone.pending().iter().any(|p| p.answered.is_none()) || Instant::now() >= deadline {
            break;
        }
        std::thread::sleep(POLL_INTERVAL);
    }
    if json {
        println!("{}", events_json(&phone, &items));
        return Ok(());
    }
    // Pending events are printed from the list below, with their state.
    let listed = |item: &&Item| !matches!(item, Item::Event(e) if phone.pending_event(&e.event_id).is_some());
    items.iter().filter(listed).for_each(print_item);
    for pending in phone.pending() {
        print!("{}", describe(&pending.event));
        if let Some(answer) = &pending.answered {
            println!("  answered: {}, waiting for the workstation", answer.decision.as_wire());
        }
    }
    if phone.pending().is_empty() {
        println!("no pending events");
    }
    Ok(())
}

fn events_json(phone: &TestPhone, items: &[Item]) -> serde_json::Value {
    let received: Vec<&Event> =
        items.iter().filter_map(|i| if let Item::Event(e) = i { Some(&**e) } else { None }).collect();
    let resolved: Vec<&String> =
        items.iter().filter_map(|i| if let Item::Resolved(id) = i { Some(id) } else { None }).collect();
    let failed: Vec<serde_json::Value> = items
        .iter()
        .filter_map(|i| match i {
            Item::Failed { seq, event_id, error, notice_sent } => Some(serde_json::json!({
                "seq": seq, "event_id": event_id, "error": error.to_string(), "notice_sent": notice_sent
            })),
            _ => None,
        })
        .collect();
    let forged: Vec<serde_json::Value> = items
        .iter()
        .filter_map(|i| match i {
            Item::Forged { seq, event_id } => Some(serde_json::json!({ "seq": seq, "event_id": event_id })),
            _ => None,
        })
        .collect();
    let results: Vec<serde_json::Value> = items
        .iter()
        .filter_map(|i| match i {
            Item::DecisionResult { event_id, outcome, reason, event_over, decided_by, about } => {
                Some(serde_json::json!({
                    "event_id": event_id, "outcome": outcome, "reason": reason, "event_over": event_over,
                    "decided_by": decided_by, "about": about
                }))
            }
            _ => None,
        })
        .collect();
    let commands: Vec<serde_json::Value> = items
        .iter()
        .filter_map(|i| match i {
            Item::CommandResult { command_id, outcome, reason, until_unix_ms } => Some(serde_json::json!({
                "command_id": command_id, "outcome": outcome, "reason": reason, "until_unix_ms": until_unix_ms
            })),
            _ => None,
        })
        .collect();
    serde_json::json!({
        "paired": phone.is_paired(),
        "pending": phone.pending(),
        "received": received,
        "resolved": resolved,
        "results": results,
        "commands": commands,
        "failed": failed,
        "forged": forged,
        "broken_since_unix_ms": phone.broken_since(),
    })
}

/// Finds an event in the saved state, or asks the relay for new ones.
fn find_event(phone: &mut TestPhone, event_id: &str) -> Result<Event, Box<dyn std::error::Error>> {
    if phone.pending_event(event_id).is_none() {
        phone.poll()?.items.iter().for_each(|item| eprint!("{}", describe_item(item)));
    }
    let pending = phone.pending_event(event_id).ok_or("no such pending event; it may be resolved or expired")?;
    Ok(pending.event.clone())
}

/// Reads `PATH:SIDE:LINE:TEXT`. The path may hold colons: the three other
/// parts are taken from the first `:old:` or `:new:` followed by a number.
fn parse_comment(text: &str) -> Result<latch_proto::decision::LineComment, String> {
    use latch_proto::decision::{DiffSide, LineComment};
    let usage = || format!("--comment takes PATH:SIDE:LINE:TEXT, with SIDE old or new; got {text:?}");
    for (marker, side) in [(":old:", DiffSide::Old), (":new:", DiffSide::New)] {
        for (at, _) in text.match_indices(marker) {
            let rest = &text[at + marker.len()..];
            let Some((line, words)) = rest.split_once(':') else { continue };
            if let Ok(line) = line.parse::<u32>() {
                return Ok(LineComment { path: text[..at].to_owned(), side, line, text: words.to_owned() });
            }
        }
    }
    Err(usage())
}

fn decide_verb(target: &Target, verb: Verb, text: Option<String>) -> CliResult {
    decide(target, |event| verb.decision_for(event), DecideOptions { steer_text: text, ..Default::default() })
}

fn decide(target: &Target, kind_for: impl Fn(&Event) -> Option<DecisionKind>, options: DecideOptions) -> CliResult {
    decide_with(target, |event| {
        let kind = kind_for(event).ok_or("this event cannot be answered that way")?;
        Ok((kind, options))
    })
}

/// As [`decide`], for a decision whose fields depend on the event.
fn decide_with(
    target: &Target,
    build: impl FnOnce(&Event) -> Result<(DecisionKind, DecideOptions), String>,
) -> CliResult {
    let mut phone = TestPhone::open(&target.state.state)?;
    let event = find_event(&mut phone, &target.event_id)?;
    let (kind, mut options) = build(&event)?;
    options.presence = target.presence.into();
    options.steer_text = auto::text_for(kind, options.steer_text);
    // Sent anyway, so that the workstation's checks can be tested.
    if !event.accepted_decisions().contains(&kind) {
        eprintln!("warning: this event does not accept {}", kind.as_wire());
    } else if options.presence < latch_proto::event::required_presence(&event, kind) {
        let needed = match latch_proto::event::required_presence(&event, kind) {
            UserPresence::Biometric => "biometric",
            _ => "unlocked",
        };
        eprintln!("warning: the workstation will refuse this without --presence {needed}");
    }
    phone.decide(&event, kind, options)?;
    println!("sent {} for {}", kind.as_wire(), clean(&event.event_id));
    Ok(())
}

/// Sends a stop and waits for its result. The exit code says whether the
/// workstation took the stop, not whether the agent has ended.
fn stop(state: &StateArg, session: Option<AgentSession>, presence: UserPresence, wait: Duration) -> CliResult {
    let mut phone = TestPhone::open(&state.state)?;
    let session = match session {
        Some(session) => session,
        None => phone
            .last_session()
            .cloned()
            .ok_or("this phone has opened no event that names a session; name it with --harness and --session")?,
    };
    let sent = phone.stop(&session, presence)?.command;
    let (id, name) = (clean(&sent.command_id), clean(&session.session_id));
    println!("sent {id}: stop session {name} of {}", clean(&session.harness));
    let deadline = Instant::now() + wait;
    loop {
        let items = match phone.poll() {
            Ok(poll) => poll.items,
            Err(e) if e.is_temporary() => {
                eprintln!("{}; trying again", clean(&e.to_string()));
                Vec::new()
            }
            Err(e) => return Err(e.into()),
        };
        items.iter().for_each(print_item);
        let result = items.iter().find_map(|item| match item {
            Item::CommandResult { command_id, outcome, .. } if *command_id == sent.command_id => Some(outcome),
            _ => None,
        });
        match result {
            Some(CommandOutcome::Refused) => return Err("the workstation did not carry out the stop".into()),
            Some(_) => return Ok(()),
            None if Instant::now() >= deadline => {
                return Err("the relay keeps the stop; the workstation has not answered yet".into())
            }
            None => std::thread::sleep(POLL_INTERVAL),
        }
    }
}

fn push(state: &StateArg) -> CliResult {
    let body = std::io::read_to_string(std::io::stdin().take(MAX_PUSH_BODY)).map_err(|e| e.to_string())?;
    let mut phone = TestPhone::open(&state.state)?;
    let items = phone.receive_push(body.trim().as_bytes())?;
    if items.is_empty() {
        println!("nothing new");
    }
    items.iter().for_each(print_item);
    Ok(())
}

fn card(state: &StateArg, off: bool, wait: Duration) -> CliResult {
    let mut phone = TestPhone::open(&state.state)?;
    phone.want_card(!off)?;
    let give_up = Instant::now() + wait;
    loop {
        let poll = phone.poll()?;
        poll.items.iter().for_each(print_item);
        if let Some(card) = poll.card {
            let away_since = card.away_since_unix_ms;
            let shown = serde_json::json!({"state": card.state, "away_since_unix_ms": away_since});
            println!("{}", clean_json(&shown.to_string()));
            return Ok(());
        }
        if off || Instant::now() >= give_up {
            println!("no card");
            return Ok(());
        }
        std::thread::sleep(POLL_INTERVAL);
    }
}

fn diff(event_id: &str, state: &StateArg) -> CliResult {
    let mut phone = TestPhone::open(&state.state)?;
    let event = find_event(&mut phone, event_id)?;
    let summary = event.diff_summary.ok_or("this event has no diff")?;
    let text = match (summary.external_blob, summary.inline_hunks) {
        (Some(blob), _) => String::from_utf8_lossy(&phone.fetch_blob(&blob)?).into_owned(),
        (None, Some(inline)) => match inline.patch() {
            Some(text) => text.to_owned(),
            None => return Err("the diff is in a form this version cannot show".into()),
        },
        (None, None) => return Err("the event carries no diff text".into()),
    };
    for line in text.lines() {
        println!("{}", clean(line));
    }
    Ok(())
}

fn print_item(item: &Item) {
    print!("{}", describe_item(item));
}

fn print_report(report: Report<'_>) {
    match report {
        Report::Item(item) => print_item(item),
        Report::Answered { event, reply } => {
            let text = reply.text.as_deref().map(|t| format!(": {}", clean(t))).unwrap_or_default();
            println!("answered {} with {}{text}", clean(&event.event_id), reply.kind.as_wire());
        }
        Report::Unanswered { event, reason } => {
            println!("left {} unanswered: {}", clean(&event.event_id), clean(&reason));
        }
        Report::Retrying(e) => eprintln!("{}; trying again", clean(&e.to_string())),
    }
}

/// One line for the result of a decision, or for how an event ended.
fn describe_result(
    event_id: &str,
    outcome: &DecisionOutcome,
    reason: Option<&RefusalReason>,
    event_over: bool,
    decided_by: Option<&EndedBy>,
    about: Option<&DecisionRef>,
) -> String {
    let id = clean(event_id);
    // What the workstation says it is about, not what was typed last.
    let decision = about.map_or("decision", |about| about.decision.as_wire());
    let why = reason.map(|r| format!(": {}", clean(r.as_wire()))).unwrap_or_default();
    let mut line = match outcome {
        DecisionOutcome::Accepted => format!("the workstation accepted the {decision} for {id}"),
        DecisionOutcome::Refused => format!("the workstation refused the {decision} for {id}{why}"),
        DecisionOutcome::TooLate => format!("the {decision} for {id} came too late{why}"),
        DecisionOutcome::Resolved => format!("{id} is over"),
        DecisionOutcome::Unknown(other) => format!("the workstation answered {:?} for {id}{why}", clean(other)),
    };
    let by = match decided_by {
        Some(EndedBy::ThisDevice) => "decided by this phone",
        Some(EndedBy::OtherDevice) => "decided by another device",
        Some(EndedBy::Workstation) => "decided at the workstation",
        Some(EndedBy::Policy) => "decided by a rule of the workstation",
        Some(EndedBy::Timeout) => "nobody answered in time",
        Some(EndedBy::Withdrawn) => "the agent withdrew the request",
        Some(EndedBy::Unknown(_)) | None => "",
    };
    if !by.is_empty() {
        let _ = write!(line, " ({by})");
    }
    if !event_over {
        line.push_str("; the event still waits for an answer");
    }
    line.push('\n');
    line
}

/// One line for the result of a stop. It claims no more than the
/// workstation did.
fn describe_command(
    command_id: &str,
    outcome: &CommandOutcome,
    reason: Option<&CommandRefusal>,
    until_unix_ms: Option<u64>,
) -> String {
    let id = clean(command_id);
    match outcome {
        CommandOutcome::Stopped => format!("{id}: the agent asked for something, was refused, and its run was ended\n"),
        CommandOutcome::Told => format!(
            "{id}: the agent asked for something and was refused; it was told to stop, and Latch cannot end its run\n"
        ),
        CommandOutcome::Kept => {
            let left = until_unix_ms.map(|until| until.saturating_sub(latch_proto::ids::unix_ms()) / 60_000);
            let left = left.map(|minutes| format!(", within {minutes} min")).unwrap_or_default();
            format!("{id}: the agent asks for nothing right now; it is stopped at its next request{left}\n")
        }
        CommandOutcome::Refused => {
            let why = reason.map(|r| format!(": {}", clean(r.as_wire()))).unwrap_or_default();
            format!("{id}: the workstation refused the stop{why}\n")
        }
        CommandOutcome::Unknown(other) => format!("{id}: the workstation answered {:?}\n", clean(other)),
    }
}

fn describe_item(item: &Item) -> String {
    match item {
        Item::Paired { workstation_id, workstation_label } => {
            format!("paired with {} ({})\n", clean(workstation_label), clean(workstation_id))
        }
        Item::Event(event) => describe(event),
        Item::Resolved(id) => format!("resolved {}\n", clean(id)),
        Item::DecisionResult { event_id, outcome, reason, event_over, decided_by, about } => {
            describe_result(event_id, outcome, reason.as_ref(), *event_over, decided_by.as_ref(), about.as_ref())
        }
        Item::CommandResult { command_id, outcome, reason, until_unix_ms } => {
            describe_command(command_id, outcome, reason.as_ref(), *until_unix_ms)
        }
        Item::UnknownMessage { message_type } => {
            format!("a message of a type this version does not know ({}); ignored\n", clean(message_type))
        }
        Item::Failed { seq, event_id, error, notice_sent } => {
            let told = if *notice_sent { "; the workstation was told that this session cannot be used" } else { "" };
            format!("cannot open message {seq} ({}): {}{told}\n", clean(event_id), clean(&error.to_string()))
        }
        Item::Forged { seq, event_id } => format!(
            "POSSIBLE ATTACK: message {seq} ({}) was encrypted with this pairing's keys and is not signed by the \
             workstation. It was dropped. Somebody else may hold this pairing's keys: pair this phone again\n",
            clean(event_id)
        ),
        Item::SessionBroken { .. } => {
            "the workstation cannot use this pairing any more: pair this phone again\n".to_owned()
        }
        Item::CardFailed { why } => format!("a state for the card did not open: {}\n", clean(&why.to_string())),
        Item::CardClocksDiffer { said_at_unix_ms } => {
            format!("a state for the card says {said_at_unix_ms}, which is not yet: the clocks differ\n")
        }
        Item::NoticeIgnored { why } => {
            format!("a notice that this pairing is broken was ignored: {}\n", clean(&why.to_string()))
        }
    }
}

fn describe(event: &Event) -> String {
    let mut out = String::new();
    let mut line = |name: &str, value: &str| {
        let _ = writeln!(out, "  {name}: {}", clean(value));
    };
    if let Some(agent) = &event.agent {
        let repo = agent.repo_name.as_deref().map(|r| format!(" in {r}")).unwrap_or_default();
        line("agent", &format!("{}{repo}", agent.harness));
        if agent.agent_id.is_some() || agent.agent_type.is_some() {
            let kind = agent.agent_type.as_deref().unwrap_or("of unknown kind");
            line("sub-agent", &format!("{} ({kind})", agent.agent_id.as_deref().unwrap_or("unnamed")));
        }
    }
    if let Some(action) = &event.action {
        line("tool", &action.tool);
        if let Some(command) = &action.command {
            line("command", command);
        }
        if let Some(args) = &action.args {
            line("args", args.as_str());
        }
        if let Some(cwd) = &action.cwd {
            line("directory", cwd);
        }
        let mut risk = match &action.risk_level {
            RiskLevel::Unknown(text) => format!("{text} (not known to this version; counts as above CRITICAL)"),
            known => serde_json::to_value(known).ok().and_then(|v| v.as_str().map(str::to_owned)).unwrap_or_default(),
        };
        if !action.risk_reasons.is_empty() {
            let _ = write!(risk, " ({})", action.risk_reasons.join(", "));
        }
        line("risk", &risk);
        if action.redacted {
            line("note", "the action shown is not the exact one that runs: secrets were hidden or text was cut");
        }
    }
    for (index, grant) in event.grant_suggestions().iter().enumerate() {
        let reach = match grant.scope {
            GrantScope::Session => "in this session",
            GrantScope::Repository => "in this repository",
            GrantScope::Worktree => "in this working tree",
        };
        line(&format!("grant {}", index + 1), &format!("`{}` for {} s {reach}", grant.pattern, grant.ttl_seconds));
    }
    if let Some(d) = &event.diff_summary {
        line("diff", &format!("{} files, +{} -{}", d.files_changed, d.insertions, d.deletions));
        for path in event.comment_paths() {
            line("file", path);
        }
        if d.secrets_hidden > 0 {
            line(
                "hidden",
                &format!(
                    "{} secrets, {} of them by rules from the repository",
                    d.secrets_hidden, d.hidden_by_repository_rules
                ),
            );
        }
        if !d.nested_repositories.is_empty() {
            line("not in this diff", &format!("changes inside {}", d.nested_repositories.join(", ")));
        }
        if d.patch_omitted {
            line("patch", "not sent; look at it on the workstation");
        }
    }
    if let Some(a) = &event.attention {
        line("needs you", &a.message);
    }
    if let Some(l) = &event.loop_info {
        line("loop", &l.detail);
    }
    if let Some(r) = &event.run_summary {
        line("outcome", &format!("{} {}", r.outcome, r.message.as_deref().unwrap_or_default()));
    }
    let accepted: Vec<&str> = event.accepted_decisions().iter().map(|k| k.as_wire()).collect();
    if !accepted.is_empty() {
        line("accepts", &accepted.join(", "));
        let left = event.integrity.expires_at_unix_ms.saturating_sub(latch_proto::ids::unix_ms()) / 1000;
        line("expires in", &format!("{left} s"));
    }
    let kind = serde_json::to_value(&event.event_type).ok();
    let kind = kind.as_ref().and_then(|v| v.as_str()).unwrap_or_default();
    let note = match event.event_type {
        EventType::Unknown(_) => " (an event this version cannot show; it takes no decision)",
        _ => "",
    };
    format!("{} {}{note} from {}\n{out}", clean(&event.event_id), clean(kind), clean(&event.workstation.label))
}

/// The same JSON with every character in its texts that nobody would see
/// written as its number. Outside a text there is none.
fn clean_json(json: &str) -> String {
    let mut out = String::with_capacity(json.len());
    for c in json.chars() {
        match c {
            c if is_hidden(c) => c.encode_utf16(&mut [0; 2]).iter().for_each(|unit| {
                let _ = write!(out, "\\u{unit:04x}");
            }),
            c => out.push(c),
        }
    }
    out
}

/// Makes text from the other side safe to print. An agent chooses the command
/// text, and terminal control or text-direction characters could make it look
/// like a different command.
fn clean(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if is_hidden(c) && c != '\t' {
            out.extend(c.escape_unicode());
        } else {
            out.push(c);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arguments_are_well_formed() {
        use clap::CommandFactory;
        Cli::command().debug_assert();
    }

    #[test]
    fn a_comment_is_read_from_its_four_parts() {
        use latch_proto::decision::DiffSide;
        let comment = parse_comment("src/a.rs:new:12:Use the pool: it is there.").unwrap();
        assert_eq!((comment.path.as_str(), comment.side, comment.line), ("src/a.rs", DiffSide::New, 12));
        assert_eq!(comment.text, "Use the pool: it is there.");
        // A path with a colon, and one that holds the word "new".
        let comment = parse_comment("C:/new:folder/a.rs:old:3:why").unwrap();
        assert_eq!((comment.path.as_str(), comment.side, comment.line), ("C:/new:folder/a.rs", DiffSide::Old, 3));
        for bad in ["", "src/a.rs", "src/a.rs:12:text", "src/a.rs:both:12:text", "src/a.rs:new:x:text", "a:new:-1:t"] {
            assert!(parse_comment(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn printed_text_cannot_control_the_terminal() {
        assert_eq!(clean("rm -rf /\r\u{1b}[2Kls"), "rm -rf /\\u{d}\\u{1b}[2Kls");
        assert_eq!(clean("a\u{202e}b"), "a\\u{202e}b");
        let value = serde_json::json!({"a\u{200b}": "\u{202e}\n\u{e0041}é"});
        assert_eq!(clean_json(&value.to_string()), r#"{"a\u200b":"\u202e\n\udb40\udc41é"}"#);
        assert_eq!(serde_json::from_str::<serde_json::Value>(&clean_json(&value.to_string())).unwrap(), value);
        assert_eq!(clean("tab\tand accents: é"), "tab\tand accents: é");
    }
}
