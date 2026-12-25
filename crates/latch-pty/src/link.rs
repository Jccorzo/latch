//! Talking to the daemon, on threads of their own.

use std::path::PathBuf;
use std::sync::mpsc::{sync_channel, SyncSender};
use std::sync::Arc;
use std::time::Duration;

use latch_adapters::hooklog::HookLog;
use latch_proto::event::{AgentInfo, Capabilities, LoopInfo};
use latch_proto::local::{ActionInput, Notice, Operation, Outcome};
use latch_shim::request::{gate_operation, Canceller, Connection, Purpose, PROMPT_ANSWER};
use serde_json::json;

use crate::tap::{News, Tap};
use crate::tracker::Delivery;

/// Most bytes of the screen that go with a notice or a question.
const MAX_EXCERPT: usize = 2000;

/// Name of the tool in a question. The policy engine does not know it and
/// so gives it medium risk, which asks by default.
pub(crate) const TOOL: &str = "terminal_prompt";

struct Report {
    id: Option<u64>,
    notice: Notice,
    capabilities: Capabilities,
}

pub(crate) struct Link {
    socket: PathBuf,
    agent: AgentInfo,
    cwd: Option<String>,
    /// How long a question may stay open.
    wait: Duration,
    /// Questions are asked, and an answer to one can stop the program.
    can_stop: bool,
    tap: Arc<Tap>,
    log: HookLog,
    reports: Option<SyncSender<Report>>,
    question: Option<Canceller>,
}

impl Link {
    pub fn new(
        socket: PathBuf,
        agent: AgentInfo,
        cwd: Option<String>,
        wait: Duration,
        can_stop: bool,
        tap: Arc<Tap>,
        log: HookLog,
    ) -> Link {
        let (sender, receiver) = sync_channel::<Report>(16);
        let (to, who, back, errors) = (socket.clone(), agent.clone(), tap.clone(), log.clone());
        let started = std::thread::Builder::new().name("latch-notices".into()).spawn(move || {
            for report in receiver {
                let delivery = deliver(&to, &who, report.notice, report.capabilities).unwrap_or_else(|e| {
                    errors.info(&format!("a notice was not sent: {e}"));
                    Delivery::NotNow
                });
                if let Some(id) = report.id {
                    back.news(News::Delivered(id, delivery));
                }
            }
        });
        Link {
            socket,
            agent,
            cwd,
            wait,
            can_stop,
            tap,
            log,
            reports: started.is_ok().then_some(sender),
            question: None,
        }
    }

    fn report(&self, id: Option<u64>, notice: Notice, capabilities: Capabilities) {
        let report = Report { id, notice, capabilities };
        let sent = self.reports.as_ref().is_some_and(|reports| reports.try_send(report).is_ok());
        if let (false, Some(id)) = (sent, id) {
            self.tap.news(News::Delivered(id, Delivery::NotNow));
        }
    }

    /// Says that the program waits. The result comes as [`News`].
    pub fn announce(&self, id: u64, excerpt: &str) {
        let message = format!("{} is waiting for you. Its screen ends with:\n{}", self.agent.harness, shown(excerpt));
        self.report(Some(id), Notice::Attention { message }, Capabilities::default());
    }

    /// Says something that is not repeated when it cannot be sent.
    pub fn say(&self, message: &str) {
        let message = format!("{}: {message}", self.agent.harness);
        self.report(None, Notice::Attention { message }, Capabilities::default());
    }

    /// Says that the program repeats itself or hangs. The phone's answer comes
    /// with the next question, so stopping is offered only when there are
    /// questions. A message is not offered: the next prompt may be a yes or
    /// no, which has no place for it.
    pub fn looping(&self, id: Option<u64>, info: LoopInfo) {
        let notice = Notice::LoopDetected { info: LoopInfo { detail: shown(&info.detail), ..info } };
        self.report(id, notice, Capabilities { can_cancel: self.can_stop, ..Capabilities::default() });
    }

    /// Opens a question. The outcome comes as [`News`].
    pub fn ask(&mut self, id: u64, prompt: &str, excerpt: &str, free_text: bool) {
        self.withdraw();
        let action = ActionInput {
            tool: TOOL.into(),
            command: None,
            args: Some(json!({ "program": self.agent.harness, "prompt": prompt, "screen": shown(excerpt) })),
            cwd: self.cwd.clone(),
        };
        let gate = gate_operation(self.agent.clone(), action, Purpose::Decide { can_steer: free_text }, self.wait);
        let opened = Connection::open(&self.socket).and_then(|c| Ok((c.canceller()?, c)));
        let (canceller, mut connection) = match opened {
            Ok(opened) => opened,
            Err(e) => {
                self.log.info(&format!("the daemon could not be asked: {e}"));
                return self.tap.news(News::Answered(id, None));
            }
        };
        let (wait, tap, log) = (self.wait, self.tap.clone(), self.log.clone());
        let started = std::thread::Builder::new().name("latch-question".into()).spawn(move || {
            let outcome = connection.gate(gate, "latch-run", wait);
            if let Err(e) = &outcome {
                log.info(&format!("a question ended without an answer: {e}"));
            }
            tap.news(News::Answered(id, outcome.ok()));
        });
        match started {
            Ok(_) => self.question = Some(canceller),
            Err(_) => self.tap.news(News::Answered(id, None)),
        }
    }

    /// Takes the open question back, if there is one, by closing its
    /// connection. The daemon notices that the caller is gone and tells the
    /// phones. (It sends no withdraw key, so closing is its way to withdraw.)
    pub fn withdraw(&mut self) {
        if let Some(question) = self.question.take() {
            question.cancel();
        }
    }
}

impl Drop for Link {
    fn drop(&mut self) {
        self.withdraw();
    }
}

/// Sends a notice if the user is away. The daemon drops notices when the
/// user is at the workstation, but does not say so; asking first lets the
/// caller try again later.
fn deliver(
    socket: &std::path::Path,
    agent: &AgentInfo,
    notice: Notice,
    capabilities: Capabilities,
) -> std::io::Result<Delivery> {
    let mut connection = Connection::open(socket)?;
    match connection.call(Operation::Status, PROMPT_ANSWER)? {
        Outcome::Status { status } if status.away => {}
        Outcome::Status { .. } => return Ok(Delivery::NotNow),
        other => return Err(std::io::Error::other(format!("unexpected reply to status: {other:?}"))),
    }
    match connection.call(Operation::Notify { agent: agent.clone(), notice, capabilities, run: None }, PROMPT_ANSWER)? {
        Outcome::Ok => Ok(Delivery::Sent),
        other => Err(std::io::Error::other(format!("unexpected reply to notify: {other:?}"))),
    }
}

/// Text from the screen as it may leave this process: without secrets,
/// without drawn rules, and only the end of it when it is long.
fn shown(text: &str) -> String {
    let clean: String = text.chars().filter(|c| *c == '\n' || !c.is_control()).collect();
    let is_rule = |line: &&str| !line.is_empty() && line.chars().all(|c| matches!(c, '\u{2500}'..='\u{257f}'));
    let clean = clean.lines().filter(|line| !is_rule(line)).collect::<Vec<_>>().join("\n");
    let Ok(scrubbed) = latch_scrub::scrub(&clean, &latch_scrub::Options::default()) else {
        return "(the text could not be checked for secrets)".into();
    };
    let text = scrubbed.text;
    let mut start = text.len().saturating_sub(MAX_EXCERPT);
    while !text.is_char_boundary(start) {
        start += 1;
    }
    text[start..].to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_from_the_screen_is_scrubbed_before_it_is_cut() {
        let secret = ["ghp", "_", &"aB3dE5fG7h".repeat(4)[..36]].concat();
        // The cut falls into the secret. Cutting first would leave its end.
        let text = format!("key {secret}{}", "\nline é".repeat(MAX_EXCERPT / 8));
        for text in [text.clone(), text[..MAX_EXCERPT + 20].to_owned()] {
            let out = shown(&text);
            assert!(out.len() <= MAX_EXCERPT);
            assert!(!out.contains(&secret[20..]), "{out}");
        }
        assert_eq!(shown("a\x1b[1mb\n────\n\nc"), "a[1mb\n\nc");
    }
}
