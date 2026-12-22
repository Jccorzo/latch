//! A pretend agentic development environment that embeds Latch.
//!
//! It runs two pretend agents at the same time. Before each step that could
//! do damage it asks in two places at once: here, with a y/n prompt, and on
//! the user's phone, through Latch. Whichever answers first counts, and the
//! other question goes away. Without Latch only the prompt is left, and the
//! program works the same. Nothing is really run.
//!
//! See README.md next to this file.

use std::collections::BTreeMap;
use std::io::BufRead;
use std::sync::mpsc::{channel, Sender};
use std::time::{Duration, Instant};

use latch_embed::{Agent, ApprovalRequest, Canceller, Decision, Embedder, Latch, Notice, RunOutcome, Verdict};

/// What an agent does, one after another.
enum Step {
    /// Harmless: no question.
    Work(&'static str),
    /// Dangerous: a command somebody must allow.
    Command(&'static str),
}

/// What the agent is told about a command.
enum Reply {
    Go,
    Stop(Option<String>),
}

/// Everything the main loop reacts to.
enum Event {
    /// An agent wants to run a command and waits for the reply.
    Asks { agent: usize, command: &'static str, reply: Sender<Reply> },
    /// Latch has finished with question number `question`.
    Latch { question: usize, decision: Decision },
    /// The user typed a line. `None`: the input has ended.
    Typed(Option<String>),
    /// An agent has something to print.
    Says { agent: usize, text: String },
    /// An agent has no steps left.
    Done { agent: usize },
}

/// A question that is open in both places.
struct Question {
    agent: usize,
    command: &'static str,
    reply: Sender<Reply>,
    /// Takes the question off the phone.
    latch: Canceller,
    /// Latch said that it has no answer.
    only_here: bool,
}

fn run_agent(agent: usize, steps: &[Step], events: &Sender<Event>) {
    let say = |text: String| events.send(Event::Says { agent, text }).is_ok();
    for step in steps {
        std::thread::sleep(Duration::from_millis(400));
        match step {
            Step::Work(what) => {
                say(what.to_string());
            }
            Step::Command(command) => {
                let (reply, answer) = channel();
                let _ = events.send(Event::Asks { agent, command, reply });
                // An agent gets no answer only when the program is ending.
                match answer.recv() {
                    Ok(Reply::Go) => say(format!("ran `{command}` (not really)")),
                    Ok(Reply::Stop(None)) => say(format!("skipped `{command}`")),
                    Ok(Reply::Stop(Some(why))) => say(format!("skipped `{command}`, and was told: {why}")),
                    Err(_) => return,
                };
            }
        }
    }
    let _ = events.send(Event::Done { agent });
}

/// Text from the phone could contain terminal control characters.
fn clean(text: &str) -> String {
    text.chars().map(|c| if c.is_control() { ' ' } else { c }).collect()
}

/// Reads `y`, `n`, `2y` or `2 n`: a question number, if there is one, and
/// the answer.
fn parse_answer(line: &str) -> Option<(Option<usize>, bool)> {
    let line = line.trim().to_ascii_lowercase();
    let (rest, yes) = match (line.strip_suffix('y'), line.strip_suffix('n')) {
        (Some(rest), _) => (rest.trim(), true),
        (None, Some(rest)) => (rest.trim(), false),
        (None, None) => return None,
    };
    if rest.is_empty() {
        return Some((None, yes));
    }
    Some((Some(rest.parse().ok()?), yes))
}

fn main() {
    let latch = Latch::new(Embedder::new("two-agents", "0.1.0"));
    match latch.status() {
        Ok(status) if status.asks_phone() => println!("Latch: questions go to your phone too."),
        Ok(status) if !status.is_paired() => println!("Latch runs, but no phone is paired. Questions are asked here."),
        Ok(_) => println!("Latch runs, but would not ask your phone now. Questions are asked here."),
        Err(why) => println!("Latch: {why}. Questions are asked here."),
    }

    let agents = [
        Agent::new(format!("{}-1", std::process::id())).label("builder").repository("web-shop"),
        Agent::new(format!("{}-2", std::process::id())).label("cleaner").repository("web-shop"),
    ];
    let names = ["builder", "cleaner"];
    let scripts = [
        vec![Step::Work("reading package.json"), Step::Command("npm install left-pad"), Step::Work("tests pass")],
        vec![Step::Work("looking for old files"), Step::Command("rm -r build/cache"), Step::Work("nothing else to do")],
    ];

    let (events, inbox) = channel();
    for (agent, steps) in scripts.into_iter().enumerate() {
        let events = events.clone();
        std::thread::spawn(move || run_agent(agent, &steps, &events));
    }
    let typed = events.clone();
    std::thread::spawn(move || {
        for line in std::io::stdin().lock().lines().map_while(Result::ok) {
            if typed.send(Event::Typed(Some(line))).is_err() {
                return;
            }
        }
        let _ = typed.send(Event::Typed(None));
    });

    let started = Instant::now();
    let mut open: BTreeMap<usize, Question> = BTreeMap::new();
    let mut next = 1;
    let mut running = names.len();
    let mut can_type = true;
    while running > 0 {
        match inbox.recv().expect("this thread holds a sender too") {
            Event::Says { agent, text } => println!("[{}] {}", names[agent], clean(&text)),
            Event::Asks { agent, command, reply } => {
                let question = next;
                next += 1;
                let request = ApprovalRequest::new(&agents[agent], "bash").command(command);
                let handle = latch.request_approval(request);
                open.insert(question, Question { agent, command, reply, latch: handle.canceller(), only_here: false });
                let events = events.clone();
                std::thread::spawn(move || events.send(Event::Latch { question, decision: handle.wait() }));
                println!(
                    "({question}) [{}] wants to run `{command}`. Allow? Type {question}y or {question}n.",
                    names[agent]
                );
            }
            Event::Latch { question, decision } => {
                // A question that is not open any more was answered here.
                let Some(waiting) = open.get_mut(&question) else { continue };
                if let Some(answered) = answer_from_latch(&decision) {
                    println!("({question}) answered by Latch ({:?})", decision.source);
                    let _ = waiting.reply.send(answered);
                    open.remove(&question);
                } else {
                    // No opinion: the prompt above stays as it is.
                    println!("({question}) Latch has no answer ({:?}); yours is needed.", decision.source);
                    waiting.only_here = true;
                }
            }
            Event::Typed(None) => can_type = false,
            Event::Typed(Some(line)) => {
                let Some((number, yes)) = parse_answer(&line) else {
                    println!("Type a question's number and y or n, such as 1y.");
                    continue;
                };
                let number = number.or_else(|| open.keys().next().copied());
                let Some((number, question)) = number.and_then(|n| open.remove(&n).map(|q| (n, q))) else {
                    println!("There is no such question.");
                    continue;
                };
                // The phone may have answered a moment ago. `cancel` knows
                // which came first, and only one answer may count.
                let first = question.latch.cancel().as_ref().and_then(answer_from_latch);
                let by = if first.is_some() { "by Latch, just before you" } else { "here" };
                println!("({number}) `{}` for {}: answered {by}", question.command, names[question.agent]);
                let _ = question.reply.send(first.unwrap_or(if yes { Reply::Go } else { Reply::Stop(None) }));
            }
            Event::Done { agent } => {
                running -= 1;
                println!("[{}] finished", names[agent]);
            }
        }
        if !can_type {
            // Nobody can answer here any more. No answer is not a yes.
            open.retain(|_, question| {
                if question.only_here {
                    let _ = question.reply.send(Reply::Stop(Some("nobody could answer".into())));
                }
                !question.only_here
            });
        }
    }

    let summary = Notice::Finished {
        outcome: RunOutcome::Completed,
        message: Some("Both agents are done.".into()),
        duration: Some(started.elapsed()),
    };
    match latch.notify(&agents[0], summary) {
        Ok(()) => println!("Told Latch that both agents are done."),
        Err(why) => println!("Latch was not told: {why}."),
    }
}

/// The reply a decision stands for. `None` for no opinion.
fn answer_from_latch(decision: &Decision) -> Option<Reply> {
    match &decision.verdict {
        Verdict::Allow => Some(Reply::Go),
        Verdict::Deny { message } => Some(Reply::Stop(message.clone())),
        _ => None,
    }
}
