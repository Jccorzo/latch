//! Running a program: the threads, signals and the end.
//!
//! Threads:
//!
//! - *output* copies from the program to the user, and then to the [`Tap`].
//! - *input* copies from the user to the program, and counts typing.
//! - *watcher* follows the screen and decides. It is the only one that uses
//!   the [`Link`] to the daemon, which has threads of its own.
//! - *waiter* waits for the program to stop or end.
//! - *signals* turns signals to this process into events.
//! - The caller's thread handles events until the program has ended.
//!
//! The first two never wait for any of the others.

use std::ffi::OsString;
use std::io;
use std::os::fd::{AsFd, OwnedFd};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::SeqCst};
use std::sync::mpsc::{channel, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use latch_adapters::hooklog::HookLog;
use latch_proto::event::AgentInfo;
use latch_proto::local::Verdict;
use rustix::process::{Pid, Signal, WaitId, WaitIdOptions, WaitIdStatus};
use rustix::termios::{OptionalActions, Termios, Winsize};

use crate::control::{Control, Controller};
use crate::link::Link;
use crate::repeat::RepeatDetector;
use crate::screen::Model;
use crate::tap::{News, Tap};
use crate::tracker::{Action, Answer, Delivery, Timing, Tracker, Typed, Verified};
use crate::{keys, pty, Ended, ExitKind, RunOptions, Terminal};

/// How long the output may be silent after the program has ended before the
/// rest is taken to be from programs it left behind.
const DRAIN_QUIET: Duration = Duration::from_millis(50);
/// Most output that is still passed on after the program has ended.
const DRAIN_BYTES: u64 = 4 * 1024 * 1024;
/// How long a suspend waits for output already written to reach the user.
const SETTLE_OUTPUT: Duration = Duration::from_millis(250);
/// Pause between a message and Enter.
const BEFORE_ENTER: Duration = Duration::from_millis(150);

#[derive(Debug)]
pub(crate) enum Event {
    /// The program was stopped, as by Ctrl-Z.
    Stopped,
    Ended(ExitKind),
    Signal(i32),
    Control(Control),
}

/// The program that runs. Signals go through here, so that none is ever sent
/// after the process is gone and its number may belong to another one.
struct Child {
    pid: Pid,
    /// It leads a process group of its own.
    own_group: bool,
    alive: Mutex<bool>,
}

impl Child {
    fn signal(&self, signal: Signal) {
        let alive = self.alive.lock().unwrap_or_else(|e| e.into_inner());
        if *alive {
            let _ = if self.own_group {
                rustix::process::kill_process_group(self.pid, signal)
            } else {
                rustix::process::kill_process(self.pid, signal)
            };
        }
    }

    /// Waits for the program and reports to `events`. Reaps it at the end,
    /// so no zombie is left.
    fn watch(&self, events: &Sender<Event>) {
        loop {
            // Look without reaping first: reaping happens under the lock.
            let options = WaitIdOptions::EXITED | WaitIdOptions::STOPPED | WaitIdOptions::NOWAIT;
            match rustix::process::waitid(WaitId::Pid(self.pid), options) {
                Ok(Some(status)) if status.stopped() => {
                    let options = WaitIdOptions::STOPPED | WaitIdOptions::NOHANG;
                    let _ = rustix::process::waitid(WaitId::Pid(self.pid), options);
                    let _ = events.send(Event::Stopped);
                }
                Err(rustix::io::Errno::INTR) | Ok(None) => {}
                Ok(Some(_)) | Err(_) => {
                    let mut alive = self.alive.lock().unwrap_or_else(|e| e.into_inner());
                    let ended = loop {
                        match rustix::process::waitid(WaitId::Pid(self.pid), WaitIdOptions::EXITED) {
                            Err(rustix::io::Errno::INTR) => {}
                            other => break other,
                        }
                    };
                    *alive = false;
                    let _ = events.send(Event::Ended(exit_kind(ended.ok().flatten())));
                    return;
                }
            }
        }
    }
}

fn exit_kind(status: Option<WaitIdStatus>) -> ExitKind {
    let Some(status) = status else { return ExitKind::Code(1) };
    match (status.exit_status(), status.terminating_signal()) {
        (Some(code), _) => ExitKind::Code(code),
        (_, Some(signal)) => ExitKind::Signal(signal),
        _ => ExitKind::Code(1),
    }
}

/// How the user's terminal was, and puts it back.
struct RawMode {
    terminal: OwnedFd,
    before: Termios,
}

impl RawMode {
    fn new(terminal: OwnedFd) -> io::Result<RawMode> {
        let before = rustix::termios::tcgetattr(&terminal)?;
        let mode = RawMode { terminal, before };
        mode.enter();
        Ok(mode)
    }

    fn enter(&self) {
        let mut raw = self.before.clone();
        raw.make_raw();
        self.set(&raw);
    }

    fn leave(&self) {
        self.set(&self.before);
    }

    fn set(&self, mode: &Termios) {
        while rustix::termios::tcsetattr(&self.terminal, OptionalActions::Now, mode) == Err(rustix::io::Errno::INTR) {}
    }
}

impl Drop for RawMode {
    fn drop(&mut self) {
        self.leave();
    }
}

/// The program's side of the terminal, and what is known about the keyboard.
struct Wire {
    program: OwnedFd,
    /// Held while something is written to the program.
    writing: Mutex<()>,
    typed: AtomicU64,
    enters: AtomicU64,
    /// Bytes read from the program so far.
    output: AtomicU64,
    /// Bytes of those that have been passed on to the user.
    delivered: AtomicU64,
    /// The program was paused from outside.
    paused: AtomicBool,
    tap: Arc<Tap>,
}

impl Wire {
    fn typed(&self) -> Typed {
        Typed { count: self.typed.load(SeqCst), enters: self.enters.load(SeqCst) }
    }

    /// Program to user, until the terminal is closed or `ended` has
    /// something to read. The second is needed because a program that was
    /// left in the background can keep the terminal open.
    fn copy_output(&self, user: &OwnedFd, ended: &OwnedFd) {
        let mut buffer = vec![0; 64 * 1024];
        let mut limit = None;
        let mut user_there = true;
        loop {
            if let Some(limit) = limit {
                let more = pty::wait_readable([self.program.as_fd()], Some(DRAIN_QUIET));
                if self.output.load(SeqCst) > limit || !matches!(more, Ok([true])) {
                    return;
                }
            } else {
                match pty::wait_readable([self.program.as_fd(), ended.as_fd()], None) {
                    Ok([_, true]) => {
                        limit = Some(self.output.load(SeqCst) + DRAIN_BYTES);
                        continue;
                    }
                    Ok([true, _]) => {}
                    Ok([false, false]) => continue,
                    Err(_) => return,
                }
            }
            let read = match rustix::io::read(&self.program, &mut buffer) {
                // Linux reports the end with an error, macOS with zero.
                Ok(0) | Err(rustix::io::Errno::IO) => return,
                Ok(read) => read,
                Err(rustix::io::Errno::INTR | rustix::io::Errno::AGAIN) => continue,
                Err(_) => return,
            };
            self.output.fetch_add(read as u64, SeqCst);
            let typed = self.typed();
            // When the user's terminal is gone the program must still not
            // block on output that nobody reads.
            user_there = user_there && pty::write_all(user, &buffer[..read]).is_ok();
            self.delivered.fetch_add(read as u64, SeqCst);
            self.tap.output(&buffer[..read], typed);
        }
    }

    /// Waits, for a short time at most, until everything the program has
    /// written so far is on the user's terminal.
    fn settle_output(&self) {
        let give_up = Instant::now() + SETTLE_OUTPUT;
        while Instant::now() < give_up {
            let waiting = pty::wait_readable([self.program.as_fd()], Some(Duration::ZERO));
            if !matches!(waiting, Ok([true])) && self.delivered.load(SeqCst) == self.output.load(SeqCst) {
                return;
            }
            std::thread::sleep(Duration::from_millis(2));
        }
    }

    /// User to program, until `stop` has something to read.
    fn copy_input(&self, user: &OwnedFd, stop: &OwnedFd) {
        let mut buffer = vec![0; 16 * 1024];
        loop {
            match pty::wait_readable([user.as_fd(), stop.as_fd()], None) {
                Ok([_, true]) | Err(_) => return,
                Ok([false, _]) => continue,
                Ok([true, _]) => {}
            }
            let read = match rustix::io::read(user, &mut buffer) {
                Ok(0) => return,
                Ok(read) => read,
                Err(rustix::io::Errno::INTR | rustix::io::Errno::AGAIN) => continue,
                Err(_) => return,
            };
            let input = &buffer[..read];
            if keys::is_typing(input) {
                // Counted before it is passed on: an answer that is about to
                // be typed must see it.
                self.enters.fetch_add(u64::from(keys::has_enter(input)), SeqCst);
                self.typed.fetch_add(1, SeqCst);
                self.tap.active();
            }
            let _writing = self.writing.lock().unwrap_or_else(|e| e.into_inner());
            if pty::write_all(&self.program, input).is_err() {
                return;
            }
        }
    }

    /// Types an answer if nothing has happened since `typed` and `seen`
    /// bytes of output. A small gap is left: the program can print between
    /// the last check and the write. Nothing can close it, because a
    /// terminal has no way to answer one particular question.
    fn type_answer(&self, answer: &Answer, typed: Typed, seen: u64) -> bool {
        // When the user's keys are being passed on this moment, they win.
        let Ok(writing) = self.writing.try_lock() else { return false };
        let unchanged = || {
            self.typed() == typed
                && self.output.load(SeqCst) == seen
                && !self.paused.load(SeqCst)
                && matches!(pty::wait_readable([self.program.as_fd()], Some(Duration::ZERO)), Ok([false]))
        };
        if !pty::is_writable(self.program.as_fd()) || !unchanged() {
            return false;
        }
        if !matches!(rustix::io::write(&self.program, &answer.keys), Ok(n) if n == answer.keys.len()) {
            return false;
        }
        // Counted like the user's own Enter: what comes next is a new prompt.
        self.enters.fetch_add(1, SeqCst);
        drop(writing);
        let Some(then) = &answer.then else { return true };
        std::thread::sleep(BEFORE_ENTER);
        let Ok(_writing) = self.writing.try_lock() else { return false };
        // The program has shown the message by now, so output may differ.
        self.typed().count == typed.count && matches!(rustix::io::write(&self.program, then), Ok(n) if n == then.len())
    }
}

/// Everything the watcher thread needs.
struct Watcher {
    wire: Arc<Wire>,
    model: Model,
    tracker: Tracker,
    link: Link,
    controller: Controller,
    repeats: RepeatDetector,
    log: HookLog,
    /// Bytes of output that the model has seen.
    seen: u64,
    /// Output was dropped, so the model may be wrong and nothing is typed.
    lost: bool,
}

impl Watcher {
    fn run(&mut self) {
        loop {
            let batch = self.wire.tap.take(self.tracker.next_tick());
            if batch.closed {
                return;
            }
            let now = Instant::now();
            if batch.active {
                self.tracker.activity(now);
            }
            if batch.lost && !self.lost {
                self.lost = true;
                self.log.warn("the program printed faster than it could be followed; no answer will be typed any more");
            }
            if let Some((rows, columns)) = batch.resized {
                self.model.resize(rows, columns);
                self.look(self.wire.typed(), now);
            }
            for chunk in batch.chunks {
                self.model.feed(&chunk.bytes);
                self.seen += chunk.bytes.len() as u64;
                self.tracker.activity(now);
                self.follow_lines(chunk.bytes.len());
                self.look(chunk.typed, now);
            }
            for news in batch.news {
                match news {
                    News::Delivered(id, delivery) => self.tracker.delivered(id, delivery, now),
                    News::Answered(id, outcome) => {
                        // Read once: the check before typing must be about
                        // the same moment as this one.
                        let typed = self.wire.typed();
                        let stop = outcome.as_ref().is_some_and(|o| o.stop_run && o.verdict == Verdict::Deny);
                        let verified = self.tracker.answered(id, outcome, typed, now);
                        if stop {
                            // Also when the screen has changed since: it is
                            // about the run, not about this question.
                            self.log.info("the user stopped the run");
                            self.controller.request(Control::Stop);
                            continue;
                        }
                        match verified {
                            Verified::Type(answer) => {
                                let done = !self.lost && self.wire.type_answer(&answer, typed, self.seen);
                                self.log.info(if done { "an answer was typed" } else { "an answer was not typed" });
                                if !done {
                                    self.link.say(TOO_LATE);
                                }
                            }
                            Verified::TooLate => self.link.say(TOO_LATE),
                            Verified::Nothing => {}
                        }
                    }
                }
            }
            let actions = self.tracker.tick(self.wire.typed(), now);
            self.act(actions);
        }
    }

    fn look(&mut self, typed: Typed, now: Instant) {
        let actions = self.tracker.screen(self.model.snapshot(), typed, now);
        self.act(actions);
    }

    fn follow_lines(&mut self, amount: usize) {
        let lines = self.model.take_scrolled();
        // A flood is not worth the time, and is not how a failing command
        // looks.
        if amount < 256 * 1024 {
            for info in lines.iter().filter_map(|line| self.repeats.line(line)) {
                self.link.looping(None, info);
            }
        }
    }

    fn act(&mut self, actions: Vec<Action>) {
        for action in actions {
            match action {
                Action::Announce { id, prompt, excerpt } => {
                    self.log.info(&format!("the program waits: {prompt}"));
                    self.link.announce(id, &excerpt);
                }
                Action::Ask { id, prompt, excerpt, free_text } => {
                    self.log.info(&format!("the program asks: {prompt}"));
                    self.link.ask(id, &prompt, &excerpt, free_text);
                }
                Action::Withdraw => self.link.withdraw(),
                Action::Hang { id, .. } if self.wire.paused.load(SeqCst) => {
                    self.tracker.delivered(id, Delivery::NotNow, Instant::now());
                }
                Action::Hang { id, info } => self.link.looping(Some(id), info),
            }
        }
    }
}

const TOO_LATE: &str = "your answer was not typed, because the terminal had changed or was in use. Open the terminal.";

pub(crate) fn run(command: &[OsString], options: RunOptions) -> io::Result<Ended> {
    let started = Instant::now();
    let Some((program, arguments)) = command.split_first() else {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "no command to run"));
    };
    let session = options.session_for(program);
    let mut child = Command::new(program);
    child.args(arguments).envs(session.variables());
    if let Some(cwd) = &options.cwd {
        child.current_dir(cwd);
    }
    if let Some(path) = options.search_path() {
        child.env("PATH", path);
    }

    let (own_signals, terminal) = match options.terminal {
        Terminal::Standard => {
            let (input, output) = (rustix::stdio::stdin(), rustix::stdio::stdout());
            if !rustix::termios::isatty(input) || !rustix::termios::isatty(output) {
                return run_without_terminal(child, options.controller, options.stop_delay, started);
            }
            (true, (input.try_clone_to_owned()?, output.try_clone_to_owned()?))
        }
        Terminal::Given { input, output } => (false, (input, output)),
    };
    let (input, output) = terminal;
    let (events, incoming) = channel();
    // Before anything is read from the terminal, so that no change is missed.
    let signals = if own_signals {
        use signal_hook::consts::*;
        Some(signals(&[SIGWINCH, SIGTERM, SIGHUP, SIGINT, SIGQUIT, SIGTSTP, SIGCONT], &events)?)
    } else {
        None
    };
    let window = rustix::termios::tcgetwinsize(&output).ok();
    let (ours, theirs) = pty::open()?;
    // Closing the second end wakes the threads that watch the first.
    let (ended, end) = pipe()?;
    let ended_too = ended.try_clone()?;
    let raw = RawMode::new(input.try_clone()?)?;
    // The program finds the settings and size of the user's terminal.
    let _ = rustix::termios::tcsetattr(&theirs, OptionalActions::Now, &raw.before);
    if let Some(window) = window {
        let _ = rustix::termios::tcsetwinsize(&ours, window);
    }
    let keep_stderr = own_signals && !rustix::termios::isatty(rustix::stdio::stderr());
    let pid = pty::spawn(child, theirs, keep_stderr)?;

    let child = Arc::new(Child { pid, own_group: true, alive: Mutex::new(true) });
    let tap = Arc::new(Tap::default());
    let wire = Arc::new(Wire {
        program: ours,
        writing: Mutex::new(()),
        typed: AtomicU64::new(0),
        enters: AtomicU64::new(0),
        output: AtomicU64::new(0),
        delivered: AtomicU64::new(0),
        paused: AtomicBool::new(false),
        tap: tap.clone(),
    });
    let cwd = options.cwd.clone().or_else(|| std::env::current_dir().ok());
    let repo = cwd.as_deref().map(latch_adapters::repo::repo_info).unwrap_or_default();
    let agent = AgentInfo {
        adapter: "A6".into(),
        harness: session.harness.clone(),
        version: None,
        session_id: session.session_id.clone(),
        worktree: repo.worktree_label(),
        repo_name: repo.repo_name,
        launched_by: None,
        bypass_mode: false,
        agent_id: None,
        agent_type: None,
    };
    let timing = Timing { quiet: options.quiet, hang_after: options.hang_after, recheck: options.recheck };
    let log = options.log.clone();
    let cwd = cwd.map(|cwd| cwd.to_string_lossy().into_owned());
    let (rows, columns) = window.map_or((0, 0), |w| (w.ws_row, w.ws_col));
    let mut watcher = Watcher {
        wire: wire.clone(),
        model: Model::new(rows, columns),
        tracker: Tracker::new(options.patterns, &session.harness, timing, options.type_answers, Instant::now()),
        link: Link::new(
            options.socket,
            agent,
            cwd,
            options.answer_wait,
            options.type_answers,
            tap.clone(),
            log.clone(),
        ),
        controller: options.controller.clone(),
        repeats: RepeatDetector::new(options.repeat_limit),
        log: log.clone(),
        seen: 0,
        lost: false,
    };

    // The watcher is the part that may go wrong without the user noticing
    // anything: a panic in it ends only the watching.
    let watching = tap.clone();
    thread("latch-watcher", move || {
        if catch_unwind(AssertUnwindSafe(|| watcher.run())).is_err() {
            log.error("following the screen failed; the program goes on without it");
        }
        watching.close();
    })?;
    let copying = {
        let wire = wire.clone();
        thread("latch-output", move || wire.copy_output(&output, &ended))?
    };
    {
        let wire = wire.clone();
        thread("latch-input", move || wire.copy_input(&input, &ended_too))?;
    }
    wait_for(&child, &events)?;
    options.controller.connect(events);

    let mut runner =
        Runner { child, stop_delay: options.stop_delay, stopping: None, terminal: Some((raw, wire.clone())) };
    let kind = runner.handle(&incoming, own_signals);

    drop(end);
    let _ = copying.join();
    tap.close();
    options.controller.disconnect();
    if let Some(signals) = signals {
        signals.close();
    }
    drop(runner);
    Ok(Ended { kind, duration: started.elapsed() })
}

/// Without a terminal there is nothing to watch and nobody to type for. The
/// program gets the standard streams themselves, not copies, so nothing is
/// added in between.
fn run_without_terminal(
    mut command: Command,
    controller: Controller,
    stop_delay: Duration,
    started: Instant,
) -> io::Result<Ended> {
    let (events, incoming) = channel();
    let signals = {
        use signal_hook::consts::*;
        signals(&[SIGTERM, SIGHUP, SIGINT, SIGQUIT], &events)?
    };
    let child = command.spawn()?;
    let child = Arc::new(Child { pid: pty::pid_of(&child)?, own_group: false, alive: Mutex::new(true) });
    wait_for(&child, &events)?;
    controller.connect(events);
    let kind = Runner { child, stop_delay, stopping: None, terminal: None }.handle(&incoming, true);
    controller.disconnect();
    signals.close();
    Ok(Ended { kind, duration: started.elapsed() })
}

fn pipe() -> io::Result<(OwnedFd, OwnedFd)> {
    let (reader, writer) = rustix::pipe::pipe()?;
    rustix::io::fcntl_setfd(&reader, rustix::io::FdFlags::CLOEXEC)?;
    rustix::io::fcntl_setfd(&writer, rustix::io::FdFlags::CLOEXEC)?;
    Ok((reader, writer))
}

fn thread(name: &str, work: impl FnOnce() + Send + 'static) -> io::Result<std::thread::JoinHandle<()>> {
    std::thread::Builder::new().name(name.into()).spawn(work)
}

fn wait_for(child: &Arc<Child>, events: &Sender<Event>) -> io::Result<()> {
    let (child, events) = (child.clone(), events.clone());
    thread("latch-waiter", move || child.watch(&events)).map(drop)
}

fn signals(wanted: &[i32], events: &Sender<Event>) -> io::Result<signal_hook::iterator::Handle> {
    let mut signals = signal_hook::iterator::Signals::new(wanted)?;
    let handle = signals.handle();
    let events = events.clone();
    thread("latch-signals", move || {
        for signal in signals.forever() {
            if events.send(Event::Signal(signal)).is_err() {
                return;
            }
        }
    })?;
    Ok(handle)
}

/// Handles events until the program has ended.
struct Runner {
    child: Arc<Child>,
    stop_delay: Duration,
    /// The next, stronger signal and when to send it.
    stopping: Option<(Signal, Instant)>,
    terminal: Option<(RawMode, Arc<Wire>)>,
}

impl Runner {
    fn handle(&mut self, events: &Receiver<Event>, own_signals: bool) -> ExitKind {
        let mut paused = false;
        loop {
            let event = match self.stopping {
                Some((_, at)) => events.recv_timeout(at.saturating_duration_since(Instant::now())),
                None => events.recv().map_err(|_| RecvTimeoutError::Disconnected),
            };
            match event {
                Ok(Event::Ended(kind)) => return kind,
                Ok(Event::Stopped) => {
                    if self.terminal.is_some() && own_signals && !paused {
                        self.suspend();
                    }
                }
                Ok(Event::Signal(signal)) => self.forward(signal, paused),
                Ok(Event::Control(Control::Pause)) => {
                    paused = true;
                    self.set_paused(true);
                    self.child.signal(Signal::STOP);
                }
                Ok(Event::Control(Control::Resume)) => {
                    paused = false;
                    self.set_paused(false);
                    self.child.signal(Signal::CONT);
                    if let Some((_, wire)) = &self.terminal {
                        wire.tap.active();
                    }
                }
                Ok(Event::Control(Control::Stop)) => {
                    if self.stopping.is_none() {
                        self.send_stop(Signal::INT);
                    }
                }
                Err(RecvTimeoutError::Timeout) => {
                    if let Some((signal, _)) = self.stopping {
                        self.send_stop(signal);
                    }
                }
                // The waiter always reports the end before it goes away.
                Err(RecvTimeoutError::Disconnected) => return ExitKind::Code(1),
            }
        }
    }

    fn set_paused(&self, paused: bool) {
        if let Some((_, wire)) = &self.terminal {
            wire.paused.store(paused, SeqCst);
        }
    }

    /// Interrupt, then terminate, then kill, with time in between to end
    /// properly. A stopped program must run to receive the first two.
    fn send_stop(&mut self, signal: Signal) {
        self.child.signal(signal);
        self.child.signal(Signal::CONT);
        let next = if signal == Signal::INT { Signal::TERM } else { Signal::KILL };
        self.stopping = Some((next, Instant::now() + self.stop_delay));
    }

    fn forward(&mut self, signal: i32, paused: bool) {
        use signal_hook::consts::*;
        match (signal, &self.terminal) {
            (SIGWINCH, Some((raw, wire))) => resize(raw, wire),
            // Somebody stopped this process. The program goes first; its
            // stopping then suspends this process.
            (SIGTSTP, Some(_)) => self.child.signal(Signal::STOP),
            (SIGCONT, Some((raw, wire))) => {
                // A shell may have changed the terminal meanwhile.
                raw.enter();
                resize(raw, wire);
                if !paused {
                    self.child.signal(Signal::CONT);
                }
            }
            (SIGTERM, _) => self.child.signal(Signal::TERM),
            (SIGHUP, _) => {
                self.child.signal(Signal::HUP);
                self.child.signal(Signal::CONT);
            }
            // Without a terminal of its own the program is in the same
            // process group, so Ctrl-C has already reached it. Only a signal
            // sent to this process alone has to be passed on.
            (SIGINT | SIGQUIT, None) if in_foreground() => {}
            (SIGINT, _) => self.child.signal(Signal::INT),
            (SIGQUIT, _) => self.child.signal(Signal::QUIT),
            _ => {}
        }
    }

    /// The program has stopped itself: give the terminal back and stop too,
    /// so that the user's shell gets control. Returns when resumed.
    fn suspend(&mut self) {
        let Some((raw, wire)) = &self.terminal else { return };
        // Without a shell above, nobody could ever resume us.
        let shell_above = rustix::process::getppid()
            .and_then(|parent| rustix::process::getsid(Some(parent)).ok())
            .is_some_and(|session| rustix::process::getsid(None) == Ok(session));
        if shell_above {
            // What the program wrote before it stopped belongs on the screen
            // before the shell's prompt, and while the terminal is still in
            // the mode it was written for.
            wire.settle_output();
            raw.leave();
            let _ = rustix::process::kill_current_process_group(Signal::STOP);
            // Stopping is not immediate. The rest must wait for the
            // resumption, whose signal arrives as an event and does the same
            // again, which is harmless.
            std::thread::sleep(Duration::from_millis(20));
            raw.enter();
            resize(raw, wire);
        }
        self.child.signal(Signal::CONT);
        wire.tap.active();
    }
}

fn resize(raw: &RawMode, wire: &Wire) {
    if let Ok(Winsize { ws_row, ws_col, ws_xpixel, ws_ypixel }) = rustix::termios::tcgetwinsize(&raw.terminal) {
        let window = Winsize { ws_row, ws_col, ws_xpixel, ws_ypixel };
        // The kernel tells the program with a signal of its own.
        let _ = rustix::termios::tcsetwinsize(&wire.program, window);
        wire.tap.resized(ws_row, ws_col);
    }
}

/// Whether this process group is the one its terminal sends Ctrl-C to.
fn in_foreground() -> bool {
    std::fs::File::open("/dev/tty")
        .ok()
        .and_then(|tty| rustix::termios::tcgetpgrp(&tty).ok())
        .is_some_and(|group| group == rustix::process::getpgrp())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The program's side of the terminal in raw mode, and the wire to it.
    fn wire() -> (Wire, OwnedFd) {
        let (ours, theirs) = pty::open().unwrap();
        let mut settings = rustix::termios::tcgetattr(&theirs).unwrap();
        settings.make_raw();
        rustix::termios::tcsetattr(&theirs, OptionalActions::Now, &settings).unwrap();
        let wire = Wire {
            program: ours,
            writing: Mutex::new(()),
            typed: AtomicU64::new(4),
            enters: AtomicU64::new(2),
            output: AtomicU64::new(100),
            delivered: AtomicU64::new(100),
            paused: AtomicBool::new(false),
            tap: Arc::default(),
        };
        (wire, theirs)
    }

    fn received(program: &OwnedFd) -> Vec<u8> {
        let mut buffer = [0; 100];
        match pty::wait_readable([program.as_fd()], Some(Duration::from_millis(100))) {
            Ok([true]) => {
                let read = rustix::io::read(program, &mut buffer).unwrap();
                buffer[..read].to_vec()
            }
            _ => Vec::new(),
        }
    }

    #[test]
    fn an_answer_is_typed_only_when_nothing_has_happened() {
        let answer = Answer { keys: b"y\r".to_vec(), then: None };
        let typed = Typed { count: 4, enters: 2 };

        let (wire, program) = wire();
        assert!(!wire.type_answer(&answer, Typed { count: 3, ..typed }, 100), "the user typed");
        assert!(!wire.type_answer(&answer, typed, 99), "output that was not looked at");
        wire.paused.store(true, SeqCst);
        assert!(!wire.type_answer(&answer, typed, 100), "a paused program");
        wire.paused.store(false, SeqCst);
        {
            let _user = wire.writing.lock().unwrap();
            assert!(!wire.type_answer(&answer, typed, 100), "the user's keys are on their way");
        }
        pty::write_all(&program, b"new question?").unwrap();
        while !matches!(pty::wait_readable([wire.program.as_fd()], None), Ok([true])) {}
        assert!(!wire.type_answer(&answer, typed, 100), "output that was not read");
        rustix::io::read(&wire.program, &mut [0; 100]).unwrap();
        assert_eq!(received(&program), b"");

        assert!(wire.type_answer(&answer, typed, 100));
        assert_eq!(received(&program), b"y\r");
        assert_eq!(wire.typed(), Typed { count: 4, enters: 3 });
    }

    #[test]
    fn enter_is_not_sent_when_the_user_starts_typing_after_a_message() {
        let answer = Answer { keys: b"hello".to_vec(), then: Some(b"\r".to_vec()) };
        let typed = Typed { count: 4, enters: 2 };
        let (wire, program) = wire();
        std::thread::scope(|scope| {
            let typing = scope.spawn(|| wire.type_answer(&answer, typed, 100));
            assert_eq!(received(&program), b"hello");
            wire.typed.fetch_add(1, SeqCst);
            assert!(!typing.join().unwrap());
        });
        assert_eq!(received(&program), b"");
    }
}
