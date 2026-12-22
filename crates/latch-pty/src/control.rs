//! Stopping and pausing the program from outside.

use std::sync::{Arc, Mutex};

#[cfg(unix)]
use crate::session::Event;

/// What can be asked of a running program.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Control {
    /// End it: interrupt, then terminate, then kill, with a delay between.
    Stop,
    /// Stop it from running, with all its processes in the same group.
    Pause,
    /// Let it run again.
    Resume,
}

/// Asks a running program to stop or pause. Clones control the same run.
///
/// The wrapper itself asks for [`Control::Stop`] when the user stopped the run
/// on the phone, which the daemon says in the answer to a question. The rest is
/// for the caller. What is asked before the program runs is done once it does.
#[derive(Debug, Clone, Default)]
pub struct Controller {
    state: Arc<Mutex<State>>,
}

#[derive(Debug, Default)]
struct State {
    waiting: Vec<Control>,
    #[cfg(unix)]
    events: Option<std::sync::mpsc::Sender<Event>>,
}

impl Controller {
    /// Asks for `control`. Does not wait for it to happen.
    pub fn request(&self, control: Control) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        #[cfg(unix)]
        if let Some(events) = &state.events {
            let _ = events.send(Event::Control(control));
            return;
        }
        state.waiting.push(control);
    }

    #[cfg(unix)]
    pub(crate) fn connect(&self, events: std::sync::mpsc::Sender<Event>) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        for control in state.waiting.drain(..) {
            let _ = events.send(Event::Control(control));
        }
        state.events = Some(events);
    }

    #[cfg(unix)]
    pub(crate) fn disconnect(&self) {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).events = None;
    }
}
