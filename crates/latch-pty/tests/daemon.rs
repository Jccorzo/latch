//! The whole way: a program in the wrapper, the real daemon, the reference
//! relay and the test phone.

#![cfg(unix)]

mod common;

use std::path::Path;
use std::time::{Duration, Instant};

use common::{Running, User, STEP};
use latch_client::Client;
use latch_daemon::config::{RelayUrl, Settings};
use latch_daemon::Daemon;
use latch_dev_relay::Relay;
use latch_proto::decision::DecisionKind;
use latch_proto::event::{Event, EventType};
use latch_proto::local::{AwayMode, Operation, Outcome};
use latch_testphone::{DecideOptions, Item, TestPhone};

fn pair(socket: &Path, dir: &Path) -> TestPhone {
    let mut client = Client::connect(socket).unwrap();
    let give_up = Instant::now() + STEP;
    while !matches!(client.call(Operation::Status, STEP).unwrap(), Outcome::Status { status } if status.relay_connected)
    {
        assert!(Instant::now() < give_up, "the daemon never reached the relay");
        std::thread::sleep(Duration::from_millis(10));
    }
    let Outcome::PairStarted { slot_id, app_url, .. } =
        client.call(Operation::PairStart { referrer: None }, STEP).unwrap()
    else {
        panic!("pairing did not start")
    };
    let (phone, _) = TestPhone::pair(&app_url, dir, "Test phone").unwrap();
    client.call(Operation::PairWait { slot_id: slot_id.clone() }, STEP).unwrap();
    let done = client.call(Operation::PairConfirm { slot_id, accept: true }, STEP).unwrap();
    assert!(matches!(done, Outcome::PairDone { .. }), "{done:?}");
    assert_eq!(client.call(Operation::Away { mode: AwayMode::On, duration_ms: None }, STEP).unwrap(), Outcome::Ok);
    phone
}

fn wait_for<T>(phone: &mut TestPhone, wanted: impl Fn(Item) -> Option<T>) -> T {
    let give_up = Instant::now() + STEP;
    loop {
        if let Some(found) = phone.poll().unwrap().items.into_iter().find_map(&wanted) {
            return found;
        }
        assert!(Instant::now() < give_up, "the phone never saw what the test waits for");
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn next_event(phone: &mut TestPhone) -> Event {
    wait_for(phone, |item| match item {
        Item::Event(event) => Some(*event),
        _ => None,
    })
}

fn wrapped(user: &User, socket: &Path, answers: bool) -> Running {
    let script = "printf 'Create new file? (Y)es/(N)o [Yes]: '; read x; echo \"first=<$x>\"; \
        printf 'architect> '; read x; echo \"second=<$x>\"";
    user.runs(script, |o| {
        o.harness = Some("aider".into());
        o.socket = socket.to_owned();
        o.type_answers = answers;
        o.quiet = Duration::from_millis(100);
        o.recheck = Duration::from_millis(200);
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn a_prompt_reaches_the_phone_and_its_answer_reaches_the_program() {
    let relay = Relay::spawn(latch_dev_relay::Config::default()).await.unwrap();
    let home = tempfile::tempdir().unwrap();
    let mut settings = Settings::for_home(home.path());
    settings.relay = Some(RelayUrl::parse(&relay.base_url).unwrap());
    let daemon = Daemon::start(settings).await.unwrap();
    let socket = home.path().join("latchd.sock");
    tokio::task::spawn_blocking(move || {
        let phone_dir = tempfile::tempdir().unwrap();
        let mut phone = pair(&socket, phone_dir.path());

        // Approved, and then a message for the agent.
        let user = User::new();
        let running = wrapped(&user, &socket, true);
        let event = next_event(&mut phone);
        assert_eq!(event.event_type, EventType::ApprovalRequest);
        let action = event.action.as_ref().unwrap();
        assert_eq!(action.risk_reasons, ["unknown_tool"]);
        assert!(action.args.as_ref().unwrap().to_value()["screen"].as_str().unwrap().contains("Create new file?"));
        phone.decide(&event, DecisionKind::Approve, DecideOptions::default()).unwrap();
        user.waits_for("first=<y>");
        let event = next_event(&mut phone);
        let steer = DecideOptions { steer_text: Some("write the tests first".into()), ..DecideOptions::default() };
        phone.decide(&event, DecisionKind::Steer, steer).unwrap();
        user.waits_for("second=<write the tests first>");
        running.ends();

        // The user comes back and types: the phone's question goes away.
        let user = User::new();
        let running = wrapped(&user, &socket, true);
        let event = next_event(&mut phone);
        user.types("no\r");
        user.waits_for("first=<no>");
        wait_for(&mut phone, |item| matches!(item, Item::Resolved(id) if id == event.event_id).then_some(()));
        user.types("\r");
        running.ends();

        // Not allowed to type: the phone is only told.
        let user = User::new();
        let running = wrapped(&user, &socket, false);
        let told = loop {
            let event = next_event(&mut phone);
            if event.event_type == EventType::Attention {
                break event;
            }
        };
        assert!(told.attention.unwrap().message.contains("Create new file?"));
        assert!(!user.text().contains("first="));
        user.types("\r\r");
        running.ends();

        // Stopped from the phone: the answer to a loop notice arrives with the
        // next question, and the program does not get to do more.
        let user = User::new();
        let block = "echo '$ make test'; echo 'FAIL parser took 0.31s'; echo 'expected 2, got 3'; echo";
        let script = format!(
            "for i in 1 2 3 4 5 6 7 8 9 10 11 12; do {block}; done; read x; \
             printf 'Create new file? (Y)es/(N)o [Yes]: '; read x; echo \"went on\"; sleep 60"
        );
        let running = user.runs(&script, |o| {
            o.harness = Some("aider".into());
            o.socket = socket.clone();
            o.type_answers = true;
            o.quiet = Duration::from_millis(100);
        });
        let event = loop {
            let event = next_event(&mut phone);
            if event.event_type == EventType::LoopDetected {
                break event;
            }
        };
        assert!(event.capabilities.can_cancel && !event.capabilities.can_steer);
        phone.decide(&event, DecisionKind::Kill, DecideOptions::default()).unwrap();
        // The daemon has the decision once it tells the phone.
        wait_for(&mut phone, |item| matches!(item, Item::Resolved(id) if id == event.event_id).then_some(()));
        user.types("\r");
        assert_eq!(running.ends(), latch_pty::ExitKind::Signal(2));
        assert!(!user.text().contains("went on"));
    })
    .await
    .unwrap();
    daemon.shutdown().await;
    relay.shutdown().await;
}
