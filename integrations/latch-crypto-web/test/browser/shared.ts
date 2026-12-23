// One pairing held by a page and a service worker at once.
//
// Both load the same keys and the same state from IndexedDB, both ask the
// relay for the queue, and both try to open every envelope. The lock of
// `IdbStore` makes each envelope open once, in one of the two, and the
// session stays one session: the daemon takes a decision from each.

import * as latch from "@latch/crypto-web";
import { WebPhone, type Store } from "../e2e/web-phone.ts";
import { IdbStore, loadPhone } from "./idb-store.ts";

const sleep = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms));

export interface SharedReport {
  /** The events this context opened, by the command each is about. */
  opened: string[];
  /** Envelopes the other context had opened first. */
  alreadyOpened: number;
  /** Any other error. There must be none. */
  otherErrors: string[];
  /** The command this context approved. */
  approved: string;
  generationAfter: string;
}

/**
 * Loads the phone `name` and polls until all of `commands` have been opened
 * by this context or the other one, then approves `approve`.
 */
export async function shareSession(name: string, commands: string[], approve: string): Promise<SharedReport> {
  await latch.init();
  const stored = await loadPhone(name);
  if (stored === undefined) throw new Error("no such phone in IndexedDB");
  // The keys came out of IndexedDB as keys that still cannot be exported.
  if (stored.keys.decisionKey.extractable || stored.keys.authKey.extractable) {
    throw new Error("a stored key came back extractable");
  }
  const real = new IdbStore(name);
  // Each move of the session takes a little longer here than it would, so
  // that the two contexts are sure to overlap: without the lock, one of
  // them then loads a state the other is about to replace. (Checked by
  // taking the lock out of `IdbStore`: this test then fails.)
  const store: Store = {
    load: () => real.load(),
    update: (work) =>
      real.update(async (state) => {
        const done = await work(state);
        await sleep(15);
        return done;
      }),
  };
  const phone = new WebPhone(stored.keys, store);
  phone.pairing = { ...stored.pairing, lastSeq: 0n };

  const report: SharedReport = { opened: [], alreadyOpened: 0, otherErrors: [], approved: "", generationAfter: "" };
  const events = new Map<string, string>();
  // Every envelope the workstation sent: its "paired" message and one per
  // command. Both contexts go on until the state says all were opened.
  const wanted = BigInt(1 + commands.length);
  const giveUp = Date.now() + 30_000;
  for (;;) {
    for (const one of (await phone.poll()).handled) {
      if ("error" in one) {
        if (one.error === "Replay") report.alreadyOpened += 1;
        else report.otherErrors.push(one.error);
      } else if (one.message.type === "event") {
        const command = commands.find((text) => one.message.type === "event" && one.message.eventJson.includes(text));
        if (command !== undefined) {
          report.opened.push(command);
          events.set(command, one.message.eventJson);
          // What this context opened, the other one needs too: the event
          // is kept where both find it. (An app stores it encrypted, or
          // shows it at once.)
          await kept(name, command, one.message.eventJson);
        }
      }
    }
    if (latch.sessionInfo((await store.load())!).generation >= wanted) break;
    if (Date.now() > giveUp) throw new Error("not every envelope was opened");
    await sleep(20);
  }

  // The decision is sealed under the same lock, from the state stored at
  // that moment, whichever context moved it last.
  let eventJson = events.get(approve);
  for (let round = 0; eventJson === undefined && round < 200; round++) {
    eventJson = await keptEvent(name, approve);
    if (eventJson === undefined) await sleep(20);
  }
  if (eventJson === undefined) throw new Error("the event to approve was not found");
  await phone.decide(eventJson, "approve", { userPresence: "deviceUnlocked" });
  report.approved = approve;
  report.generationAfter = String(latch.sessionInfo((await store.load())!).generation);
  return report;
}

function eventsDatabase(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const open = indexedDB.open("latch-test-events", 1);
    open.onupgradeneeded = () => open.result.createObjectStore("events");
    open.onsuccess = () => resolve(open.result);
    open.onerror = () => reject(open.error);
  });
}

async function kept(name: string, command: string, eventJson: string): Promise<void> {
  const db = await eventsDatabase();
  await new Promise<void>((resolve, reject) => {
    const transaction = db.transaction("events", "readwrite");
    transaction.objectStore("events").put(eventJson, `${name}:${command}`);
    transaction.oncomplete = () => resolve();
    transaction.onerror = () => reject(transaction.error);
  });
  db.close();
}

async function keptEvent(name: string, command: string): Promise<string | undefined> {
  const db = await eventsDatabase();
  const value = await new Promise<string | undefined>((resolve, reject) => {
    const request = db.transaction("events", "readonly").objectStore("events").get(`${name}:${command}`);
    request.onsuccess = () => resolve(request.result as string | undefined);
    request.onerror = () => reject(request.error);
  });
  db.close();
  return value;
}
