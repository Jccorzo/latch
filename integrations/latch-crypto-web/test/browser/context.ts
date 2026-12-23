// What the page and the service worker both do for the tests: run a step,
// and say what kind of context they are.

import * as latch from "@latch/crypto-web";
import { runStep, type Control, type StepName } from "../e2e/scenario.ts";
import { createKeys, WebPhone } from "../e2e/web-phone.ts";
import { IdbStore, savePhone } from "./idb-store.ts";
import { shareSession } from "./shared.ts";

/** The workstation's side, through the test's server. */
export const control: Control = async (message) => {
  const response = await fetch("/control", { method: "POST", body: JSON.stringify(message) });
  const answer = (await response.json()) as { ok?: Record<string, unknown>; error?: string };
  if (answer.ok === undefined) throw new Error(`${String(message.op)}: ${answer.error}`);
  return answer.ok;
};

export type Request =
  | { do: "step"; name: StepName }
  | { do: "describe" }
  | { do: "pairShared"; name: string }
  | { do: "share"; name: string; commands: string[]; approve: string };

/** Pairs a phone whose keys and state are in IndexedDB, for both contexts. */
async function pairShared(name: string): Promise<{ deviceId: string }> {
  await latch.init();
  const phone = new WebPhone(await createKeys(), new IdbStore(name));
  const started = await control({ op: "pairStart" });
  const shown = control({ op: "pairWait", slotId: started.slotId });
  const code = await phone.pair(String(started.appUrl), "Web phone (shared)");
  if (code !== String((await shown).code)) throw new Error("the codes differ");
  await control({ op: "pairConfirm", slotId: started.slotId, accept: true });
  await phone.waitFor("paired");
  await savePhone(name, { keys: phone.keys, pairing: phone.pairing });
  return { deviceId: phone.pairing.deviceId };
}

export async function handle(request: Request): Promise<unknown> {
  switch (request.do) {
    case "step":
      return runStep(request.name, { control });
    case "describe": {
      await latch.init();
      const scope = globalThis as { constructor: { name: string } };
      return {
        scope: scope.constructor.name,
        hasWindow: typeof (globalThis as { window?: unknown }).window !== "undefined",
        hasDocument: typeof (globalThis as { document?: unknown }).document !== "undefined",
        secureContext: globalThis.isSecureContext,
        hasLocks: typeof navigator.locks?.request === "function",
        userAgent: navigator.userAgent,
        versions: latch.versions(),
        ready: latch.isReady(),
      };
    }
    case "pairShared":
      return pairShared(request.name);
    case "share":
      return shareSession(request.name, request.commands, request.approve);
  }
}
