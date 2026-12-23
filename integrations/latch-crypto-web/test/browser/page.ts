// The page of the browser tests. It runs what the test asks for, here or in
// the service worker.

import { handle, type Request } from "./context.ts";

const registration = await navigator.serviceWorker.register("/sw.js", { type: "module", scope: "/" });
await navigator.serviceWorker.ready;

/** Asks the service worker, and waits for its answer. */
function inWorker(request: Request): Promise<unknown> {
  return new Promise((resolve, reject) => {
    const channel = new MessageChannel();
    channel.port1.onmessage = (event: MessageEvent<{ result?: unknown; error?: string }>) => {
      if (event.data.error !== undefined) reject(new Error(event.data.error));
      else resolve(event.data.result);
    };
    registration.active!.postMessage(request, [channel.port2]);
  });
}

(globalThis as unknown as { latchTest: unknown }).latchTest = { inPage: handle, inWorker };
