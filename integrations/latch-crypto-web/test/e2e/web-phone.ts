// A "web phone": what a web app does to pair with a workstation and answer
// its events.
//
// It uses the package and standard web APIs only: `fetch`, WebCrypto and,
// through `Store`, whatever the app keeps its state in. Nothing here is
// Node's, so the same file runs in Node, in a page and in a service worker.
//
// Both signing keys are made by WebCrypto as keys that cannot be exported.
// This code never holds their private halves: the browser signs.

import * as latch from "@latch/crypto-web";

/**
 * Where the session state is kept. One state per pairing.
 *
 * `update` is the whole critical section of docs/bindings.md: it takes the
 * lock, loads the state that is stored now, runs `work`, and stores the
 * state `work` returns before it gives `work`'s result to anyone. Two
 * contexts that share a store (a page and a service worker) must share the
 * lock as well.
 */
export interface Store {
  /** The stored state. For reading only: a state to move comes from `update`. */
  load(): Promise<Uint8Array | undefined>;
  update<T>(work: (state: Uint8Array | undefined) => Promise<{ state?: Uint8Array; result: T }>): Promise<T>;
}

/** A store in memory, for one context. */
export class MemoryStore implements Store {
  private state: Uint8Array | undefined;
  private last: Promise<unknown> = Promise.resolve();

  async load(): Promise<Uint8Array | undefined> {
    return this.state;
  }

  update<T>(work: (state: Uint8Array | undefined) => Promise<{ state?: Uint8Array; result: T }>): Promise<T> {
    const run = this.last.then(async () => {
      const done = await work(this.state);
      if (done.state !== undefined) this.state = done.state;
      return done.result;
    });
    this.last = run.catch(() => undefined);
    return run;
  }
}

/** The two signing keys, as WebCrypto made them. */
export interface PhoneKeys {
  /** P-256, signs decisions. Not extractable. */
  decisionKey: CryptoKey;
  /** `04 || X || Y`, 65 bytes: WebCrypto's `raw` export. */
  decisionPublicKey: Uint8Array<ArrayBuffer>;
  /** Ed25519, signs requests to the relay. Not extractable. */
  authKey: CryptoKey;
  /** 32 bytes: WebCrypto's `raw` export. */
  authPublicKey: Uint8Array<ArrayBuffer>;
}

/** What the phone knows of its pairing that is not secret. */
export interface Pairing {
  deviceId: string;
  relayUrl: string;
  workstationId: string;
  workstationLabel: string;
  /** The relay's counter of the last envelope handled. */
  lastSeq: bigint;
}

/** An answer of the relay that is not a success. */
export class RelayRefused extends Error {
  readonly status: number;
  readonly refusal: latch.RelayRefusal;

  constructor(status: number, refusal: latch.RelayRefusal) {
    super(`the relay answered ${status}: ${refusal.code}`);
    this.status = status;
    this.refusal = refusal;
  }
}

/** One envelope of the queue, and what became of it. */
export type Handled =
  | { seq: bigint; message: latch.IncomingMessage }
  | { seq: bigint; error: latch.LatchErrorCode; envelope: Uint8Array<ArrayBuffer> };

/** Makes the two signing keys. Neither private key can be exported. */
export async function createKeys(): Promise<PhoneKeys> {
  const decision = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
  const auth = (await crypto.subtle.generateKey({ name: "Ed25519" }, false, ["sign"])) as CryptoKeyPair;
  return {
    decisionKey: decision.privateKey,
    decisionPublicKey: new Uint8Array(await crypto.subtle.exportKey("raw", decision.publicKey)),
    authKey: auth.privateKey,
    authPublicKey: new Uint8Array(await crypto.subtle.exportKey("raw", auth.publicKey)),
  };
}

const sleep = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms));

export class WebPhone {
  readonly keys: PhoneKeys;
  readonly store: Store;
  /** Set by `pair`. */
  pairing!: Pairing;
  /** When the last "session broken" notice went out, if one did. */
  lastNoticeUnixMs: bigint | undefined;
  private readonly fetch: typeof fetch;

  constructor(keys: PhoneKeys, store: Store, fetcher: typeof fetch = (input, options) => fetch(input, options)) {
    this.keys = keys;
    this.store = store;
    this.fetch = fetcher;
  }

  // ------------------------------------------------------------- the relay

  /** Sends a request. Redirects are not followed. */
  async send(request: latch.HttpRequest): Promise<Uint8Array<ArrayBuffer>> {
    const response = await this.fetch(request.url, {
      method: request.method,
      headers: request.headers.map((header): [string, string] => [header.name, header.value]),
      body: request.body.length > 0 ? request.body : undefined,
      redirect: "error",
      cache: "no-store",
      credentials: "omit",
    });
    const body = new Uint8Array(await response.arrayBuffer());
    if (!response.ok) {
      throw new RelayRefused(response.status, latch.parseErrorResponse(response.status, body, false));
    }
    return body;
  }

  /** Signs a request with the auth key, in the browser, and sends it. */
  async sendSigned(request: latch.RelayRequest): Promise<Uint8Array<ArrayBuffer>> {
    const { deviceId, relayUrl } = this.pairing;
    const time = BigInt(Date.now());
    const input = latch.requestSigningInput(deviceId, relayUrl, request, time);
    const signature = new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, this.keys.authKey, input));
    return this.send(latch.finishRequest(this.keys.authPublicKey, relayUrl, request, time, signature));
  }

  // ---------------------------------------------------------------- pairing

  /**
   * Answers a pairing link and returns the six digits to show.
   *
   * Throws `LatchError` with the code `PairingRevealMismatch` when the value
   * the relay hands over is not the one the link committed to: then there
   * is no code, and this pairing is over.
   */
  async pair(link: string, label: string, push?: latch.PushRegistration): Promise<string> {
    // The one secret the module is given: an X25519 key for this pairing
    // only. It is used by one call and not kept.
    const agreementKey = crypto.getRandomValues(new Uint8Array(32));
    const answer = latch.respondToPairingWithPublicAuthKey(
      link,
      agreementKey,
      this.keys.authPublicKey,
      this.keys.decisionPublicKey,
      { label, platform: "web", appVersion: "0.0.1" },
      push,
    );
    agreementKey.fill(0);
    this.pairing = {
      deviceId: answer.deviceId,
      relayUrl: answer.relayUrl,
      workstationId: answer.workstationId,
      workstationLabel: answer.workstationLabel,
      lastSeq: 0n,
    };
    // The state first, then the request.
    await this.store.update(async () => ({ state: answer.state, result: undefined }));
    await this.send(answer.request);

    // No code yet: ask until the workstation's value is there.
    const giveUp = Date.now() + 30_000;
    for (;;) {
      const events = latch.parseEventsResponse(await this.sendSigned(latch.eventsRequest(answer.deviceId, 0n)));
      if (events.pairingReveal !== undefined) {
        return latch.pairingCode(answer.pendingCode, events.pairingReveal);
      }
      if (Date.now() > giveUp) throw new Error("the workstation did not answer");
      await sleep(100);
    }
  }

  // ----------------------------------------------------------------- events

  /** Fetches the queue and opens what is new. */
  async poll(): Promise<{ handled: Handled[]; response: latch.EventsResponse }> {
    const { deviceId } = this.pairing;
    const handled: Handled[] = [];
    for (;;) {
      const after = this.pairing.lastSeq;
      const response = latch.parseEventsResponse(await this.sendSigned(latch.eventsRequest(deviceId, after)));
      for (const queued of response.entries) {
        // An event that is over may come without a result: nothing to open.
        if (queued.entryType !== "unknown" && queued.envelope !== undefined) {
          handled.push(await this.open(queued.envelope, queued.seq));
        }
        if (queued.seq > this.pairing.lastSeq) this.pairing.lastSeq = queued.seq;
      }
      // The relay holds more than one answer carries.
      if (!response.more || this.pairing.lastSeq === after) return { handled, response };
    }
  }

  /**
   * Fetches one event by its identifier, as a service worker does for a
   * push that came without its envelope. `lastSeq` does not move: the
   * entries before this one may not have come.
   */
  async fetchEvent(eventId: string): Promise<latch.QueuedEntry> {
    return latch.parseEventResponse(await this.sendSigned(latch.eventRequest(this.pairing.deviceId, eventId)));
  }

  /**
   * Opens one envelope. The new state is stored before the message is
   * given to anyone.
   */
  async open(envelope: Uint8Array<ArrayBuffer>, seq = 0n): Promise<Handled> {
    return this.store.update<Handled>(async (state) => {
      try {
        const opened = latch.openEnvelope(state!, envelope);
        return { state: opened.newState, result: { seq, message: opened.message } };
      } catch (error) {
        if (!(error instanceof latch.LatchError)) throw error;
        // The session has not moved: the stored state stays.
        return { result: { seq, error: error.code, envelope } };
      }
    });
  }

  /** What a wait for another message came past: one answer of the relay may
   * bring several. */
  private passed: latch.IncomingMessage[] = [];

  /** Polls until `wanted` finds a message, and returns it. */
  async waitFor<T extends latch.IncomingMessage["type"]>(
    type: T,
    wanted: (message: Extract<latch.IncomingMessage, { type: T }>) => boolean = () => true,
  ): Promise<Extract<latch.IncomingMessage, { type: T }>> {
    const fits = (message: latch.IncomingMessage): message is Extract<latch.IncomingMessage, { type: T }> =>
      message.type === type && wanted(message as Extract<latch.IncomingMessage, { type: T }>);
    const giveUp = Date.now() + 30_000;
    for (;;) {
      const found = this.passed.findIndex(fits);
      if (found >= 0) return this.passed.splice(found, 1)[0] as Extract<latch.IncomingMessage, { type: T }>;
      for (const one of (await this.poll()).handled) if ("message" in one) this.passed.push(one.message);
      if (this.passed.some(fits)) continue;
      if (Date.now() > giveUp) throw new Error(`no ${type} message arrived`);
      await sleep(100);
    }
  }

  // -------------------------------------------------------------- decisions

  /**
   * Decides an event. The decision key signs in the browser; `signer` is
   * the key to sign with, for the test that signs with the wrong one.
   */
  async decide(
    eventJson: string,
    kind: latch.DecisionKind,
    options: latch.DecisionOptions,
    signer: CryptoKey = this.keys.decisionKey,
  ): Promise<latch.SealedDecision> {
    // Everything that can be checked without the signature, and the bytes
    // to sign. This reads the state and does not move it.
    const prepared = latch.prepareDecision((await this.store.load())!, eventJson, kind, options);
    // WebCrypto's ECDSA signature is `r || s`, 64 bytes: the "raw" form.
    const signature = new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, signer, prepared.signingInput));
    // Seal last, under the lock, with the state that is stored now: the
    // signature may have taken a while, and another context may have moved
    // the session meanwhile. The new state is stored before the request
    // goes out.
    const sealed = await this.store.update(async (state) => {
      const done = latch.finishDecision(state!, prepared.prepared, signature, "raw");
      return { state: done.newState, result: done };
    });
    await this.sendSigned(sealed.request);
    return sealed;
  }

  /**
   * Stops an agent, at any time: `session` is `summary.agentSession` of an
   * event of it. The same steps as for a decision.
   */
  async stop(session: latch.AgentSession): Promise<latch.SealedCommand> {
    const prepared = latch.prepareStop((await this.store.load())!, session, "deviceUnlocked");
    const signature = new Uint8Array(
      await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, this.keys.decisionKey, prepared.signingInput),
    );
    const sealed = await this.store.update(async (state) => {
      const done = latch.finishCommand(state!, prepared.prepared, signature, "raw");
      return { state: done.newState, result: done };
    });
    await this.sendSigned(sealed.request);
    return sealed;
  }

  // ------------------------------------------------------------------- push

  /** The key the relay signs its pushes with, to subscribe with. */
  async webPushKey(): Promise<latch.WebPushKey> {
    return latch.parseWebPushKey(await this.send(latch.webPushKeyRequest(this.pairing.relayUrl)));
  }

  /** Replaces the push registration the relay holds for this device. */
  async registerPush(push: latch.PushRegistration): Promise<void> {
    await this.sendSigned(latch.pushTokenRequest(this.pairing.deviceId, push));
  }

  // -------------------------------------------------------- a broken session

  /**
   * After `openEnvelope` failed with `UnknownSession` or `TooFarAhead`:
   * tells the workstation, if the module says a notice is due. Returns
   * whether one was sent.
   */
  async reportBrokenSession(envelope: Uint8Array<ArrayBuffer>): Promise<boolean> {
    const state = (await this.store.load())!;
    const now = BigInt(Date.now());
    const input = latch.prepareSessionBroken(state, envelope, this.lastNoticeUnixMs, now);
    if (input === undefined) return false;
    const signature = new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, this.keys.authKey, input));
    const request = latch.finishSessionBroken(state, this.keys.authPublicKey, envelope, now, signature);
    await this.sendSigned(request);
    this.lastNoticeUnixMs = now;
    return true;
  }
}
