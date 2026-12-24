// Shared by the tests: where things are, small helpers for bytes, and the
// two things of the environment a test may replace (the clock and the
// random source).

import fs from "node:fs";
import path from "node:path";

/** The package directory. */
export const packageDir = path.resolve(import.meta.dirname, "..", "..");
/** The repository. */
export const repo = path.resolve(packageDir, "..", "..");

/** A file of test vectors from the protocol specification. */
export function vectors(name: string): Vectors {
  return JSON.parse(fs.readFileSync(path.join(repo, "docs", "protocol", "vectors", name), "utf8")) as Vectors;
}

/**
 * Test vectors are read as loosely typed JSON: the files are the
 * specification's, and each test says which fields it uses.
 */
// eslint-disable-next-line @typescript-eslint/no-explicit-any
export type Vectors = any;

export function hex(text: string): Uint8Array<ArrayBuffer> {
  return Uint8Array.from(Buffer.from(text, "hex"));
}

export function toHex(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("hex");
}

export function utf8(text: string): Uint8Array<ArrayBuffer> {
  return new TextEncoder().encode(text);
}

export function text(bytes: Uint8Array): string {
  return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
}

export function base64url(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("base64url");
}

export function fromBase64url(text: string): Uint8Array<ArrayBuffer> {
  return Uint8Array.from(Buffer.from(text, "base64url"));
}

export function concat(...parts: Uint8Array[]): Uint8Array<ArrayBuffer> {
  return Uint8Array.from(Buffer.concat(parts));
}

/** Runs `work` with `Date.now()` answering `unixMs`. */
export function atTime<T>(unixMs: number, work: () => T): T {
  const real = Date.now;
  Date.now = () => unixMs;
  try {
    return work();
  } finally {
    Date.now = real;
  }
}

/**
 * Runs `work` with `crypto.getRandomValues` replaced by `fill`, which the
 * WebAssembly module then draws its random bytes from.
 */
export function withRandom<T>(fill: (bytes: Uint8Array) => void, work: () => T): T {
  const real = Object.getOwnPropertyDescriptor(globalThis.crypto, "getRandomValues");
  Object.defineProperty(globalThis.crypto, "getRandomValues", {
    configurable: true,
    value: (bytes: Uint8Array) => {
      fill(bytes);
      return bytes;
    },
  });
  try {
    return work();
  } finally {
    if (real) {
      Object.defineProperty(globalThis.crypto, "getRandomValues", real);
    } else {
      delete (globalThis.crypto as { getRandomValues?: unknown }).getRandomValues;
    }
  }
}

/** What a phone's session state is made of. */
export interface StateParts {
  generation?: bigint;
  /** 65 bytes, `04 || X || Y`. */
  decisionPublicKey: Uint8Array;
  /** The workstation's identity key, 32 bytes. */
  identityKey: Uint8Array;
  workstationId: string;
  deviceId: string;
  /** 16 bytes. */
  sessionId: Uint8Array;
  /** The chain the phone sends on, 32 bytes. */
  sendKey: Uint8Array;
  sendSeq?: number;
  /** The chain the phone receives on, 32 bytes. */
  recvKey: Uint8Array;
  recvSeq?: number;
  /** The chain key for the states of the card, 32 bytes, and its step. A pairing from before there was a card has none. */
  cardChain?: { step: number; key: Uint8Array };
}

/**
 * A session state built from known keys, in the layout docs/bindings.md
 * gives. An app never does this: it gets its state from pairing. The tests
 * do it to give the module the keys of the specification's vectors.
 */
export function stateFrom(parts: StateParts): Uint8Array<ArrayBuffer> {
  const generation = Buffer.alloc(8);
  generation.writeBigUInt64BE(parts.generation ?? 0n);
  const session = {
    state_version: 3,
    role: "phone",
    workstation_id: parts.workstationId,
    device_id: parts.deviceId,
    session_id: toHex(parts.sessionId),
    epoch: 0,
    send: { key: base64url(parts.sendKey), next_seq: parts.sendSeq ?? 0 },
    recv: { key: base64url(parts.recvKey), next_seq: parts.recvSeq ?? 0 },
    skipped: {},
    recv_floor: parts.recvSeq ?? 0,
    ...(parts.cardChain && { card_chain: { step: parts.cardChain.step, key: base64url(parts.cardChain.key) } }),
  };
  return concat(utf8("LPS2"), generation, parts.decisionPublicKey, parts.identityKey, utf8(JSON.stringify(session)));
}

/** The session part of a state, as JSON. For the tests that change it. */
export function sessionOf(state: Uint8Array): Record<string, unknown> {
  return JSON.parse(text(state.subarray(4 + 8 + 65 + 32))) as Record<string, unknown>;
}

/** `state` with its session replaced. */
export function withSession(state: Uint8Array, session: Record<string, unknown>): Uint8Array<ArrayBuffer> {
  return concat(state.subarray(0, 4 + 8 + 65 + 32), utf8(JSON.stringify(session)));
}
