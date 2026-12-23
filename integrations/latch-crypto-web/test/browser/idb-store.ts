// A store a page and a service worker of one origin share: the state in
// IndexedDB, and the Web Locks API as the lock that spans both.
//
// This is the browser's form of what docs/bindings.md asks of an iOS app and
// its notification extension: one lock for every context that holds the
// session, taken before the state is loaded and held until the new state is
// stored.

import type { PhoneKeys, Pairing, Store } from "../e2e/web-phone.ts";

const DATABASE = "latch-test";

function database(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const open = indexedDB.open(DATABASE, 1);
    open.onupgradeneeded = () => open.result.createObjectStore("values");
    open.onsuccess = () => resolve(open.result);
    open.onerror = () => reject(open.error);
  });
}

/** One value, in a transaction of its own. */
async function get<T>(key: string): Promise<T | undefined> {
  const db = await database();
  try {
    return await new Promise<T | undefined>((resolve, reject) => {
      const request = db.transaction("values", "readonly").objectStore("values").get(key);
      request.onsuccess = () => resolve(request.result as T | undefined);
      request.onerror = () => reject(request.error);
    });
  } finally {
    db.close();
  }
}

/** Resolves when the value is written: when the transaction has completed. */
async function put(key: string, value: unknown): Promise<void> {
  const db = await database();
  try {
    await new Promise<void>((resolve, reject) => {
      const transaction = db.transaction("values", "readwrite", { durability: "strict" });
      transaction.objectStore("values").put(value, key);
      transaction.oncomplete = () => resolve();
      transaction.onerror = () => reject(transaction.error);
      transaction.onabort = () => reject(transaction.error);
    });
  } finally {
    db.close();
  }
}

export class IdbStore implements Store {
  private readonly name: string;

  constructor(name: string) {
    this.name = name;
  }

  load(): Promise<Uint8Array | undefined> {
    return get<Uint8Array>(`state:${this.name}`);
  }

  update<T>(work: (state: Uint8Array | undefined) => Promise<{ state?: Uint8Array; result: T }>): Promise<T> {
    // The lock is the origin's: a page, another tab and the service worker
    // all wait here. The state is read after the lock is held, never
    // before, and the result leaves only after the new state is written.
    return navigator.locks.request(`latch-state:${this.name}`, async () => {
      const done = await work(await this.load());
      if (done.state !== undefined) await put(`state:${this.name}`, done.state);
      return done.result;
    }) as Promise<T>;
  }
}

/**
 * What a pairing needs besides its state, as another context finds it. A
 * `CryptoKey` is stored as the object it is: IndexedDB keeps a key that
 * cannot be exported without exporting it.
 */
export interface StoredPhone {
  keys: PhoneKeys;
  pairing: Pairing;
}

export function savePhone(name: string, phone: StoredPhone): Promise<void> {
  return put(`phone:${name}`, phone);
}

export function loadPhone(name: string): Promise<StoredPhone | undefined> {
  return get<StoredPhone>(`phone:${name}`);
}
