// @latch/crypto-web/testing: the functions that take or return a private
// signing key as bytes.
//
// They are for tests. A web app keeps its signing keys in WebCrypto, not
// extractable, and uses the functions of the main entry point, which never
// see a private signing key. These exist so that the tests can compare this
// binding with the phones' function by function.

export * from "./generated/testing.ts";
