// Every message, against the examples and schemas in docs/protocol, which are
// generated from the reference types. A field the schemas do not know, or a
// required one that is missing, fails here.

import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { test } from "node:test";

import { LatchUnavailable } from "../dist/index.js";
import * as wire from "../dist/wire.js";

const protocol = new URL("../../../docs/protocol/", import.meta.url);
const json = (path) => JSON.parse(readFileSync(new URL(path, protocol), "utf8"));
const example = (name) => json(`examples/local/${name}.json`);
const schema = json("schemas/local-request.json");

/** The part of JSON Schema that the request schema uses. */
function problems(value, rule, at = "request") {
  if (rule === true || rule === undefined) return [];
  if (rule.$ref) {
    const target = rule.$ref.replace("#/", "").split("/").reduce((node, key) => node[key], schema);
    return problems(value, target, at);
  }
  const out = [];
  for (const choices of [rule.oneOf, rule.anyOf].filter(Boolean)) {
    const tries = choices.map((choice) => problems(value, choice, at));
    if (!tries.some((found) => found.length === 0)) {
      out.push(...tries.sort((a, b) => a.length - b.length)[0]);
    }
  }
  if ("const" in rule && rule.const !== value) out.push(`${at} is not ${rule.const}`);
  if (rule.enum && !rule.enum.includes(value)) out.push(`${at} is not one of ${rule.enum}`);
  const type = value === null ? "null" : Array.isArray(value) ? "array" : typeof value;
  const allowed = [rule.type ?? []].flat();
  const fits = allowed.some((name) => name === type || (name === "integer" && Number.isInteger(value)));
  if (allowed.length > 0 && !fits) out.push(`${at} is ${type}, not ${allowed}`);
  if (type === "object") {
    for (const key of rule.required ?? []) if (!(key in value)) out.push(`${at}.${key} is missing`);
    for (const [key, inner] of Object.entries(rule.properties ?? {})) {
      if (key in value) out.push(...problems(value[key], inner, `${at}.${key}`));
    }
  }
  return out;
}

/** Every property name the schema has anywhere. */
const known = new Set();
(function collect(node) {
  if (typeof node !== "object" || node === null) return;
  for (const key of Object.keys(node.properties ?? {})) known.add(key);
  Object.values(node).forEach(collect);
})(schema);

function check(fields) {
  const line = wire.encode("7", fields);
  assert.ok(line.startsWith('{"id":"7","op":'));
  assert.equal(line.indexOf("\n"), line.length - 1);
  const request = JSON.parse(line);
  assert.deepEqual(problems(request, schema), []);
  (function names(node, inArgs) {
    if (typeof node !== "object" || node === null || inArgs) return;
    for (const [key, inner] of Object.entries(node)) {
      assert.ok(known.has(key), `the protocol has no field ${key}`);
      names(inner, key === "args");
    }
  })(request, false);
  return request;
}

const who = { name: "example-ade", version: "1.4.0" };

test("the schema check finds mistakes", () => {
  const good = example("request-gate");
  assert.deepEqual(problems(good, schema), []);
  assert.notDeepEqual(problems({ ...good, action: {} }, schema), []);
  assert.notDeepEqual(problems({ ...good, op: "guess" }, schema), []);
  assert.notDeepEqual(problems({ ...good, max_wait_ms: "soon" }, schema), []);
});

test("the protocol version of this repository is spoken", () => {
  const { local_protocol_version: version } = example("request-hello");
  assert.ok(
    wire.VERSIONS.includes(version),
    `the local protocol is now version ${version}: check src/wire.ts against it, then add it to VERSIONS`,
  );
  assert.equal(check(wire.hello(who, version)).client, "example-ade/1.4.0");
});

test("requests fit the schema", () => {
  const agent = { sessionId: "s", label: "pane", harness: "h", harnessVersion: "2", repository: "r", worktree: "w" };
  const full = check(
    wire.gate(
      who,
      {
        agent: { ...agent, withoutOwnPrompt: true },
        tool: "bash",
        command: "a\nb",
        args: { any: 1 },
        directory: "/src",
        diff: { filesChanged: 1, insertions: 2, deletions: 3, text: "+é\n" },
        acceptEditedArgs: true,
      },
      1234.5,
    ),
  );
  assert.equal(full.max_wait_ms, 1234);
  assert.equal(full.capabilities.can_block, true);
  assert.equal(full.capabilities.can_edit_args, true);
  assert.equal(full.agent.bypass_mode, true);
  assert.equal(Buffer.from(full.diff.inline_hunks.data, "base64url").toString(), "+é\n");
  const small = check(wire.gate(who, { agent: { sessionId: "s" }, tool: "deploy", acceptEditedArgs: true }, 1));
  assert.equal(small.agent.harness, "example-ade");
  assert.equal(small.capabilities.can_edit_args, false);
  check(wire.status);
  for (const outcome of ["completed", "failed", "cancelled"]) {
    check(wire.notify(who, agent, { kind: "finished", outcome, message: "m", durationMs: 1.5 }));
  }
  for (const reason of ["repeat", "hang", "budget"]) {
    check(wire.notify(who, agent, { kind: "stuck", reason, detail: "d" }));
  }
  check(wire.notify(who, agent, { kind: "attention", message: "m" }));
});

test("the example answers are read", () => {
  assert.equal(wire.readDecision(example("response-gate-allow"), false).verdict, "allow");
  const deny = wire.readDecision(example("response-gate-deny"), false);
  assert.deepEqual([deny.verdict, deny.source], ["deny", "phone"]);
  assert.ok(deny.message.length > 0);
  const ask = wire.readDecision(example("response-gate-ask"), false);
  assert.deepEqual([ask.verdict, ask.source], ["no_opinion", "timeout"]);
  const status = wire.readStatus(example("response-status"));
  assert.ok(status.asksPhone);
  assert.equal(status.devices.length, 1);
  assert.equal(status.pending[0].riskLevel, "HIGH");
  assert.ok("daemonVersion" in wire.readGreeting(example("response-hello")));
  wire.readOk(example("response-ok"));
  assert.throws(() => wire.readOk(example("response-error")), LatchUnavailable);
  assert.ok(readdirSync(new URL("examples/local/", protocol)).length > 0);
});

test("what is not a clear yes or no is no opinion", () => {
  const read = (outcome, edited = false) => wire.readDecision({ result: "gate", outcome }, edited);
  assert.deepEqual(read({ verdict: "allow_later", decided_by: "watch" }), {
    verdict: "no_opinion",
    source: "watch",
    eventId: undefined,
  });
  const changed = { verdict: "allow", decided_by: "phone", edited_args: { n: 1 } };
  assert.equal(read(changed).verdict, "no_opinion");
  assert.deepEqual(read(changed, true).args, { n: 1 });
  assert.equal(read("allow").verdict, "no_opinion");
});
