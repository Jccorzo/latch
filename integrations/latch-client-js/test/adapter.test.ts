import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";
import { afterEach, beforeEach, test } from "node:test";
import { decide, denyText, EDIT_NOT_APPLIED, foreignToolName, noticeText, replaceContent, workspaceLabels } from "../dist/index.js";
import { FILE_MARKER, installFile, runInstaller, uninstallFile } from "../dist/install.js";

let dir: string;
beforeEach(() => void (dir = mkdtempSync(join(tmpdir(), "latch-"))));
afterEach(() => rmSync(dir, { recursive: true, force: true }));

const write = (path: string, text: string) => {
  mkdirSync(join(dir, path, ".."), { recursive: true });
  writeFileSync(join(dir, path), text);
};

test("the deny text says who decided", () => {
  const text = (decided_by: string, reason?: string) =>
    denyText({ verdict: "deny", decided_by, ...(reason && { reason }) });
  assert.equal(text("phone", "use the staging database"), "User feedback via Latch: use the staging database");
  assert.equal(text("phone"), "The user denied this action via Latch.");
  assert.equal(text("policy", "blocked by the deny rule `rm`"), "Blocked by the user's Latch policy: blocked by the deny rule `rm`");
  assert.match(text("timeout"), /did not answer in time, so this action was not approved/);
  assert.equal(text("offline", "x"), "Denied by Latch: x");
  assert.equal(text("something-new"), "Denied by Latch.");
});

test("an edit that cannot be used blocks the call", () => {
  const allow = (edited_args: unknown) =>
    ({ opinion: true, outcome: { verdict: "allow", decided_by: "phone", edited_args } }) as const;
  assert.deepEqual(decide(allow({ a: 1 }), true), { kind: "allow", editedArgs: { a: 1 } });
  for (const [edited, canEdit] of [[{ a: 1 }, false], ["ls", true], [[1], true]] as const) {
    assert.deepEqual(decide(allow(edited), canEdit), { kind: "deny", text: EDIT_NOT_APPLIED });
  }
});

test("arguments are replaced in place", () => {
  const args = { a: 1, b: 2 };
  assert.equal(replaceContent(args, { b: 3, c: 4 }), true);
  assert.deepEqual(args, { b: 3, c: 4 });
  assert.equal(replaceContent(Object.freeze({ a: 1 }), { a: 2 }), false);
  assert.equal(replaceContent("text", {}), false);
});

test("foreign tools cannot pass as known ones", () => {
  assert.equal(foreignToolName("pi", "read_file"), "pi:read_file");
  assert.equal(foreignToolName("pi", "git_hub_create_issue", ["git", "git_hub"]), "mcp__git_hub__create_issue");
  assert.equal(foreignToolName("pi", "mcp__db__query"), "mcp__db__query");
});

test("notice text is trimmed and cut", () => {
  assert.equal(noticeText("  "), undefined);
  assert.equal(noticeText(undefined), undefined);
  assert.equal([...noticeText("🙂".repeat(3000))!].length, 2001);
});

test("workspace labels", () => {
  write("plain/x", "");
  assert.deepEqual(workspaceLabels(join(dir, "plain")), { repo_name: "plain" });
  write("shop/.git/HEAD", "ref: refs/heads/feat/pay\n");
  write("shop/src/x", "");
  assert.deepEqual(workspaceLabels(join(dir, "shop", "src")), { repo_name: "shop", worktree: "feat/pay" });
  write("wt/.git", `gitdir: ${join(dir, "shop/.git/worktrees/hotfix")}\n`);
  write("shop/.git/worktrees/hotfix/commondir", "../..\n");
  write("shop/.git/worktrees/hotfix/HEAD", "0123456789abcdef\n");
  assert.deepEqual(workspaceLabels(join(dir, "wt")), { repo_name: "shop", worktree: "hotfix" });
  assert.deepEqual(workspaceLabels(join(dir, "missing")), { repo_name: basename("missing") });
});

test("the installer writes, updates and removes only its own file", () => {
  const target = join(dir, "a/b/latch.js");
  const content = `${FILE_MARKER}\nexport default 1\n`;
  assert.equal(installFile(content, target), "installed");
  assert.equal(installFile(content, target), "unchanged");
  assert.equal(installFile(`${content}//2\n`, target), "updated");
  assert.deepEqual(readdirSync(join(dir, "a/b")), ["latch.js"]);
  assert.equal(uninstallFile(target), "removed");
  assert.equal(uninstallFile(target), "absent");

  writeFileSync(target, "mine");
  assert.throws(() => installFile(content, target), /was not written by Latch/);
  assert.throws(() => uninstallFile(target), /was not written by Latch/);
  assert.equal(readFileSync(target, "utf8"), "mine");
  assert.equal(installFile(content, target, true), "updated");
});

test("the installer's command line", (t) => {
  const source = join(dir, "plugin.js");
  writeFileSync(source, `${FILE_MARKER}\n`);
  const targets = { one: { globalDir: join(dir, "global"), projectDir: ".one/ext" } };
  const out: string[] = [];
  t.mock.method(console, "log", (line: string) => out.push(line));
  t.mock.method(console, "error", () => {});
  assert.equal(runInstaller(source, "latch.js", targets, []), 0);
  assert.equal(runInstaller(source, "latch.js", targets, ["--project", dir]), 0);
  assert.equal(runInstaller(source, "latch.js", targets, ["--uninstall"]), 0);
  assert.deepEqual(out.map((line) => JSON.parse(line)), [
    { harness: "one", path: join(dir, "global/latch.js"), status: "installed" },
    { harness: "one", path: join(dir, ".one/ext/latch.js"), status: "installed" },
    { harness: "one", path: join(dir, "global/latch.js"), status: "removed" },
  ]);
  assert.equal(runInstaller(source, "latch.js", targets, ["--harness", "two"]), 1);
  assert.equal(runInstaller(source, "latch.js", targets, ["--what"]), 1);
});
