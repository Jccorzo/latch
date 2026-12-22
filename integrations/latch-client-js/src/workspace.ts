import { closeSync, openSync, readSync, realpathSync, statSync } from "node:fs";
import { basename, dirname, isAbsolute, join, resolve } from "node:path";

/** Repository labels for a directory, as `AgentInfo` wants them. */
export interface WorkspaceLabels {
  /** The repository's directory name; outside a repository the directory's own name. */
  repo_name?: string;
  /** The branch, or the name of a linked worktree with a detached `HEAD`. */
  worktree?: string;
}

const MAX_ANCESTORS = 64;
const MAX_GIT_FILE_BYTES = 4096;

/**
 * Reads the repository name and branch from `.git` without starting `git`.
 * Follows the same rules as `crates/latch-adapters/src/repo.rs`. Never throws:
 * what cannot be read is left out.
 */
export function workspaceLabels(directory: string): WorkspaceLabels {
  let current = directory;
  for (let i = 0; i < MAX_ANCESTORS; i++) {
    const dotGit = join(current, ".git");
    const isDirectory = directoryOrFile(dotGit);
    if (isDirectory !== undefined) {
      const gitDir = isDirectory ? dotGit : readGitFile(current, dotGit);
      if (gitDir) return describe(current, gitDir);
      break;
    }
    const parent = dirname(current);
    if (parent === current) break;
    current = parent;
  }
  return labels(basename(directory), undefined);
}

function describe(root: string, gitDir: string): WorkspaceLabels {
  const branch = readBranch(gitDir);
  const commonLine = firstLine(join(gitDir, "commondir"));
  if (commonLine === undefined) return labels(basename(root), branch);
  // Only linked worktrees have `commondir`. It names the main repository's
  // git directory: `<repo>/.git`, or `<repo>.git` for a bare one.
  const common = resolveFrom(gitDir, commonLine);
  const name = basename(common) === ".git" ? basename(dirname(common)) : basename(common).replace(/\.git$/, "");
  const linked = basename(dirname(gitDir)) === "worktrees" ? basename(gitDir) : undefined;
  return labels(name, branch ?? linked);
}

function labels(repo_name: string, worktree: string | undefined): WorkspaceLabels {
  return { ...(repo_name && { repo_name }), ...(worktree && { worktree }) };
}

function directoryOrFile(path: string): boolean | undefined {
  try {
    return statSync(path).isDirectory();
  } catch {
    return undefined;
  }
}

function readGitFile(holder: string, dotGit: string): string | undefined {
  const target = /^gitdir:\s*(\S.*)$/.exec(firstLine(dotGit) ?? "")?.[1];
  return target === undefined ? undefined : resolveFrom(holder, target);
}

function readBranch(gitDir: string): string | undefined {
  const branch = /^ref:\s*refs\/heads\/(.+)$/.exec(firstLine(join(gitDir, "HEAD")) ?? "")?.[1];
  // Repositories in the reftable format put this placeholder in `HEAD`.
  return branch === ".invalid" ? undefined : branch;
}

function resolveFrom(base: string, path: string): string {
  const joined = isAbsolute(path) ? path : resolve(base, path);
  try {
    return realpathSync(joined);
  } catch {
    return joined;
  }
}

function firstLine(path: string): string | undefined {
  let file: number | undefined;
  try {
    file = openSync(path, "r");
    const bytes = Buffer.alloc(MAX_GIT_FILE_BYTES);
    const length = readSync(file, bytes, 0, bytes.length, 0);
    return bytes.toString("utf8", 0, length).split("\n")[0]?.trim() || undefined;
  } catch {
    return undefined;
  } finally {
    if (file !== undefined) closeSync(file);
  }
}
