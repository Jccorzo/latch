import { existsSync, mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { parseArgs } from "node:util";

/** Every installed plugin file starts with this, so that only our own files are replaced or removed. */
export const FILE_MARKER = "// Installed by Latch.";

export type InstallStatus = "installed" | "updated" | "unchanged" | "removed" | "absent";

/** Thrown when a file that Latch did not write is in the way. */
export class NotOurFileError extends Error {
  constructor(path: string) {
    super(`${path} exists and was not written by Latch. Move it away, or use --force to replace it.`);
    this.name = "NotOurFileError";
  }
}

/** Writes the plugin to `target`, in one step so that the harness never reads half a file. */
export function installFile(content: string, target: string, force = false): InstallStatus {
  if (!content.startsWith(FILE_MARKER)) throw new Error("the plugin file does not start with the Latch marker");
  const before = existsSync(target) ? readFileSync(target, "utf8") : undefined;
  if (before === content) return "unchanged";
  if (before !== undefined && !force && !before.startsWith(FILE_MARKER)) throw new NotOurFileError(target);
  mkdirSync(dirname(target), { recursive: true });
  const temporary = `${target}.latch-${process.pid}.tmp`;
  try {
    writeFileSync(temporary, content, { mode: 0o644 });
    renameSync(temporary, target);
  } finally {
    rmSync(temporary, { force: true });
  }
  return before === undefined ? "installed" : "updated";
}

/** Removes the plugin at `target` when Latch wrote it. */
export function uninstallFile(target: string, force = false): InstallStatus {
  if (!existsSync(target)) return "absent";
  if (!force && !readFileSync(target, "utf8").startsWith(FILE_MARKER)) throw new NotOurFileError(target);
  rmSync(target);
  return "removed";
}

/** Where a harness looks for plugin files. */
export interface InstallTarget {
  /** Directory for all projects of the user. */
  globalDir: string;
  /** Directory inside a project, relative to its root. */
  projectDir: string;
}

/**
 * The command line of the installers: `[--project <dir>] [--uninstall]
 * [--force] [--harness <name>]`. Prints one JSON line with `harness`, `path`
 * and `status`, or an error on standard error, and returns the exit code.
 */
export function runInstaller(
  source: string,
  fileName: string,
  targets: Record<string, InstallTarget>,
  args: string[] = process.argv.slice(2),
): number {
  try {
    const { values } = parseArgs({
      args,
      options: {
        harness: { type: "string", default: Object.keys(targets)[0] as string },
        project: { type: "string" },
        uninstall: { type: "boolean", default: false },
        force: { type: "boolean", default: false },
      },
    });
    const harness = values.harness as string;
    const target = Object.hasOwn(targets, harness) ? targets[harness] : undefined;
    if (!target) throw new Error(`unknown harness \`${harness}\`; known: ${Object.keys(targets).join(", ")}`);
    const directory = values.project === undefined ? target.globalDir : resolve(values.project, target.projectDir);
    const path = join(directory, fileName);
    const status = values.uninstall
      ? uninstallFile(path, values.force)
      : installFile(readFileSync(source, "utf8"), path, values.force);
    console.log(JSON.stringify({ harness, path, status }));
    return 0;
  } catch (error) {
    console.error(error instanceof Error ? error.message : String(error));
    return 1;
  }
}
