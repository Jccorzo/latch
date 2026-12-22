// Builds one self-contained file: `node bundle.mjs <entry> <output>`, run in a
// package directory. Harness plugins are single files, so that installing one
// is copying it: no package manager and no network.
import { readFileSync } from "node:fs";
import { build } from "esbuild";

const [entry, outfile] = process.argv.slice(2);
await build({
  entryPoints: [entry],
  outfile,
  bundle: true,
  format: "esm",
  platform: "node",
  target: "node18",
  charset: "utf8",
  define: { LATCH_PLUGIN_VERSION: JSON.stringify(JSON.parse(readFileSync("package.json", "utf8")).version) },
  legalComments: "none",
  // The installer recognises files by this first line.
  banner: { js: "// Installed by Latch. Do not edit: `latch init` replaces this file." },
});
