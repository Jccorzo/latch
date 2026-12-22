# Results

One file per test run: `<id>/<date>-<os>.toml`. A run by a recipe's script also has
`<id>/<date>-<os>.log`.

- `<id>` is the `id` of the tool in `../matrix.csv`.
- `<date>` is the day of the test, `YYYY-MM-DD`.
- `<os>` is `macos`, `linux` or `windows`.
- For a second result on the same day and system, with another adapter or harness, add a label:
  `2026-01-31-linux-a6.toml`.

Directories that start with an underscore are ignored. `_example/` holds a made-up file to copy.
It is not a test of anything.

The files are TOML and not JSON because people write most of them by hand: TOML has comments, and
a long note is easy to type. The content maps directly to JSON, and
`../schema/result.schema.json` describes it.

## Fields

| Field | Needed | Meaning |
|:--|:--|:--|
| `schema_version` | always | `1` |
| `ade_id` | always | The same as the directory name |
| `date` | always | The same as in the file name, in quotes |
| `os` | always | The same as in the file name |
| `os_version` | always | For example `"Ubuntu 26.04"` |
| `status` | always | The status this run earned, by the rules in `../PROTOCOL.md` |
| `tester` | always | Your GitHub handle without the at sign, or `ci` |
| `evidence` | always | https links to a recording, a log or a CI run. May be empty when `[recipe_run]` covers every scenario that was run |
| `adapter` | for a test | `A1` to `A7` |
| `latch_version` | for a test | What `latch --version` prints |
| `ade_version` | for a test | The tool's version, or a commit if it has none |
| `phone` | for a test | The phone and its app version, or `latch-testphone` with its version |
| `[harness]` | when it applies | `name` and `version` of the agent inside the tool. Leave it out when the tool is the agent |
| `limits` | for `works_with_limits` | One sentence per limit. Shown on the tool's page |
| `notes` | no | Anything else |
| `not_applicable_reason` | for `not_applicable` | `abandoned`, `deleted`, `closed` or `no_agent_actions` |
| `[scenarios]` | for a test | One line per scenario: `outcome`, and a `note` unless it is `pass` |
| `[recipe_run]` | for a run by a script | Written by the script. Do not edit it, or the log beside it |

"Evidence" in `../PROTOCOL.md` says what a recipe run has to contain.

The JSON Schema checks the shape. The rules that connect a status to its outcomes are checked by
`cargo run -p latch-compat -- check`.
