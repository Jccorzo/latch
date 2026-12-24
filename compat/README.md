# Compatibility lab

Latch aims to connect to 620 agentic development environments (ADEs): terminal agents, desktop
apps that run several agents, editors, multiplexers and hosted tools. This directory records which
of them have been tried, and what happened.

**Today: 0 of 620 tested.** Latch has only alpha releases, and every entry is `not_tested`. The adapters
and notes in the matrix are expectations. Most come from the tools' descriptions. Where a note names
a document of this repository, that document has the evidence.

| Path | What |
|:--|:--|
| `matrix.csv` | One row per tool, with its status |
| `PROTOCOL.md` | What a tester does, and what each status means |
| `results/` | One file per test run. The evidence behind every status |
| `recipes/` | How to install, connect and test single tools, with scripts |
| `schema/` | JSON Schemas of a result file and of a recipe |

## How a status is earned

A status comes from a result file and from nothing else. Not from a similar tool, not from a
description, and not from an adapter passing its own unit tests.

`latch-compat check` compares every row with its results and fails when they differ. It also
refuses a result whose outcomes do not support the status it claims. A result is true for the
versions it names, so each page shows them with the date.

| Status | Short meaning |
|:--|:--|
| `not_tested` | Nobody has recorded a result |
| `works` | Every required scenario passed, and nothing that was tried fell short |
| `works_with_limits` | The core scenarios passed, and something else fell short |
| `broken` | Latch was tried and a core scenario failed |
| `not_applicable` | The project is closed, gone, or runs no agent actions |

`PROTOCOL.md` has the exact rules.

## Contribute a result

1. Pick a tool from `matrix.csv` that you have, and follow `PROTOCOL.md`.
2. Copy `results/_example/2026-01-31-linux.toml` to `results/<id>/<date>-<os>.toml` and fill it in.
   `results/README.md` explains each field.
3. Set `lab_status` in that tool's row of `matrix.csv` to the status you found. If you used an
   adapter the row does not list, add it.
4. Update the count at the top of this file if it changed.
5. Run `cargo run -p latch-compat -- check`. It prints one line per problem.
6. Open a pull request.

A failure is as useful as a success. Please send those too.

Do not put secrets, private code or other people's names in a result or a recording.

## Recipes

`recipes/<id>/recipe.toml` says how one tool is tested. `<id>` is the tool's id in the matrix. The one
exception is `mcp-server`, which is for any MCP server and gives no result.

| Table | Content |
|:--|:--|
| top level | The tool, its adapter (the first one of its matrix row), the day it was checked, its `state` and its `script` |
| `[install]` | The command that installs the tool, where that command comes from, and the version seen |
| `[integration]` | `steps` that connect Latch today, and `planned` steps that need something not built |
| `[account]` | The account or key the tool needs, and the variables a script reads a key from. Never a value |
| `[run]` | The command that makes the tool do one thing without a person, and the documented variables that move its configuration |
| `[scenarios]` | What the script does, what a person does, and what cannot pass with this tool |
| `[facts]` | `seen` by running the tool, `read` in documentation, and what is still `to_verify` |

| State | Meaning |
|:--|:--|
| `runnable` | The script runs with the Latch in this repository |
| `manual` | A person can follow the recipe today. There is no script |
| `waiting` | Latch lacks something the recipe needs, named in `waiting_for`. No result is accepted yet |

To run one, install the tool, put a key in the variable the recipe names, and start the script from a
checkout without changes:

```sh
cargo run -p latch-compat -- recipe show pi
compat/recipes/pi/run.py --help
compat/recipes/pi/run.py --all --repeat 2 --result 2026-12-31-linux.toml
```

This calls a real model and costs a little. The script leaves a draft and its log. Follow "Contribute a
result" from step 2 on with those, and move both files to `results/<id>/`.

The scripts need Python 3.9 or newer, Linux or macOS, and cargo. What they promise:

- They work in a new temporary directory and delete it at the end. `--keep` keeps it.
- Latch, the daemon and the phone's state live in there, and so do the home directory and the
  configuration the tool gets. Your own settings and sign-ins are not read or changed. A tool that
  documents no variable for its configuration gets no script.
- They stop only the processes they started.
- `--scripted-model` puts a small program on this machine in place of the model. It tests a recipe
  without an account. It writes no result, because it proves nothing about a model.

`recipes/_lib/` is the code the scripts share. To add a recipe, copy the one that is most alike, and run
`latch-compat recipe check`.

## The matrix

The list and the star counts were taken on 2026-12-20. Stars are not updated.

A row is a tool in which an agent runs actions that Latch could hold for approval. One product has one
row: its command-line tool, its editor extension and its hosted version share it. Rows from 617 on were
added later, because a document of this repository names the tool. They have no star count, so their
tier is `T4`.

| Column | Meaning |
|:--|:--|
| `rank` | Position in the list, which starts with the most stars. Rows added later are at the end |
| `id` | Stable name of the entry, used for result directories |
| `name` | Name of the tool |
| `category` | `desktop`, `terminal`, `web`, `ide`, `mobile`, or `unknown` when the list did not say |
| `github_stars` | Empty when the list had no count |
| `tier` | `T1`: 1,000 stars or more. `T2`: 10 to 999. `T3`: fewer than 10. `T4`: no count. Some `T3` rows have no exact count |
| `adapters` | Adapters expected to apply, most important first, separated by `;`. Empty when nobody has chosen |
| `primary_adapter` | The first of `adapters` |
| `lifecycle` | `active`, or `sunset` for projects the list gives as archived, closed or gone |
| `repository` | GitHub repository, when the list had one |
| `integration_note` | How we plan to connect. A plan, not a finding |
| `lab_wave` | Order of testing: `A`, `B`, `C`, `D`. `guide` is for closed projects, which get a migration guide |
| `lab_status` | See above |
| `docs_slug` | Path of the tool's page in the documentation |

Categories, adapters and lifecycles were sorted by the words in each description. More than half
of the rows were sorted in groups. Expect mistakes, and correct them when you test.

## Tools

```sh
cargo run -p latch-compat -- check
cargo run -p latch-compat -- summary          # add --json for JSON
cargo run -p latch-compat -- pages --out DIR  # one Markdown page per tool, and an index
cargo run -p latch-compat -- recipe list      # also: recipe show <id>, recipe check
```

The pages are generated and not committed.
