# Compatibility lab

Latch aims to connect to 616 agentic development environments (ADEs): terminal agents, desktop
apps that run several agents, editors, multiplexers and hosted tools. This directory records which
of them have been tried, and what happened.

**Today: 0 of 616 tested.** Latch is not released, and every entry is `not_tested`. The adapters
and notes in the matrix are expectations. They come from the tools' descriptions, not from running
the tools.

| Path | What |
|:--|:--|
| `matrix.csv` | One row per tool, with its status |
| `PROTOCOL.md` | What a tester does, and what each status means |
| `results/` | One file per test run. The evidence behind every status |
| `schema/result.schema.json` | JSON Schema of a result file |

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

## The matrix

The list and the star counts were taken on 2026-12-20. Stars are not updated.

| Column | Meaning |
|:--|:--|
| `rank` | Position in the original list, which starts with the most stars |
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
```

The pages are generated and not committed.
