# latch-compat

The tool behind the compatibility lab in `compat/`. Run it from the root of the repository.

| Command | What it does |
|:--|:--|
| `check` | Checks the matrix, the results and the recipes. One line per problem on standard output, exit code 1 if there are any |
| `summary` | Counts entries by status, tier, adapter and wave. `--json` for JSON |
| `pages --out DIR` | Writes one Markdown page per entry and an index. The same lab gives the same bytes |
| `import --input FILE` | Builds the matrix from the planning sheet |
| `schema` | Prints the JSON Schema of a result file. `--recipe` for the one of a recipe |
| `recipe list` | One line per recipe |
| `recipe show ID` | Prints a recipe |
| `recipe check` | Checks only the recipes |

`--compat DIR` names the lab's directory, if it is not `./compat`. Exit code 2 means the command
could not run.

`summary` and `pages` refuse a lab that does not pass `check`.

## Templates

`templates/adapter-*.md` has one file per adapter with three parts: what is expected, which is
shown only while a tool is untested; the setup steps, which use only commands that exist; and what is
planned. `{{name}}` is replaced by the tool's name. A tool with a recipe shows the recipe's steps instead.

When a command is built, remove it from `NOT_BUILT` or add it to `HOOKS` in `src/recipe.rs`. A test
compares the first list with `docs/commands.md`.

The text for untested tools says that Latch has only alpha releases. Change it in `src/pages.rs` at
the first full release.

## Import

The matrix was derived from a planning sheet that is not public. `import` reads it as CSV, in
UTF-8, with these columns. Any other column is ignored.

| Column | Content |
|:--|:--|
| `#` | Number, becomes `rank` |
| `Name` | Name; the `id` is made from it |
| `Category` | `DESK`, `TERM`, `WEB`, `IDE`, `MOB` or `Not recovered` |
| `GitHub stars` | A number, or empty |
| `Entry tier` | Starts with `T1`, `T2`, `T3` or `T4` |
| `Adapters` | `A1` to `A8`, separated by commas, or `Not specified` |
| `Lifecycle` | `Active`, or starts with `Sunset` |
| `GitHub` | Repository URL, or empty |
| `Lab wave` | `A`, `B`, `C`, `D` or `Guide` |
| `Integration page` | Only used to tell closed projects (`/migrate/`) from the others |

The sheet's notes are never copied. The public notes are in `data/notes.csv`, each one read and
written for this repository. If the sheet has a column whose name starts with `Integration note`,
the command compares the two and reports how many notes were rewritten and which were left out.

Statuses are not read from the sheet. They come from the result files.

`import` replaces the whole matrix. After testers have corrected rows by hand, edit `matrix.csv`
instead, and keep `data/notes.csv` in step with its notes.

## Update the schema

After a change to the types in `src/results.rs`, `src/evidence.rs` or `src/recipe.rs`:

```sh
cargo run -p latch-compat -- schema > compat/schema/result.schema.json
cargo run -p latch-compat -- schema --recipe > compat/schema/recipe.schema.json
```
