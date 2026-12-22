//! `latch-compat`: the command-line tool of the compatibility lab.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use latch_compat::{import, pages, recipe, results, summary, Lab};

#[derive(Parser)]
#[command(name = "latch-compat", version, about = "Check and publish the Latch compatibility lab")]
struct Cli {
    /// The lab's directory.
    #[arg(long, global = true, default_value = "compat")]
    compat: PathBuf,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Check the matrix, every result file and every recipe. One line per problem.
    Check,
    /// Count the entries by status, tier, adapter and wave.
    Summary {
        /// Print JSON.
        #[arg(long)]
        json: bool,
    },
    /// Write one Markdown page per entry, and an index.
    Pages {
        /// Directory to write to. Pages already there are overwritten; other files are left alone.
        #[arg(long)]
        out: PathBuf,
    },
    /// Build the matrix from the private planning sheet.
    Import {
        /// The sheet, exported as CSV. See the README of this crate for its columns.
        #[arg(long)]
        input: PathBuf,
        /// Where to write the matrix. The default is matrix.csv in the lab's directory.
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Print the JSON Schema of a result file.
    Schema {
        /// Print the one of a recipe instead.
        #[arg(long)]
        recipe: bool,
    },
    /// The recipes: how to test each tool.
    #[command(subcommand)]
    Recipe(RecipeCommand),
}

#[derive(Subcommand)]
enum RecipeCommand {
    /// One line per recipe.
    List,
    /// Print a recipe.
    Show {
        /// Id of the tool.
        tool: String,
    },
    /// Check only the recipes. `latch-compat check` does this too.
    Check,
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(code) => code,
        Err(message) => {
            eprintln!("latch-compat: {message}");
            ExitCode::from(2)
        }
    }
}

fn run(cli: Cli) -> Result<ExitCode, String> {
    match cli.command {
        Command::Check => {
            let lab = Lab::load(&cli.compat);
            if !lab.problems.is_empty() {
                return Ok(print_problems(&lab.problems));
            }
            let results: usize = lab.results.values().map(Vec::len).sum();
            println!("ok: {} entries, {results} result file(s), {} recipe(s)", lab.entries.len(), lab.recipes.len());
        }
        Command::Summary { json } => {
            let summary = summary::Summary::new(&load_clean(&cli.compat)?);
            if json {
                println!("{}", serde_json::to_string_pretty(&summary).map_err(|e| e.to_string())?);
            } else {
                print!("{}", summary.to_text());
            }
        }
        Command::Pages { out } => {
            let count = pages::write(&load_clean(&cli.compat)?, &out)?;
            println!("wrote {count} pages and index.md to {}", out.display());
        }
        Command::Import { input, out } => {
            let results = Lab::load(&cli.compat).results;
            let imported = import::import(&input, &results)?;
            let out = out.unwrap_or_else(|| cli.compat.join("matrix.csv"));
            std::fs::write(&out, imported.csv).map_err(|e| format!("{}: {e}", out.display()))?;
            print!("{}", imported.report);
        }
        Command::Schema { recipe: false } => print!("{}", results::json_schema()),
        Command::Schema { recipe: true } => print!("{}", recipe::json_schema()),
        Command::Recipe(command) => return run_recipe(&cli.compat, command),
    }
    Ok(ExitCode::SUCCESS)
}

fn run_recipe(compat: &std::path::Path, command: RecipeCommand) -> Result<ExitCode, String> {
    let path = compat.join("matrix.csv");
    let matrix = std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    let (recipes, problems) = recipe::load(compat, &latch_compat::matrix::parse(&matrix).0);
    match command {
        RecipeCommand::Check if problems.is_empty() => println!("ok: {} recipe(s)", recipes.len()),
        RecipeCommand::Check => return Ok(print_problems(&problems)),
        RecipeCommand::List => {
            for recipe in &recipes {
                let script = recipe.script.as_deref().unwrap_or("no script");
                println!("{:<16}{:<4}{:<10}{script}", recipe.tool, recipe.adapter.as_str(), recipe.state.as_str());
            }
            if !problems.is_empty() {
                eprintln!("{} problem(s), run `latch-compat recipe check`", problems.len());
            }
        }
        RecipeCommand::Show { tool } => match recipes.iter().find(|r| r.tool == tool) {
            Some(recipe) => print!("{}", recipe.to_text()),
            None => return Err(format!("no valid recipe `{tool}`; see `recipe list` and `recipe check`")),
        },
    }
    Ok(ExitCode::SUCCESS)
}

fn print_problems(problems: &[String]) -> ExitCode {
    problems.iter().for_each(|problem| println!("{problem}"));
    eprintln!("{} problem(s)", problems.len());
    ExitCode::FAILURE
}

/// Counts and pages are made only from a lab that passes `check`, so that a
/// wrong status is never published.
fn load_clean(compat: &std::path::Path) -> Result<Lab, String> {
    let lab = Lab::load(compat);
    match lab.problems.first() {
        None => Ok(lab),
        Some(first) => {
            Err(format!("the lab has {} problem(s), run `latch-compat check`; first: {first}", lab.problems.len()))
        }
    }
}
