//! `latch-compat`: the command-line tool of the compatibility lab.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use latch_compat::{import, pages, results, summary, Lab};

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
    /// Check the matrix and every result file. One line per problem.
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
    Schema,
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
                for problem in &lab.problems {
                    println!("{problem}");
                }
                eprintln!("{} problem(s)", lab.problems.len());
                return Ok(ExitCode::FAILURE);
            }
            println!("ok: {} entries, {} result file(s)", lab.entries.len(), lab.results.len());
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
        Command::Schema => print!("{}", results::json_schema()),
    }
    Ok(ExitCode::SUCCESS)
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
