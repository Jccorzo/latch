//! The compatibility lab: reads `compat/matrix.csv`, `compat/results/`
//! and `compat/recipes/`, checks them, counts them and turns them into integration pages.
//!
//! The one rule everything here serves: an entry has no status other than
//! `not_tested` unless a result file earns it.

pub mod check;
pub mod evidence;
pub mod import;
pub mod matrix;
pub mod pages;
pub mod private_text;
pub mod recipe;
pub mod results;
pub mod scenarios;
pub mod summary;

pub use check::Lab;
