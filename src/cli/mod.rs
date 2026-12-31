// SPDX-License-Identifier: AGPL-3.0-only

//! Command-line argument parsing, help rendering, and shell completion generation.

mod app;
mod arg;
mod completion;
mod matches;
mod parser;

pub use app::App;
pub use arg::Arg;
pub use completion::{Shell, generate_completion};
pub use matches::ArgMatches;
pub use parser::{ErrorKind, suggest_closest};
