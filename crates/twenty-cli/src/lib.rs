#![forbid(unsafe_code)]

//! CLI server and publisher library for `twenty`.

pub mod adapters;
pub mod cli;
mod domain;
mod http_client;
pub mod push;
pub mod serve;

use twenty_core::Error;

use crate::cli::{Cli, Command};

/// Executes a parsed CLI command.
pub async fn run(cli: Cli) -> Result<(), Error> {
    match cli.command {
        Command::Serve(args) => serve::run_serve(*args).await,
        Command::Push(args) => push::run_push(args).await,
        Command::Domain(args) => domain::run_domain(args).await,
    }
}
