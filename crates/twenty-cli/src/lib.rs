#![forbid(unsafe_code)]

//! CLI publisher and local workerd dev runner library for `twenty`.

pub mod cli;
pub mod dev;
mod domain;
mod http_client;
pub mod push;

use twenty_core::Error;

use crate::cli::{Cli, Command};

/// Executes a parsed CLI command.
pub async fn run(cli: Cli) -> Result<(), Error> {
    match cli.command {
        Command::Dev(args) => dev::run_dev(&args),
        Command::Push(args) => push::run_push(args).await,
        Command::Domain(args) => domain::run_domain(args).await,
    }
}
