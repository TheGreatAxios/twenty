#![forbid(unsafe_code)]

use std::process::ExitCode;

use twenty_cli::cli::Cli;

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let cli = squelch::parse::<Cli>();
    twenty_cli::run(cli).await
}
