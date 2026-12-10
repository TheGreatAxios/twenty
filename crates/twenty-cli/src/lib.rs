#![forbid(unsafe_code)]

//! CLI publisher and local workerd dev runner library for `twenty`.

pub mod cli;
mod commands;
mod credentials;
pub mod dev;
mod domain;
mod http_client;
mod oauth;
pub mod push;

use std::process::ExitCode;

use squelch::{Squelch, SquelchError};
use twenty_core::Error;

use crate::cli::{Cli, Command, DbCommand, TokenCommand};

pub(crate) fn to_squelch_error(err: Error) -> SquelchError {
    match err {
        Error::InvalidInput(msg) | Error::InvalidConfig(msg) => SquelchError::invalid_input(msg),
        Error::Unauthorized(msg) => SquelchError::new("UNAUTHORIZED", msg)
            .with_exit_code(3)
            .with_cta("twenty login <url>", "Authenticate via browser OAuth PKCE"),
        Error::Forbidden(msg) => SquelchError::new("FORBIDDEN", msg).with_exit_code(4),
        Error::NotFound(msg) => SquelchError::new("NOT_FOUND", msg).with_exit_code(5),
        Error::PayloadTooLarge { size, max } => SquelchError::new(
            "PAYLOAD_TOO_LARGE",
            format!("payload size {size} bytes exceeds maximum {max} bytes"),
        )
        .with_exit_code(2),
        other => SquelchError::new("API_ERROR", other.to_string()).with_exit_code(1),
    }
}

fn command_name(command: &Command) -> &'static str {
    match command {
        Command::Dev(_) => "twenty dev",
        Command::Push(_) => "twenty push",
        Command::Domain(args) => domain::domain_command_name(args),
        Command::Login(_) => "twenty login",
        Command::Logout(_) => "twenty logout",
        Command::Whoami(_) => "twenty whoami",
        Command::Token(args) => commands::token_command_name(args),
        Command::List(_) => "twenty list",
        Command::Delete(_) => "twenty delete",
        Command::Sign(_) => "twenty sign",
        Command::Db(args) => commands::db_command_name(args),
    }
}

/// Executes a parsed CLI command, emitting formatted output and returning the process exit code.
pub async fn run(cli: Cli) -> ExitCode {
    let io = Squelch::new(&cli.squelch, command_name(&cli.command));
    match cli.command {
        Command::Dev(args) => match dev::run_dev(&args) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => io.emit_error(&to_squelch_error(err)),
        },
        Command::Push(args) => push::run_push(&io, args).await,
        Command::Domain(args) => domain::run_domain(&io, args).await,
        Command::Login(args) => {
            let res = oauth::run_login(args).await.map_err(to_squelch_error);
            io.finish(res, commands::render_login_human)
        }
        Command::Logout(args) => {
            let res = commands::run_logout(&args).map_err(to_squelch_error);
            io.finish(res, commands::render_logout_human)
        }
        Command::Whoami(args) => {
            let res = commands::run_whoami(&args).await.map_err(to_squelch_error);
            io.finish(res, commands::render_whoami_human)
        }
        Command::List(args) => {
            let res = commands::run_list(&args).await.map_err(to_squelch_error);
            io.finish(res, |docs| commands::render_list_human(docs))
        }
        Command::Delete(args) => {
            let res = commands::run_delete(&args).await.map_err(to_squelch_error);
            io.finish(res, commands::render_delete_human)
        }
        Command::Sign(args) => {
            let res = commands::run_sign(&args).await.map_err(to_squelch_error);
            io.finish(res, commands::render_sign_human)
        }
        Command::Token(args) => match args.command {
            TokenCommand::Create(cmd) => {
                let res = commands::run_token_create(&cmd)
                    .await
                    .map_err(to_squelch_error);
                io.finish(res, commands::render_token_create_human)
            }
            TokenCommand::List(cmd) => {
                let res = commands::run_token_list(&cmd)
                    .await
                    .map_err(to_squelch_error);
                io.finish(res, commands::render_token_list_human)
            }
            TokenCommand::Revoke(cmd) => {
                let res = commands::run_token_revoke(&cmd)
                    .await
                    .map_err(to_squelch_error);
                io.finish(res, commands::render_token_revoke_human)
            }
        },
        Command::Db(args) => match args.command {
            DbCommand::List(cmd) => {
                let res = commands::run_db_list(&cmd).await.map_err(to_squelch_error);
                io.finish(res, commands::render_db_list_human)
            }
            DbCommand::Get(cmd) => {
                let res = commands::run_db_get(&cmd).await.map_err(to_squelch_error);
                io.finish(res, commands::render_db_get_human)
            }
            DbCommand::Put(cmd) => {
                let res = commands::run_db_put(&cmd).await.map_err(to_squelch_error);
                io.finish(res, commands::render_db_put_human)
            }
            DbCommand::Delete(cmd) => {
                let res = commands::run_db_delete(&cmd)
                    .await
                    .map_err(to_squelch_error);
                io.finish(res, commands::render_db_delete_human)
            }
        },
    }
}
