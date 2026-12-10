use std::fmt::Write as _;
use std::process::ExitCode;

use serde::{Deserialize, Serialize};
use squelch::Squelch;
use twenty_core::{Domain, DomainBinding, DomainStatus, Error};

use crate::cli::{DomainAddArgs, DomainArgs, DomainCommand, DomainListArgs, DomainTargetArgs};
use crate::http_client::{decode_json_response, prepare_client};
use crate::to_squelch_error;

#[derive(Debug, Serialize)]
struct RequestDomainPayload<'a> {
    domain: &'a Domain,
}

#[derive(Debug, Serialize, Deserialize)]
struct RequestDomainResponse {
    binding: DomainBinding,
    txt_host: String,
    txt_value: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
struct ListDomainsResponse {
    domains: Vec<DomainBinding>,
}

#[derive(Debug, Serialize, Deserialize)]
struct VerifyDomainResponse {
    binding: DomainBinding,
}

#[derive(Debug, Serialize, Deserialize)]
struct DeleteDomainResponse {
    deleted: bool,
}

pub(crate) fn domain_command_name(args: &DomainArgs) -> &'static str {
    match args.command {
        DomainCommand::Add(_) => "twenty domain add",
        DomainCommand::Verify(_) => "twenty domain verify",
        DomainCommand::List(_) => "twenty domain list",
        DomainCommand::Remove(_) => "twenty domain remove",
    }
}

/// Executes `twenty domain <add|verify|list|remove>`.
pub(crate) async fn run_domain(io: &Squelch, args: DomainArgs) -> ExitCode {
    match args.command {
        DomainCommand::Add(cmd) => {
            let res = add_domain(&cmd).await.map_err(to_squelch_error);
            io.finish(res, render_add_human)
        }
        DomainCommand::Verify(cmd) => {
            let res = verify_domain(&cmd).await.map_err(to_squelch_error);
            io.finish(res, render_verify_human)
        }
        DomainCommand::List(cmd) => {
            let slug = cmd.slug.to_string();
            let res = list_domains(&cmd).await.map_err(to_squelch_error);
            io.finish(res, |resp| render_list_human(&slug, resp))
        }
        DomainCommand::Remove(cmd) => {
            let domain = cmd.domain.to_string();
            let res = remove_domain(&cmd).await.map_err(to_squelch_error);
            io.finish(res, |resp| render_remove_human(&domain, resp))
        }
    }
}

fn render_add_human(resp: &RequestDomainResponse) -> String {
    let mut out = format!(
        "Domain {} bound to '{}' (pending verification).",
        resp.binding.domain, resp.binding.slug
    );
    if let Some(txt_value) = &resp.txt_value {
        let _ = write!(
            out,
            "\nAdd this DNS TXT record:\n  {} TXT \"{}\"\nThen run:\n  twenty domain verify {}",
            resp.txt_host, txt_value, resp.binding.domain
        );
    }
    out
}

fn render_verify_human(resp: &VerifyDomainResponse) -> String {
    let status = status_label(&resp.binding.state);
    format!("{status}: {} -> {}", resp.binding.domain, resp.binding.slug)
}

fn render_list_human(slug: &str, resp: &ListDomainsResponse) -> String {
    if resp.domains.is_empty() {
        return format!("No custom domains bound to '{slug}'.");
    }
    let mut out = String::new();
    for binding in &resp.domains {
        let _ = writeln!(out, "{}\t{}", binding.domain, status_label(&binding.state));
    }
    out.trim_end().to_string()
}

fn render_remove_human(domain: &str, resp: &DeleteDomainResponse) -> String {
    if resp.deleted {
        format!("Removed custom domain '{domain}'.")
    } else {
        format!("Custom domain '{domain}' was not found.")
    }
}

async fn add_domain(args: &DomainAddArgs) -> Result<RequestDomainResponse, Error> {
    let (server_base, token, client) = prepare_client(&args.client)?;
    let endpoint = format!("{server_base}/api/docs/{}/domains", args.slug);
    let payload = RequestDomainPayload {
        domain: &args.domain,
    };
    let resp = client
        .post(&endpoint)
        .bearer_auth(&token)
        .json(&payload)
        .send()
        .await
        .map_err(|err| Error::Storage(format!("domain add request failed: {err}")))?;
    decode_json_response(resp, "domain add").await
}

async fn verify_domain(args: &DomainTargetArgs) -> Result<VerifyDomainResponse, Error> {
    let (server_base, token, client) = prepare_client(&args.client)?;
    let endpoint = format!("{server_base}/api/domains/{}/verify", args.domain);
    let resp = client
        .post(&endpoint)
        .bearer_auth(&token)
        .send()
        .await
        .map_err(|err| Error::Storage(format!("domain verify request failed: {err}")))?;
    decode_json_response(resp, "domain verify").await
}

async fn list_domains(args: &DomainListArgs) -> Result<ListDomainsResponse, Error> {
    let (server_base, token, client) = prepare_client(&args.client)?;
    let endpoint = format!("{server_base}/api/docs/{}/domains", args.slug);
    let resp = client
        .get(&endpoint)
        .bearer_auth(&token)
        .send()
        .await
        .map_err(|err| Error::Storage(format!("domain list request failed: {err}")))?;
    decode_json_response(resp, "domain list").await
}

async fn remove_domain(args: &DomainTargetArgs) -> Result<DeleteDomainResponse, Error> {
    let (server_base, token, client) = prepare_client(&args.client)?;
    let endpoint = format!("{server_base}/api/domains/{}", args.domain);
    let resp = client
        .delete(&endpoint)
        .bearer_auth(&token)
        .send()
        .await
        .map_err(|err| Error::Storage(format!("domain remove request failed: {err}")))?;
    decode_json_response(resp, "domain remove").await
}

fn status_label(status: &DomainStatus) -> &'static str {
    match status {
        DomainStatus::Pending { .. } => "pending",
        DomainStatus::Verified { .. } => "verified",
    }
}
