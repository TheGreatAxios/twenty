use serde::{Deserialize, Serialize};
use twenty_core::{Domain, DomainBinding, DomainStatus, Error};

use crate::cli::{DomainAddArgs, DomainArgs, DomainCommand, DomainListArgs, DomainTargetArgs};
use crate::http_client::{decode_json_response, prepare_client};

#[derive(Debug, Serialize)]
struct RequestDomainPayload<'a> {
    domain: &'a Domain,
}

#[derive(Debug, Deserialize)]
struct RequestDomainResponse {
    binding: DomainBinding,
    txt_host: String,
    txt_value: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ListDomainsResponse {
    domains: Vec<DomainBinding>,
}

#[derive(Debug, Deserialize)]
struct VerifyDomainResponse {
    binding: DomainBinding,
}

#[derive(Debug, Deserialize)]
struct DeleteDomainResponse {
    deleted: bool,
}

/// Executes `twenty domain <add|verify|list|remove>`.
pub(crate) async fn run_domain(args: DomainArgs) -> Result<(), Error> {
    match args.command {
        DomainCommand::Add(cmd) => run_add(cmd).await,
        DomainCommand::Verify(cmd) => run_verify(cmd).await,
        DomainCommand::List(cmd) => run_list(cmd).await,
        DomainCommand::Remove(cmd) => run_remove(cmd).await,
    }
}

async fn run_add(args: DomainAddArgs) -> Result<(), Error> {
    let resp = add_domain(&args).await?;
    println!(
        "Domain {} bound to '{}' (pending verification).",
        resp.binding.domain, resp.binding.slug
    );
    if let Some(txt_value) = resp.txt_value {
        println!("Add this DNS TXT record:");
        println!("  {} TXT \"{}\"", resp.txt_host, txt_value);
        println!("Then run:");
        println!("  twenty domain verify {}", resp.binding.domain);
    }
    Ok(())
}

async fn run_verify(args: DomainTargetArgs) -> Result<(), Error> {
    let resp = verify_domain(&args).await?;
    let status = status_label(&resp.binding.state);
    println!(
        "{}: {} -> {}",
        status, resp.binding.domain, resp.binding.slug
    );
    Ok(())
}

async fn run_list(args: DomainListArgs) -> Result<(), Error> {
    let resp = list_domains(&args).await?;
    if resp.domains.is_empty() {
        println!("No custom domains bound to '{}'.", args.slug);
        return Ok(());
    }
    for binding in resp.domains {
        println!("{}\t{}", binding.domain, status_label(&binding.state));
    }
    Ok(())
}

async fn run_remove(args: DomainTargetArgs) -> Result<(), Error> {
    let resp = remove_domain(&args).await?;
    if resp.deleted {
        println!("Removed custom domain '{}'.", args.domain);
    } else {
        println!("Custom domain '{}' was not found.", args.domain);
    }
    Ok(())
}

async fn add_domain(args: &DomainAddArgs) -> Result<RequestDomainResponse, Error> {
    let (server_base, token, client) = prepare_client(&args.client)?;
    let endpoint = format!("{server_base}/api/docs/{}/domains", args.slug);
    let payload = RequestDomainPayload {
        domain: &args.domain,
    };
    let resp = client
        .post(&endpoint)
        .bearer_auth(token)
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
        .bearer_auth(token)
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
        .bearer_auth(token)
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
        .bearer_auth(token)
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
