use std::process::ExitCode;

use anyhow::{bail, Context};
use kongchi_core::{KongchiConfig, Paths};
use serde_json::{json, Value};

use crate::cli::{BrokerCli, BrokerCommand, BrokerHttpArgs};

pub async fn run(cli: BrokerCli) -> anyhow::Result<ExitCode> {
    let (http, method, path, body) = match cli.command {
        BrokerCommand::Keygen { file } => {
            // S-01: user-facing entry point for broker encryption keys;
            // generates a high-entropy 0600 key file when missing.
            let paths = Paths::discover();
            let path = file.unwrap_or_else(|| paths.config_dir.join("broker.key"));
            crate::commands::daemon::secrets_config::load_or_generate_key_file(&path)
                .with_context(|| format!("preparing broker key file {}", path.display()))?;
            println!("broker key file ready: {}", path.display());
            return Ok(ExitCode::SUCCESS);
        }
        BrokerCommand::Encrypt {
            file,
            key_file,
            output,
        } => {
            let output = output.unwrap_or_else(|| file.with_extension("json.enc"));
            crate::broker::encrypt_file(&file, &key_file, &output)?;
            println!("encrypted: {}", output.display());
            return Ok(ExitCode::SUCCESS);
        }
        BrokerCommand::Hosts(http) => (http, reqwest::Method::GET, "/v1/hosts".to_owned(), None),
        BrokerCommand::Providers(http) => {
            (http, reqwest::Method::GET, "/v1/providers".to_owned(), None)
        }
        BrokerCommand::Requests(http) => {
            (http, reqwest::Method::GET, "/v1/requests".to_owned(), None)
        }
        BrokerCommand::Disable { http, name } => (
            http,
            reqwest::Method::POST,
            format!("/v1/hosts/{name}/disable"),
            None,
        ),
        BrokerCommand::Enable { http, name } => (
            http,
            reqwest::Method::POST,
            format!("/v1/hosts/{name}/enable"),
            None,
        ),
        BrokerCommand::Rotate { http, name } => (
            http,
            reqwest::Method::POST,
            format!("/v1/hosts/{name}/rotate"),
            None,
        ),
        BrokerCommand::SetProviders {
            http,
            name,
            providers,
        } => (
            http,
            reqwest::Method::POST,
            format!("/v1/hosts/{name}/providers"),
            Some(json!({ "providers": providers })),
        ),
    };
    let (base, token, client) = endpoint(http)?;
    let mut request = client
        .request(method, format!("{base}{path}"))
        .bearer_auth(token);
    if let Some(body) = body {
        request = request.json(&body);
    }
    let response = request
        .send()
        .await
        .with_context(|| format!("{base}{path}"))?;
    let status = response.status();
    let value: Value = response.json().await.unwrap_or(Value::Null);
    if !status.is_success() {
        bail!("broker request failed ({status}): {value}");
    }
    println!("{}", serde_json::to_string_pretty(&value)?);
    Ok(ExitCode::SUCCESS)
}

pub(crate) fn tls_client(
    ca_cert: Option<&std::path::Path>,
    client_cert: Option<&std::path::Path>,
    client_key: Option<&std::path::Path>,
) -> anyhow::Result<reqwest::Client> {
    let mut builder = reqwest::Client::builder();
    if let Some(ca) = ca_cert {
        let pem = std::fs::read(ca)
            .with_context(|| format!("reading CA certificate {}", ca.display()))?;
        builder = builder.add_root_certificate(
            reqwest::Certificate::from_pem(&pem).context("building CA certificate")?,
        );
    }
    match (client_cert, client_key) {
        (Some(cert), Some(key)) => {
            let mut pem = std::fs::read(cert)
                .with_context(|| format!("reading client certificate {}", cert.display()))?;
            pem.extend(
                std::fs::read(key)
                    .with_context(|| format!("reading client private key {}", key.display()))?,
            );
            builder = builder.identity(
                reqwest::Identity::from_pem(&pem).context("building client TLS identity")?,
            );
        }
        (None, None) => {}
        _ => bail!("--client-cert and --client-key must be set together"),
    }
    builder.build().context("building broker client")
}

fn endpoint(http: BrokerHttpArgs) -> anyhow::Result<(String, String, reqwest::Client)> {
    let paths = Paths::discover();
    let config_path = paths.config_file();
    let (config, _) = KongchiConfig::load_or_default(&config_path)
        .with_context(|| format!("reading {}", config_path.display()))?;
    let url = http.url.unwrap_or_else(|| {
        config
            .broker
            .public_url
            .clone()
            .unwrap_or_else(|| format!("http://{}", config.broker.bind))
    });
    let token = http
        .token
        .context("broker admin token is required (--token or KONGCHI_BROKER_ADMIN_TOKEN)")?;
    let client = tls_client(
        http.ca_cert.as_deref(),
        http.client_cert.as_deref(),
        http.client_key.as_deref(),
    )?;
    Ok((url.trim_end_matches('/').to_owned(), token, client))
}
