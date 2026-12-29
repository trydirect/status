use anyhow::{anyhow, Context, Result};
use chrono::Utc;
// use clap::command;
// use nix::libc::segment_command_64;
use reqwest::header::{HeaderMap, HeaderValue, AUTHORIZATION, CONTENT_TYPE};
use reqwest::Client;
use serde::Serialize;
use serde_json::Value;
use std::time::Duration;
use tracing::{debug, trace};
use uuid::Uuid;

use crate::security::request_signer::compute_signature_base64;
use crate::security::token_provider::TokenProvider;
use crate::transport::retry::{signed_get_with_retry, signed_post_with_retry, RetryConfig};
use crate::transport::{Command, CommandError};

const TS_OVERRIDE_ENV: &str = "HTTP_POLLING_TS_OVERRIDE";
const REQUEST_ID_OVERRIDE_ENV: &str = "HTTP_POLLING_REQUEST_ID_OVERRIDE";

#[derive(Debug, Clone)]
pub struct PollResponse {
    pub command: Option<Command>,
    pub next_poll_secs: Option<u64>,
}

fn signing_meta() -> (i64, String) {
    let ts = std::env::var(TS_OVERRIDE_ENV)
        .ok()
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or_else(|| Utc::now().timestamp());

    let request_id =
        std::env::var(REQUEST_ID_OVERRIDE_ENV).unwrap_or_else(|_| Uuid::new_v4().to_string());

    (ts, request_id)
}

pub fn build_signed_headers(agent_id: &str, agent_token: &str, body: &[u8]) -> Result<HeaderMap> {
    let (ts, request_id) = signing_meta();
    let sig = compute_signature_base64(agent_token, body);

    debug!(
        agent_id = %agent_id,
        timestamp = %ts,
        request_id = %request_id,
        signature = %sig,
        "building signed HMAC headers"
    );

    let mut headers = HeaderMap::new();
    headers.insert("X-Agent-Id", HeaderValue::from_str(agent_id)?);
    headers.insert("X-Timestamp", HeaderValue::from_str(&ts.to_string())?);
    headers.insert("X-Request-Id", HeaderValue::from_str(&request_id)?);
    headers.insert("X-Agent-Signature", HeaderValue::from_str(&sig)?);

    let bearer = format!("Bearer {}", agent_token);
    headers.insert(AUTHORIZATION, HeaderValue::from_str(&bearer)?);

    Ok(headers)
}

async fn signed_get(
    client: &Client,
    url: &str,
    agent_id: &str,
    agent_token: &str,
    timeout: Duration,
) -> Result<reqwest::Response> {
    let headers = build_signed_headers(agent_id, agent_token, b"")?;

    trace!(
        url = %url,
        agent_id = %agent_id,
        timeout_secs = %timeout.as_secs(),
        "sending signed GET request"
    );

    client
        .get(url)
        .timeout(timeout)
        .headers(headers)
        .send()
        .await
        .context("long poll send")
}

async fn signed_post_json<T: Serialize>(
    client: &Client,
    url: &str,
    agent_id: &str,
    agent_token: &str,
    payload: &T,
) -> Result<reqwest::Response> {
    let body = serde_json::to_vec(payload).context("serialize json body")?;
    let headers = build_signed_headers(agent_id, agent_token, &body)?;

    client
        .post(url)
        .headers(headers)
        .header(CONTENT_TYPE, "application/json")
        .body(body)
        .send()
        .await
        .context("post send")
}

/// Long-poll the dashboard for a command.
/// Returns Some(Command) if available within timeout, else None.
pub async fn wait_for_command(
    base_url: &str,
    deployment_hash: &str,
    agent_id: &str,
    agent_token: &str,
    timeout_secs: u64,
    priority: Option<&str>,
) -> Result<PollResponse> {
    let url = build_wait_command_url(base_url, deployment_hash, timeout_secs, priority);

    debug!(
        url = %url,
        deployment_hash = %deployment_hash,
        timeout_secs = %timeout_secs,
        priority = ?priority,
        "initiating long-poll request to dashboard"
    );

    let client = create_http_client()?;
    let response =
        send_long_poll_request(&client, &url, agent_id, agent_token, timeout_secs).await?;

    handle_poll_response(response, &url).await
}

// --- Private helper functions ---

fn build_wait_command_url(
    base_url: &str,
    deployment_hash: &str,
    timeout_secs: u64,
    priority: Option<&str>,
) -> String {
    let mut url = format!(
        "{}/api/v1/agent/commands/wait/{}?timeout={}",
        base_url, deployment_hash, timeout_secs
    );

    if let Some(priority) = priority.filter(|value| !value.is_empty()) {
        url.push_str("&priority=");
        url.push_str(priority);
    }

    url
}

fn create_http_client() -> Result<Client> {
    Client::builder().build().context("building http client")
}

async fn send_long_poll_request(
    client: &Client,
    url: &str,
    agent_id: &str,
    agent_token: &str,
    timeout_secs: u64,
) -> Result<reqwest::Response> {
    signed_get(
        client,
        url,
        agent_id,
        agent_token,
        Duration::from_secs(timeout_secs + 5),
    )
    .await
}

// --- Log redaction -----------------------------------------------------------
//
// Command payloads are secret-bearing: `deploy_app` carries the rendered
// runtime env in `config_files[].content` and registry credentials in
// `registry_auth`. Response/report bodies must never reach the logs verbatim.

/// Keys whose values must never be logged verbatim: rendered runtime env,
/// config content and its previews, registry credentials, exec commands and
/// anything named like a credential.
fn is_sensitive_log_key(key: &str) -> bool {
    let key = key.to_ascii_lowercase();
    matches!(
        key.as_str(),
        "content"
            | "env_vars"
            | "registry_auth"
            | "token"
            | "secret"
            | "password"
            | "command"
            | "diff"
    ) || key.ends_with("_token")
        || key.ends_with("_secret")
        || key.ends_with("_password")
        || key.ends_with("_content")
        || key.ends_with("_preview")
}

/// Deep-copy `value` with every sensitive field replaced by `<redacted>`.
fn redact_sensitive_values(value: &Value) -> Value {
    match value {
        Value::Object(map) => Value::Object(
            map.iter()
                .map(|(key, nested)| {
                    let redacted = if is_sensitive_log_key(key) {
                        Value::String("<redacted>".to_string())
                    } else {
                        redact_sensitive_values(nested)
                    };
                    (key.clone(), redacted)
                })
                .collect(),
        ),
        Value::Array(items) => Value::Array(items.iter().map(redact_sensitive_values).collect()),
        other => other.clone(),
    }
}

/// Log-safe summary of a `/wait` response body: identity fields and sizes
/// only, never the payload itself.
fn command_body_summary(body_text: &str) -> String {
    let mut summary = format!("size={}", body_text.len());
    let Ok(value) = serde_json::from_str::<Value>(body_text) else {
        summary.push_str(" unparsable=true");
        return summary;
    };

    let Some(item) = value.get("item") else {
        summary.push_str(" item=missing");
        return summary;
    };
    let Some(item) = item.as_object() else {
        summary.push_str(" item=null");
        return summary;
    };

    for field in ["command_id", "type"] {
        if let Some(field_value) = item.get(field).and_then(Value::as_str) {
            summary.push(' ');
            summary.push_str(field);
            summary.push('=');
            summary.push_str(field_value);
        }
    }
    if let Some(parameters) = item.get("parameters") {
        if let Some(app_code) = parameters.get("app_code").and_then(Value::as_str) {
            summary.push_str(" app_code=");
            summary.push_str(app_code);
        }
        let param_count = parameters.as_object().map(|map| map.len()).unwrap_or(0);
        summary.push_str(&format!(" param_count={}", param_count));
    }
    summary
}

/// Redacted form of a `/wait` response body, for the opt-in payload dump.
fn redact_body_for_log(body_text: &str) -> String {
    match serde_json::from_str::<Value>(body_text) {
        Ok(value) => redact_sensitive_values(&value).to_string(),
        Err(_) => format!("<unparsable body size={}>", body_text.len()),
    }
}

/// Opt-in payload debugging (`COMMAND_PAYLOAD_DEBUG=1`): dumps the redacted
/// payload. Off by default — even redacted dumps are opt-in only.
fn payload_debug_enabled() -> bool {
    matches!(
        std::env::var("COMMAND_PAYLOAD_DEBUG").as_deref(),
        Ok("1") | Ok("true")
    )
}

async fn handle_poll_response(response: reqwest::Response, url: &str) -> Result<PollResponse> {
    let status_code = response.status().as_u16();
    debug!(
        status_code = %status_code,
        url = %url,
        "received response from /wait endpoint"
    );

    match status_code {
        200 => parse_command_from_response(response).await,
        204 => Ok(PollResponse {
            command: None,
            next_poll_secs: None,
        }),
        _ => handle_error_response(response, status_code, url)
            .await
            .map(|_| PollResponse {
                command: None,
                next_poll_secs: None,
            }),
    }
}

async fn parse_command_from_response(response: reqwest::Response) -> Result<PollResponse> {
    let body_text = response.text().await.context("read response body")?;
    // Never log the raw body: a deploy_app payload embeds rendered secrets
    // (config_files[].content) and registry credentials (stacker/BUGS.md).
    debug!(
        status_code = 200,
        summary = %command_body_summary(&body_text),
        "poll response: HTTP 200 with body"
    );
    if payload_debug_enabled() {
        debug!(
            payload = %redact_body_for_log(&body_text),
            "poll response payload (redacted, COMMAND_PAYLOAD_DEBUG)"
        );
    }

    let json_value: Value = serde_json::from_str(&body_text).context("parse command json")?;

    extract_command_from_json(json_value, &body_text)
}

fn extract_command_from_json(json_value: Value, body_text: &str) -> Result<PollResponse> {
    let next_poll_secs = extract_next_poll_secs(&json_value);

    // Stacker API returns commands wrapped in an "item" field
    let item = json_value.get("item");

    // Handle empty/null item
    let command_object = match item {
        Some(Value::Object(obj)) if !obj.is_empty() => obj,
        _ => {
            debug!(
                body_bytes = body_text.len(),
                "poll response: 200 but 'item' is null/missing - no command available"
            );
            return Ok(PollResponse {
                command: None,
                next_poll_secs,
            });
        }
    };

    // Validate required fields
    let command_id = validate_command_id(command_object, body_text)?;

    // Extract command fields
    let command_type = extract_field_or_default(command_object, "type", "unknown");
    let parameters = extract_parameters(command_object);
    let deployment_hash = extract_optional_string(command_object, "deployment_hash");
    let app_code = extract_app_code(&parameters);

    let command = Command {
        id: command_id.clone(),
        command_id,
        name: command_type,
        params: parameters,
        deployment_hash,
        app_code,
    };

    debug!(
        command_id = %command.command_id,
        command_name = %command.name,
        "poll response: command received from queue"
    );

    Ok(PollResponse {
        command: Some(command),
        next_poll_secs,
    })
}

fn extract_next_poll_secs(json_value: &Value) -> Option<u64> {
    json_value
        .get("meta")
        .and_then(|meta| meta.get("next_poll_secs"))
        .and_then(|value| {
            value
                .as_u64()
                .or_else(|| value.as_str().and_then(|s| s.parse::<u64>().ok()))
        })
}

fn validate_command_id(
    command_object: &serde_json::Map<String, Value>,
    body_text: &str,
) -> Result<String> {
    command_object
        .get("command_id")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .ok_or_else(|| {
            debug!(
                body_bytes = body_text.len(),
                "poll response: 200 but item has no 'command_id' field - treating as no command"
            );
            anyhow!("missing command_id field")
        })
}

fn extract_field_or_default(
    object: &serde_json::Map<String, Value>,
    field: &str,
    default: &str,
) -> String {
    object
        .get(field)
        .and_then(|v| v.as_str())
        .unwrap_or(default)
        .to_string()
}

fn extract_parameters(object: &serde_json::Map<String, Value>) -> Value {
    object
        .get("parameters")
        .cloned()
        .unwrap_or(Value::Object(serde_json::Map::new()))
}

fn extract_optional_string(object: &serde_json::Map<String, Value>, field: &str) -> Option<String> {
    object.get(field).and_then(|v| v.as_str()).map(String::from)
}

fn extract_app_code(parameters: &Value) -> Option<String> {
    parameters
        .get("app_code")
        .and_then(|v| v.as_str())
        .map(String::from)
}

async fn handle_error_response(
    response: reqwest::Response,
    status_code: u16,
    url: &str,
) -> Result<Option<Command>> {
    let error_body = response
        .text()
        .await
        .unwrap_or_else(|_| "<failed to read body>".to_string());

    debug!(
        status_code = %status_code,
        error_body = %error_body,
        url = %url,
        "poll response: unexpected HTTP status"
    );

    Err(anyhow!(
        "unexpected status: {} | body: {}",
        status_code,
        error_body
    ))
}

/// Report command result back to dashboard.
#[allow(clippy::too_many_arguments)]
pub async fn report_result(
    base_url: &str,
    agent_id: &str,
    agent_token: &str,
    command_id: &str,
    deployment_hash: &str,
    status: &str,
    result: &Option<serde_json::Value>,
    error: &Option<String>,
    errors: &Option<Vec<CommandError>>,
    completed_at: &str,
    executed_by: Option<&str>,
) -> Result<()> {
    let url = format!("{}/api/v1/agent/commands/report", base_url);

    let mut body = serde_json::Map::new();
    body.insert(
        "command_id".to_string(),
        serde_json::Value::String(command_id.to_string()),
    );
    body.insert(
        "deployment_hash".to_string(),
        serde_json::Value::String(deployment_hash.to_string()),
    );
    body.insert(
        "status".to_string(),
        serde_json::Value::String(status.to_string()),
    );
    body.insert(
        "completed_at".to_string(),
        serde_json::Value::String(completed_at.to_string()),
    );
    if let Some(executed_by) = executed_by {
        body.insert(
            "executed_by".to_string(),
            serde_json::Value::String(executed_by.to_string()),
        );
    }

    if let Some(res) = result {
        body.insert("result".to_string(), res.clone());
    }

    if let Some(err) = error {
        body.insert("error".to_string(), serde_json::Value::String(err.clone()));
    } else {
        body.insert("error".to_string(), serde_json::Value::Null);
    }

    if let Some(errs) = errors {
        body.insert(
            "errors".to_string(),
            serde_json::to_value(errs).context("Failed to encode command errors")?,
        );
    }

    debug!(
        url = %url,
        body = %redact_sensitive_values(&serde_json::Value::Object(body.clone())),
        "reporting command result to stacker"
    );

    let client = Client::new();
    let resp = signed_post_json(&client, &url, agent_id, agent_token, &body).await?;
    let status_code = resp.status();

    if status_code.is_success() {
        debug!(status_code = %status_code.as_u16(), "command result reported successfully");
        Ok(())
    } else {
        let error_body = resp
            .text()
            .await
            .unwrap_or_else(|_| "<failed to read body>".to_string());
        debug!(status_code = %status_code.as_u16(), error_body = %error_body, "command result report failed");
        Err(anyhow!(
            "report failed: {} | body: {}",
            status_code,
            error_body
        ))
    }
}

// ---- Retry-aware variants (use TokenProvider + automatic 401/403 refresh) ----

/// Long-poll for a command with automatic token refresh on 401/403.
pub async fn wait_for_command_with_retry(
    base_url: &str,
    deployment_hash: &str,
    agent_id: &str,
    token_provider: &TokenProvider,
    timeout_secs: u64,
    priority: Option<&str>,
) -> Result<PollResponse> {
    let url = build_wait_command_url(base_url, deployment_hash, timeout_secs, priority);
    let client = create_http_client()?;

    debug!(
        url = %url,
        deployment_hash = %deployment_hash,
        timeout_secs = %timeout_secs,
        "initiating long-poll with retry"
    );

    let config = RetryConfig::auth_only();
    let response = signed_get_with_retry(
        &client,
        &url,
        agent_id,
        token_provider,
        Duration::from_secs(timeout_secs + 5),
        &config,
    )
    .await?;

    handle_poll_response(response, &url).await
}

/// Report command result with automatic token refresh on 401/403.
#[allow(clippy::too_many_arguments)]
pub async fn report_result_with_retry(
    base_url: &str,
    agent_id: &str,
    token_provider: &TokenProvider,
    command_id: &str,
    deployment_hash: &str,
    status: &str,
    result: &Option<serde_json::Value>,
    error: &Option<String>,
    errors: &Option<Vec<CommandError>>,
    completed_at: &str,
    executed_by: Option<&str>,
) -> Result<()> {
    let url = format!("{}/api/v1/agent/commands/report", base_url);

    let mut body = serde_json::Map::new();
    body.insert("command_id".into(), Value::String(command_id.into()));
    body.insert(
        "deployment_hash".into(),
        Value::String(deployment_hash.into()),
    );
    body.insert("status".into(), Value::String(status.into()));
    body.insert("completed_at".into(), Value::String(completed_at.into()));
    if let Some(executed_by) = executed_by {
        body.insert("executed_by".into(), Value::String(executed_by.to_string()));
    }

    if let Some(res) = result {
        body.insert("result".into(), res.clone());
    }
    body.insert(
        "error".into(),
        error
            .as_ref()
            .map(|e| Value::String(e.clone()))
            .unwrap_or(Value::Null),
    );
    if let Some(errs) = errors {
        body.insert(
            "errors".into(),
            serde_json::to_value(errs).context("Failed to encode command errors")?,
        );
    }

    debug!(
        url = %url,
        body = %redact_sensitive_values(&serde_json::Value::Object(body.clone())),
        "reporting result with retry"
    );

    let client = Client::new();
    let config = RetryConfig::default();
    let resp =
        signed_post_with_retry(&client, &url, agent_id, token_provider, &body, &config).await?;
    let status_code = resp.status();

    if status_code.is_success() {
        debug!(status_code = %status_code.as_u16(), "command result reported successfully");
        Ok(())
    } else {
        let error_body = resp
            .text()
            .await
            .unwrap_or_else(|_| "<failed to read body>".to_string());
        Err(anyhow!(
            "report failed: {} | body: {}",
            status_code,
            error_body
        ))
    }
}

#[cfg(test)]
#[allow(clippy::await_holding_lock)]
mod tests {
    use super::*;
    use mockito::{Matcher, Server};
    use serde_json::json;
    use std::env;
    use std::sync::{Mutex, OnceLock};

    fn env_lock() -> &'static Mutex<()> {
        static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
        LOCK.get_or_init(|| Mutex::new(()))
    }

    #[tokio::test]
    async fn report_result_posts_payload() {
        let _guard = env_lock().lock().expect("env lock poisoned");
        env::set_var(TS_OVERRIDE_ENV, "1700000000");
        env::set_var(REQUEST_ID_OVERRIDE_ENV, "req-123");

        let mut server = Server::new_async().await;
        let base_url = server.url();
        let agent_id = "agent-123";
        let agent_token = "token-abc";
        let command_id = "cmd-1";
        let deployment_hash = "dep-hash-123";
        let status = "success";
        let result: Option<serde_json::Value> = None;
        let error = None;
        let errors: Option<Vec<CommandError>> = None;
        let completed_at = "2023-11-15T10:00:00Z";
        let executed_by = "compose_agent";

        let mut payload = serde_json::Map::new();
        payload.insert(
            "command_id".to_string(),
            serde_json::Value::String(command_id.to_string()),
        );
        payload.insert(
            "deployment_hash".to_string(),
            serde_json::Value::String(deployment_hash.to_string()),
        );
        payload.insert(
            "status".to_string(),
            serde_json::Value::String(status.to_string()),
        );
        payload.insert(
            "completed_at".to_string(),
            serde_json::Value::String(completed_at.to_string()),
        );
        payload.insert(
            "executed_by".to_string(),
            serde_json::Value::String(executed_by.to_string()),
        );
        if let Some(value) = result.clone() {
            payload.insert("result".to_string(), value);
        }
        payload.insert("error".to_string(), serde_json::Value::Null);
        if let Some(value) = errors.clone() {
            payload.insert("errors".to_string(), serde_json::to_value(value).unwrap());
        }

        let body = serde_json::to_vec(&payload).unwrap();
        let signature = compute_signature_base64(agent_token, &body);
        let ts = env::var(TS_OVERRIDE_ENV).unwrap();
        let req_id = env::var(REQUEST_ID_OVERRIDE_ENV).unwrap();
        let mock = server
            .mock("POST", "/api/v1/agent/commands/report")
            .match_header("X-Agent-Id", Matcher::Exact(agent_id.into()))
            .match_header(
                "Authorization",
                Matcher::Exact(format!("Bearer {}", agent_token)),
            )
            .match_header("X-Timestamp", Matcher::Exact(ts))
            .match_header("X-Request-Id", Matcher::Exact(req_id))
            .match_header("X-Agent-Signature", Matcher::Exact(signature))
            .match_body(Matcher::Exact(String::from_utf8(body.clone()).unwrap()))
            .with_status(200)
            .create_async()
            .await;

        report_result(
            &base_url,
            agent_id,
            agent_token,
            command_id,
            deployment_hash,
            status,
            &result,
            &error,
            &errors,
            completed_at,
            Some(executed_by),
        )
        .await
        .expect("report_result should succeed");
        mock.assert();
    }

    #[tokio::test]
    async fn report_result_includes_structured_errors() {
        let _guard = env_lock().lock().expect("env lock poisoned");
        env::set_var(TS_OVERRIDE_ENV, "1700000003");
        env::set_var(REQUEST_ID_OVERRIDE_ENV, "req-999");

        let mut server = Server::new_async().await;
        let base_url = server.url();
        let agent_id = "agent-123";
        let agent_token = "token-abc";
        let command_id = "cmd-2";
        let deployment_hash = "dep-hash-456";
        let status = "failed";
        let result = Some(json!({
            "type": "configure_proxy",
            "status": "error",
            "message": "NPM operation failed"
        }));
        let error = Some("NPM operation failed".to_string());
        let errors = Some(vec![CommandError {
            code: "npm_error".to_string(),
            message: "NPM operation failed".to_string(),
            details: Some("Failed to connect to NPM".to_string()),
        }]);
        let completed_at = "2023-11-15T10:05:00Z";
        let executed_by = None;

        let mut payload = serde_json::Map::new();
        payload.insert("command_id".to_string(), json!(command_id));
        payload.insert("deployment_hash".to_string(), json!(deployment_hash));
        payload.insert("status".to_string(), json!(status));
        payload.insert("completed_at".to_string(), json!(completed_at));
        payload.insert("result".to_string(), result.clone().unwrap());
        payload.insert("error".to_string(), json!(error.clone().unwrap()));
        payload.insert(
            "errors".to_string(),
            serde_json::to_value(errors.clone().unwrap()).unwrap(),
        );

        let body = serde_json::to_vec(&payload).unwrap();
        let signature = compute_signature_base64(agent_token, &body);
        let ts = env::var(TS_OVERRIDE_ENV).unwrap();
        let req_id = env::var(REQUEST_ID_OVERRIDE_ENV).unwrap();
        let mock = server
            .mock("POST", "/api/v1/agent/commands/report")
            .match_header("X-Agent-Id", Matcher::Exact(agent_id.into()))
            .match_header(
                "Authorization",
                Matcher::Exact(format!("Bearer {}", agent_token)),
            )
            .match_header("X-Timestamp", Matcher::Exact(ts))
            .match_header("X-Request-Id", Matcher::Exact(req_id))
            .match_header("X-Agent-Signature", Matcher::Exact(signature))
            .match_body(Matcher::Exact(String::from_utf8(body.clone()).unwrap()))
            .with_status(200)
            .create_async()
            .await;

        report_result(
            &base_url,
            agent_id,
            agent_token,
            command_id,
            deployment_hash,
            status,
            &result,
            &error,
            &errors,
            completed_at,
            executed_by,
        )
        .await
        .expect("report_result should succeed");
        mock.assert();
    }

    #[tokio::test]
    async fn report_result_with_retry_posts_executed_by() {
        let _guard = env_lock().lock().expect("env lock poisoned");
        env::set_var(TS_OVERRIDE_ENV, "1700000000");
        env::set_var(REQUEST_ID_OVERRIDE_ENV, "req-123-retry");

        let mut server = Server::new_async().await;
        let base_url = server.url();
        let agent_id = "agent-123";
        let agent_token = "token-abc";
        let token_provider =
            TokenProvider::new(agent_token.to_string(), None, "dep-hash-123".into());
        let command_id = "cmd-1";
        let deployment_hash = "dep-hash-123";
        let status = "success";
        let result: Option<serde_json::Value> = None;
        let error = None;
        let errors: Option<Vec<CommandError>> = None;
        let completed_at = "2023-11-15T10:00:00Z";
        let executed_by = "compose_agent";

        let mut payload = serde_json::Map::new();
        payload.insert(
            "command_id".into(),
            serde_json::Value::String(command_id.to_string()),
        );
        payload.insert(
            "deployment_hash".into(),
            serde_json::Value::String(deployment_hash.to_string()),
        );
        payload.insert(
            "status".into(),
            serde_json::Value::String(status.to_string()),
        );
        payload.insert(
            "completed_at".into(),
            serde_json::Value::String(completed_at.to_string()),
        );
        payload.insert(
            "executed_by".into(),
            serde_json::Value::String(executed_by.to_string()),
        );
        payload.insert("error".into(), serde_json::Value::Null);

        let body = serde_json::to_vec(&payload).unwrap();
        let signature = compute_signature_base64(agent_token, &body);
        let ts = env::var(TS_OVERRIDE_ENV).unwrap();
        let req_id = env::var(REQUEST_ID_OVERRIDE_ENV).unwrap();
        let mock = server
            .mock("POST", "/api/v1/agent/commands/report")
            .match_header("X-Agent-Id", Matcher::Exact(agent_id.into()))
            .match_header(
                "Authorization",
                Matcher::Exact(format!("Bearer {}", agent_token)),
            )
            .match_header("X-Timestamp", Matcher::Exact(ts))
            .match_header("X-Request-Id", Matcher::Exact(req_id))
            .match_header("X-Agent-Signature", Matcher::Exact(signature))
            .match_body(Matcher::Exact(String::from_utf8(body).unwrap()))
            .with_status(200)
            .create_async()
            .await;

        report_result_with_retry(
            &base_url,
            agent_id,
            &token_provider,
            command_id,
            deployment_hash,
            status,
            &result,
            &error,
            &errors,
            completed_at,
            Some(executed_by),
        )
        .await
        .expect("report_result_with_retry should succeed");
        mock.assert();
    }

    #[tokio::test]
    async fn wait_for_command_adds_hmac_headers() {
        let _guard = env_lock().lock().expect("env lock poisoned");
        env::set_var(TS_OVERRIDE_ENV, "1700000002");
        env::set_var(REQUEST_ID_OVERRIDE_ENV, "req-789");

        let mut server = Server::new_async().await;
        let base_url = server.url();
        let agent_id = "agent-123";
        let agent_token = "token-abc";
        let deployment = "dep-1";
        let priority = "normal";

        let signature = compute_signature_base64(agent_token, b"");
        let ts = env::var(TS_OVERRIDE_ENV).unwrap();
        let req_id = env::var(REQUEST_ID_OVERRIDE_ENV).unwrap();

        let path = format!(
            "/api/v1/agent/commands/wait/{}?timeout=30&priority={}",
            deployment, priority
        );

        let mock = server
            .mock("GET", path.as_str())
            .match_header("X-Agent-Id", Matcher::Exact(agent_id.into()))
            .match_header(
                "Authorization",
                Matcher::Exact(format!("Bearer {}", agent_token)),
            )
            .match_header("X-Timestamp", Matcher::Exact(ts))
            .match_header("X-Request-Id", Matcher::Exact(req_id))
            .match_header("X-Agent-Signature", Matcher::Exact(signature))
            .with_status(204)
            .create_async()
            .await;

        let result = wait_for_command(
            &base_url,
            deployment,
            agent_id,
            agent_token,
            30,
            Some(priority),
        )
        .await
        .expect("wait should succeed");

        assert!(result.command.is_none());
        mock.assert();
    }

    #[test]
    fn a_build_release_payload_is_logged_without_its_secrets() {
        let payload = serde_json::json!({
            "type": "build_release",
            "params": {
                "repo_url": "https://github.com/acme/shop",
                "git_token": "ghs_secret_token_value",
                "files": [{"path": "Dockerfile", "content": "FROM node:22 # inline secret"}],
                "env_vars": {"STRIPE_KEY": "sk_live_value"}
            }
        });
        let shown = redact_sensitive_values(&payload).to_string();
        for secret in ["ghs_secret_token_value", "inline secret", "sk_live_value"] {
            assert!(!shown.contains(secret), "{secret} leaked: {shown}");
        }
        assert!(shown.contains("https://github.com/acme/shop"), "{shown}");
    }

    #[test]
    fn build_wait_command_url_with_priority() {
        let url = build_wait_command_url("https://example.com", "dep-1", 30, Some("high"));
        assert_eq!(
            url,
            "https://example.com/api/v1/agent/commands/wait/dep-1?timeout=30&priority=high"
        );
    }

    #[test]
    fn build_wait_command_url_omits_priority_when_unset() {
        let url = build_wait_command_url("https://example.com", "dep-1", 60, None);
        assert_eq!(
            url,
            "https://example.com/api/v1/agent/commands/wait/dep-1?timeout=60"
        );
    }

    #[test]
    fn extract_next_poll_secs_from_numeric() {
        let json = json!({"meta": {"next_poll_secs": 30}});
        assert_eq!(extract_next_poll_secs(&json), Some(30));
    }

    #[test]
    fn extract_next_poll_secs_from_string() {
        let json = json!({"meta": {"next_poll_secs": "45"}});
        assert_eq!(extract_next_poll_secs(&json), Some(45));
    }

    #[test]
    fn extract_next_poll_secs_missing_meta() {
        let json = json!({"data": "something"});
        assert_eq!(extract_next_poll_secs(&json), None);
    }

    #[test]
    fn extract_next_poll_secs_missing_field() {
        let json = json!({"meta": {"other": 1}});
        assert_eq!(extract_next_poll_secs(&json), None);
    }

    #[test]
    fn extract_field_or_default_present() {
        let mut obj = serde_json::Map::new();
        obj.insert("type".to_string(), json!("restart"));
        assert_eq!(extract_field_or_default(&obj, "type", "unknown"), "restart");
    }

    #[test]
    fn extract_field_or_default_missing() {
        let obj = serde_json::Map::new();
        assert_eq!(extract_field_or_default(&obj, "type", "unknown"), "unknown");
    }

    #[test]
    fn extract_parameters_present() {
        let mut obj = serde_json::Map::new();
        obj.insert("parameters".to_string(), json!({"key": "value"}));
        let params = extract_parameters(&obj);
        assert_eq!(params["key"], "value");
    }

    #[test]
    fn extract_parameters_missing() {
        let obj = serde_json::Map::new();
        let params = extract_parameters(&obj);
        assert!(params.is_object());
        assert!(params.as_object().unwrap().is_empty());
    }

    #[test]
    fn extract_optional_string_present() {
        let mut obj = serde_json::Map::new();
        obj.insert("field".to_string(), json!("value"));
        assert_eq!(
            extract_optional_string(&obj, "field"),
            Some("value".to_string())
        );
    }

    #[test]
    fn extract_optional_string_missing() {
        let obj = serde_json::Map::new();
        assert_eq!(extract_optional_string(&obj, "field"), None);
    }

    #[test]
    fn extract_optional_string_non_string() {
        let mut obj = serde_json::Map::new();
        obj.insert("field".to_string(), json!(42));
        assert_eq!(extract_optional_string(&obj, "field"), None);
    }

    #[test]
    fn extract_app_code_from_params() {
        let params = json!({"app_code": "myapp", "other": "data"});
        assert_eq!(extract_app_code(&params), Some("myapp".to_string()));
    }

    #[test]
    fn extract_app_code_missing() {
        let params = json!({"other": "data"});
        assert_eq!(extract_app_code(&params), None);
    }

    #[test]
    fn extract_command_from_json_valid() {
        let json = json!({
            "item": {
                "command_id": "cmd-1",
                "type": "restart",
                "parameters": {"container": "nginx"},
                "deployment_hash": "dep-1",
            },
            "meta": {"next_poll_secs": 10}
        });
        let body = serde_json::to_string(&json).unwrap();
        let result = extract_command_from_json(json, &body).unwrap();

        assert!(result.command.is_some());
        let cmd = result.command.unwrap();
        assert_eq!(cmd.command_id, "cmd-1");
        assert_eq!(cmd.name, "restart");
        assert_eq!(cmd.deployment_hash, Some("dep-1".to_string()));
        assert_eq!(result.next_poll_secs, Some(10));
    }

    #[test]
    fn extract_command_from_json_null_item() {
        let json = json!({"item": null});
        let body = serde_json::to_string(&json).unwrap();
        let result = extract_command_from_json(json, &body).unwrap();

        assert!(result.command.is_none());
    }

    #[test]
    fn extract_command_from_json_empty_item() {
        let json = json!({"item": {}});
        let body = serde_json::to_string(&json).unwrap();
        let result = extract_command_from_json(json, &body).unwrap();

        assert!(result.command.is_none());
    }

    #[test]
    fn extract_command_from_json_missing_command_id() {
        let json = json!({
            "item": {
                "type": "restart",
                "parameters": {}
            }
        });
        let body = serde_json::to_string(&json).unwrap();
        let result = extract_command_from_json(json, &body);

        assert!(result.is_err());
    }

    #[test]
    fn validate_command_id_present() {
        let mut obj = serde_json::Map::new();
        obj.insert("command_id".to_string(), json!("cmd-1"));
        let result = validate_command_id(&obj, "body");
        assert_eq!(result.unwrap(), "cmd-1");
    }

    #[test]
    fn validate_command_id_missing() {
        let obj = serde_json::Map::new();
        let result = validate_command_id(&obj, "body");
        assert!(result.is_err());
    }

    // Log redaction (BUGS.md): command payloads carry rendered secrets and
    // registry credentials — none of them may reach the logs verbatim.

    #[test]
    fn redact_sensitive_values_masks_the_per_run_backup_token() {
        // Decision B4: a `backup` command carries a short-lived storage token.
        let payload = json!({
            "item": {
                "command_id": "cmd-1",
                "type": "backup",
                "parameters": {
                    "action": "dump",
                    "run_id": 7,
                    "backup_token": "eyJ-per-run-storage-token",
                    "plan": {"upload": {"auth": {"type": "bearer", "token_env": "BACKUP_TOKEN"}}}
                }
            }
        });
        let shown = redact_sensitive_values(&payload).to_string();
        assert!(!shown.contains("eyJ-per-run-storage-token"), "{shown}");
        assert!(shown.contains("BACKUP_TOKEN"), "{shown}");
    }

    #[test]
    fn redact_sensitive_values_masks_secret_bearing_fields() {
        let payload = json!({
            "item": {
                "command_id": "cmd-1",
                "type": "deploy_app",
                "parameters": {
                    "app_code": "blog",
                    "config_files": [
                        { "destination_path": "blog/docker/prod/.env", "content": "SECRET_KEY=content-secret" }
                    ],
                    "env_vars": { "API_TOKEN": "env-secret" },
                    "registry_auth": { "username": "bot", "password": "registry-secret" },
                    "vault_token": "token-secret",
                    "image": "nginx:latest"
                }
            }
        });

        let redacted = redact_sensitive_values(&payload).to_string();

        assert!(
            !redacted.contains("content-secret"),
            "content leaked: {redacted}"
        );
        assert!(
            !redacted.contains("env-secret"),
            "env_vars leaked: {redacted}"
        );
        assert!(
            !redacted.contains("registry-secret"),
            "registry_auth leaked: {redacted}"
        );
        assert!(
            !redacted.contains("token-secret"),
            "*_token leaked: {redacted}"
        );
        assert!(redacted.contains("<redacted>"));
        assert!(
            redacted.contains("cmd-1") && redacted.contains("nginx:latest"),
            "non-sensitive fields must survive: {redacted}"
        );
    }

    #[test]
    fn redact_sensitive_values_masks_config_previews_and_content_fields() {
        // config_diff carries the first 500 chars of Vault/deployed config
        // content in `vault_preview`/`deployed_preview` (stacker.rs) — the
        // same secret class as `config_files[].content`.
        let payload = json!({
            "result": {
                "type": "config_diff",
                "configs": [{
                    "app_code": "blog",
                    "destination_path": "blog/.env",
                    "diff": {
                        "vault_lines": 12,
                        "vault_preview": "SECRET_KEY=preview-secret",
                        "deployed_preview": "OLD_KEY=deployed-secret"
                    }
                }]
            },
            "config_content": "apply-config-secret",
            "compose_content": "compose-content-secret",
            "command": "mysql -pexec-secret"
        });

        let redacted = redact_sensitive_values(&payload).to_string();

        for secret in [
            "preview-secret",
            "deployed-secret",
            "apply-config-secret",
            "compose-content-secret",
            "exec-secret",
        ] {
            assert!(!redacted.contains(secret), "{secret} leaked: {redacted}");
        }
        assert!(
            redacted.contains("blog") && redacted.contains("blog/.env"),
            "identity must survive: {redacted}"
        );
    }

    #[test]
    fn command_body_summary_reports_identity_fields_without_payload() {
        let body = json!({
            "item": {
                "command_id": "cmd-42",
                "type": "deploy_app",
                "parameters": {
                    "app_code": "blog",
                    "config_files": [{ "content": "SECRET_KEY=summary-secret" }]
                }
            },
            "meta": { "next_poll_secs": 30 }
        })
        .to_string();

        let summary = command_body_summary(&body);

        assert!(summary.contains("command_id=cmd-42"));
        assert!(summary.contains("type=deploy_app"));
        assert!(summary.contains("app_code=blog"));
        assert!(summary.contains("param_count=2"));
        assert!(summary.contains("size="));
        assert!(
            !summary.contains("summary-secret"),
            "payload leaked: {summary}"
        );
    }

    #[test]
    fn redact_body_for_log_masks_secrets_and_handles_unparsable_bodies() {
        let body = r#"{"item": {"command_id": "cmd-1", "type": "deploy_app", "parameters": {"registry_auth": {"password": "dump-secret"}}}}"#;
        let logged = redact_body_for_log(body);
        assert!(!logged.contains("dump-secret"), "payload leaked: {logged}");

        let unparsable = redact_body_for_log("not json");
        assert!(unparsable.contains("size=8"), "got: {unparsable}");
    }
}
