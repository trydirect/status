//! # Vault Client - Secure Secret Management for Status Panel Agents
//!
//! ## Security Architecture Overview
//!
//! This module implements a secure client for HashiCorp Vault, providing:
//!
//! 1. **Per-Deployment Token Isolation**: Each deployment (identified by `deployment_hash`)
//!    has its own dedicated Vault path, ensuring tenant isolation. A compromised agent
//!    on one deployment cannot access secrets from other deployments.
//!
//! 2. **Principle of Least Privilege**: Vault tokens are scoped to specific paths
//!    using Vault policies. Status Panel agents only have access to:
//!    - `{prefix}/{deployment_hash}/*` - Their own deployment's secrets
//!    - This prevents lateral movement between deployments if an agent is compromised.
//!
//! 3. **Short-Lived Credentials**: Agent tokens stored in Vault can have TTLs,
//!    requiring periodic renewal. This limits the window of exposure if a token
//!    is leaked or an agent is compromised.
//!
//! 4. **Secrets Never in Git or Logs**: Configuration files containing sensitive
//!    data (database passwords, API keys) are stored encrypted in Vault and
//!    fetched at deployment time, never committed to source control.
//!
//! 5. **Audit Trail**: All Vault accesses are logged by Vault's audit backend,
//!    providing forensic capabilities for security incidents.
//!
//! ## Path Structure
//!
//! ```text
//! {VAULT_AGENT_PATH_PREFIX}/
//! └── {deployment_hash}/
//!     ├── status_panel_token     # Agent authentication token
//!     ├── compose_agent_token    # Docker Compose agent token
//!     └── apps/
//!         ├── {app_name_1}/
//!         │   └── config         # App configuration (env vars, docker-compose, etc.)
//!         └── {app_name_2}/
//!             └── config
//! ```
//!
//! ## Why Per-Deployment Tokens?
//!
//! - **Blast Radius Limitation**: If one deployment's token is compromised,
//!   only that deployment's secrets are exposed, not the entire platform.
//! - **Revocation Granularity**: Individual deployments can be revoked without
//!   affecting other customers/deployments.
//! - **Compliance**: Many security frameworks (SOC2, ISO 27001) require
//!   tenant isolation and audit trails for secret access.

use anyhow::{Context, Result};
use async_trait::async_trait;
use reqwest::{Certificate, Client, ClientBuilder, Identity, StatusCode};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;
use thiserror::Error;
use tracing::{debug, info, warn};
use zeroize::Zeroize;

// =============================================================================
// Vault Response Types
// =============================================================================
// These structures accept the documented Vault KV v1 shape and the older KV v2
// test fixture shape without logging secret contents.

/// Vault KV response envelope for token fetch.
/// Security Note: Token responses are parsed strictly to prevent injection attacks.
#[derive(Debug, Deserialize)]
struct VaultKvResponse {
    #[serde(default)]
    data: VaultKvData,
}

/// Vault KV data wrapper - inner layer of the response envelope.
#[derive(Debug, Deserialize, Default)]
struct VaultKvData {
    #[serde(default)]
    data: VaultTokenData,
}

/// Token data extracted from Vault KV store.
/// Security Note: The token field is Option to gracefully handle missing/empty secrets.
#[derive(Debug, Deserialize, Default)]
struct VaultTokenData {
    token: Option<String>,
}

#[derive(Debug, Deserialize, Default)]
struct VaultLookupSelfResponse {
    #[serde(default)]
    data: VaultLookupSelfData,
}

#[derive(Debug, Deserialize, Default)]
struct VaultLookupSelfData {
    ttl: Option<u64>,
}

#[derive(Debug, Deserialize, Default)]
struct VaultNpmSecretEnvelope {
    #[serde(default)]
    data: serde_json::Value,
}

#[derive(Debug, Deserialize, Default)]
struct VaultNpmSecretPayload {
    schema_version: Option<serde_json::Value>,
    host: Option<String>,
    email: Option<String>,
    password: Option<String>,
    auth_mode: Option<String>,
    #[allow(dead_code)]
    proxy_instance: Option<String>,
}

#[derive(Clone)]
pub struct NpmCredentials {
    host: String,
    email: String,
    password: String,
}

impl fmt::Debug for NpmCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NpmCredentials")
            .field("host", &self.host)
            .field("email", &"[REDACTED]")
            .field("password", &"[REDACTED]")
            .finish()
    }
}

impl Drop for NpmCredentials {
    fn drop(&mut self) {
        self.host.zeroize();
        self.email.zeroize();
        self.password.zeroize();
    }
}

impl NpmCredentials {
    pub fn new(host: String, email: String, password: String) -> Self {
        Self {
            host,
            email,
            password,
        }
    }

    pub fn host(&self) -> &str {
        &self.host
    }

    pub fn email(&self) -> &str {
        &self.email
    }

    pub fn password(&self) -> &str {
        &self.password
    }
}

#[derive(Debug, Error)]
pub enum NpmCredentialError {
    #[error("Vault secret is missing at {path}")]
    MissingSecret { path: String },
    #[error("Vault secret at {path} is invalid: {reason}")]
    InvalidPayload { path: String, reason: String },
    #[error("Vault is unavailable: {reason}")]
    VaultUnavailable { reason: String },
    #[error("Vault authentication was revoked")]
    AuthRevoked,
    #[error("This agent is not the proxy owner")]
    NotProxyOwner,
    #[error("Vault is not configured for NPM credential resolution")]
    MissingVaultConfiguration,
    #[error("STACKER_SERVER_ID is not configured")]
    MissingServerId,
    #[error("Unsupported NPM auth mode `{auth_mode}` at {path}")]
    UnknownAuthMode { path: String, auth_mode: String },
    #[error("Incomplete configure_proxy credential override")]
    InvalidOverride,
    #[error("Legacy NPM_* env fallback is disabled")]
    EnvFallbackDisabled,
    #[error("Existing proxy host does not match requested configuration for {domain}")]
    ExistingHostConflict { domain: String },
}

impl NpmCredentialError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::MissingSecret { .. } => "npm_credentials_missing",
            Self::InvalidPayload { .. } => "npm_credentials_invalid",
            Self::VaultUnavailable { .. } => "vault_unavailable",
            Self::AuthRevoked => "vault_auth_revoked",
            Self::NotProxyOwner => "not_proxy_owner",
            Self::MissingVaultConfiguration => "vault_not_configured",
            Self::MissingServerId => "missing_server_id",
            Self::UnknownAuthMode { .. } => "npm_auth_mode_invalid",
            Self::InvalidOverride => "npm_override_incomplete",
            Self::EnvFallbackDisabled => "npm_env_fallback_disabled",
            Self::ExistingHostConflict { .. } => "npm_existing_conflict",
        }
    }

    pub fn operator_message(&self) -> String {
        match self {
            Self::MissingSecret { path } => {
                format!("NPM credentials are missing from Vault at {}", path)
            }
            Self::InvalidPayload { path, .. } => {
                format!("NPM credentials in Vault are invalid at {}", path)
            }
            Self::VaultUnavailable { reason } => {
                format!(
                    "Vault is unavailable while resolving NPM credentials: {}",
                    reason
                )
            }
            Self::AuthRevoked => {
                "Vault token is no longer authorized to read NPM credentials".to_string()
            }
            Self::NotProxyOwner => {
                "This agent is not designated to manage shared proxy state".to_string()
            }
            Self::MissingVaultConfiguration => {
                "Vault-backed proxy credential resolution is not configured on this agent"
                    .to_string()
            }
            Self::MissingServerId => {
                "STACKER_SERVER_ID must be configured for Vault-backed proxy access".to_string()
            }
            Self::UnknownAuthMode { path, .. } => {
                format!("NPM credentials at {} use an unsupported auth_mode", path)
            }
            Self::InvalidOverride => {
                "configure_proxy override requires npm_host, npm_email, and npm_password together"
                    .to_string()
            }
            Self::EnvFallbackDisabled => {
                "Legacy NPM_* environment fallback is disabled on this agent".to_string()
            }
            Self::ExistingHostConflict { domain } => format!(
                "Existing proxy host for {} does not match the requested configuration",
                domain
            ),
        }
    }
}

// =============================================================================
// Configuration Response Types
// =============================================================================

/// Vault KV response envelope for app configuration fetch.
/// Security Note: Configurations may contain sensitive environment variables,
/// database credentials, and API keys. Handle with care.
#[derive(Debug, Deserialize)]
struct VaultConfigResponse {
    #[serde(default)]
    data: VaultConfigData,
}

/// Configuration data wrapper with version metadata.
/// Security Note: Metadata includes version info for drift detection -
/// helps identify unauthorized configuration changes.
#[derive(Debug, Deserialize, Default)]
struct VaultConfigData {
    #[serde(default)]
    data: HashMap<String, serde_json::Value>,
    /// Metadata provides version tracking for configuration changes.
    /// This enables detection of configuration tampering or drift.
    #[serde(default)]
    #[allow(dead_code)]
    metadata: Option<VaultConfigMetadata>,
}

#[derive(Debug, Deserialize, Clone)]
pub struct VaultConfigMetadata {
    /// ISO 8601 timestamp of when this secret version was created.
    /// Used for audit trails and detecting recent changes.
    pub created_time: Option<String>,
    /// Monotonically increasing version number.
    /// Enables rollback to previous configurations if needed.
    pub version: Option<u64>,
}

// =============================================================================
// App Configuration Model
// =============================================================================

/// App configuration stored in Vault.
///
/// ## Security Considerations
///
/// - **content**: May contain sensitive data (passwords, API keys, connection strings).
///   Never log this field. Content is encrypted at rest in Vault.
/// - **destination_path**: Target file path on the deployment server. Validated
///   to prevent path traversal attacks (e.g., `../../etc/passwd`).
/// - **file_mode**: Unix file permissions. Sensitive configs should use restrictive
///   modes like "0600" to prevent unauthorized local access.
/// - **owner/group**: OS-level access control. Combine with file_mode for defense in depth.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppConfig {
    /// Configuration file content (JSON, YAML, or raw text).
    /// WARNING: May contain secrets - never log or expose in error messages.
    pub content: String,
    /// Content type: "json", "yaml", "env", "text".
    /// Used by the agent to determine parsing and validation strategy.
    pub content_type: String,
    /// Target file path on the deployment server.
    /// Security: Must be validated to prevent path traversal attacks.
    pub destination_path: String,
    /// File permissions (e.g., "0644" for readable, "0600" for secrets).
    /// Security: Sensitive files should use "0600" or "0640".
    #[serde(default = "default_file_mode")]
    pub file_mode: String,
    /// Optional: owner user for chown after file creation.
    /// Security: Ensures only the designated user can access sensitive configs.
    pub owner: Option<String>,
    /// Optional: owner group for chown after file creation.
    /// Security: Enables group-based access control for shared configurations.
    pub group: Option<String>,
    /// Whether a drifted existing file may be overwritten.
    #[serde(default)]
    pub force_overwrite: bool,
    /// Optional drift check policy for runtime config files such as .env.
    #[serde(default)]
    pub drift_check: Option<AppConfigDriftCheck>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppConfigDriftCheck {
    /// Whether the agent must compare the existing file hash before writing.
    #[serde(default)]
    pub enabled: bool,
    /// Where the expected hash should be read from.
    #[serde(default)]
    pub hash_source: Option<String>,
}

/// Default file mode for non-sensitive configuration files.
/// For sensitive files (containing credentials), explicitly set "0600".
fn default_file_mode() -> String {
    "0644".to_string()
}

#[derive(Debug, Clone)]
struct VaultHttpResponse {
    status: StatusCode,
    body: String,
}

impl VaultHttpResponse {
    fn json<T: for<'de> Deserialize<'de>>(&self) -> Result<T> {
        serde_json::from_str(&self.body).context("parsing Vault JSON response")
    }
}

#[async_trait]
trait VaultTransport: Send + Sync {
    async fn get(&self, url: &str, token: &str) -> Result<VaultHttpResponse>;
    async fn post_json(
        &self,
        url: &str,
        token: &str,
        payload: &serde_json::Value,
    ) -> Result<VaultHttpResponse>;
}

#[derive(Debug, Default)]
struct ReqwestVaultTransport;

impl ReqwestVaultTransport {
    fn build_client() -> Result<Client> {
        let builder =
            apply_vault_tls(Client::builder().timeout(std::time::Duration::from_secs(10)))?;

        builder.build().context("creating HTTP client")
    }
}

#[async_trait]
impl VaultTransport for ReqwestVaultTransport {
    async fn get(&self, url: &str, token: &str) -> Result<VaultHttpResponse> {
        let response = Self::build_client()?
            .get(url)
            .header("X-Vault-Token", token)
            .send()
            .await
            .context("sending Vault GET request")?;

        let status = response.status();
        let body = response.text().await.unwrap_or_default();
        Ok(VaultHttpResponse { status, body })
    }

    async fn post_json(
        &self,
        url: &str,
        token: &str,
        payload: &serde_json::Value,
    ) -> Result<VaultHttpResponse> {
        let response = Self::build_client()?
            .post(url)
            .header("X-Vault-Token", token)
            .json(payload)
            .send()
            .await
            .context("sending Vault POST request")?;

        let status = response.status();
        let body = response.text().await.unwrap_or_default();
        Ok(VaultHttpResponse { status, body })
    }
}

/// Vault endpoint for error messages: scheme + authority only, never the
/// path (which carries the secret path and server id).
fn sanitized_endpoint(url: &str) -> String {
    match url.split_once("://") {
        Some((scheme, rest)) => {
            let authority = rest.split('/').next().unwrap_or(rest);
            format!("{}://{}", scheme, authority)
        }
        None => url.split('/').next().unwrap_or(url).to_string(),
    }
}

/// Load mTLS client certificate identity from environment variables.
///
/// Supports two modes:
/// 1. Inline PEM via `VAULT_CLIENT_CERT` and `VAULT_CLIENT_KEY` env vars
/// 2. File paths via `VAULT_CLIENT_CERT_PATH` and `VAULT_CLIENT_KEY_PATH` env vars
///
/// `Ok(None)` when nothing is configured (mTLS is optional — degradation
/// path). When a certificate IS configured but cannot be read or parsed the
/// call fails instead: a configured-but-unusable client cert is a
/// misconfiguration, and degrading it to a plain TLS connection silently
/// broke every Vault read (stacker BUGS.md #38 — remote proxy commands then
/// died with a context-free vault_unavailable).
/// The env var's value, or `None` when the variable is unset **or blank**.
///
/// Blank means unset for configuration: bake sanitization blanks `provided`
/// values (`config_contract.json`), so a cloned box carries
/// `VAULT_CLIENT_CERT=` — an empty string that must not shadow a valid
/// certificate file (review on #159: baking broke Vault mTLS because the
/// blank inline PEM was treated as configured).
fn env_nonblank(key: &str) -> Option<String> {
    crate::utils::env::env_nonblank(key)
}

fn load_mtls_identity() -> Result<Option<Identity>, String> {
    let cert_pem = match env_nonblank("VAULT_CLIENT_CERT") {
        Some(pem) => Some(pem),
        None => match env_nonblank("VAULT_CLIENT_CERT_PATH") {
            Some(path) => Some(std::fs::read_to_string(&path).map_err(|error| {
                format!("VAULT_CLIENT_CERT_PATH '{}' is unreadable: {}", path, error)
            })?),
            None => None,
        },
    };

    let key_pem = match env_nonblank("VAULT_CLIENT_KEY") {
        Some(pem) => Some(pem),
        None => match env_nonblank("VAULT_CLIENT_KEY_PATH") {
            Some(path) => Some(std::fs::read_to_string(&path).map_err(|error| {
                format!("VAULT_CLIENT_KEY_PATH '{}' is unreadable: {}", path, error)
            })?),
            None => None,
        },
    };

    match (cert_pem, key_pem) {
        (None, None) => Ok(None),
        (Some(_), None) | (None, Some(_)) => Err(
            "only one of the Vault mTLS certificate and key is configured (check \
             VAULT_CLIENT_CERT[_PATH] / VAULT_CLIENT_KEY[_PATH])"
                .to_string(),
        ),
        (Some(cert_pem), Some(key_pem)) => {
            let identity_pem = format!("{}\n{}", cert_pem, key_pem);
            let identity = Identity::from_pem(identity_pem.as_bytes())
                .map_err(|error| format!("Vault mTLS identity could not be built: {}", error))?;
            debug!("mTLS client identity loaded for Vault connections");
            Ok(Some(identity))
        }
    }
}

/// Where `setup_mtls.yml` delivers the CA that signs Vault's own certificate.
///
/// Used when no CA is configured explicitly, so a server provisioned before
/// this code existed is fixed without touching its environment.
const DEFAULT_VAULT_CA_PATH: &str = "/etc/vault/certs/ca.crt";

/// Load the certificate authority that signs Vault's certificate.
///
/// Vault is served from an internal CA, so the public root store cannot
/// verify it: with the client identity loaded but no root added, every read
/// failed in the TLS handshake and surfaced as a context-free
/// `vault_unavailable` (stacker BUGS.md #38). The client certificate alone was
/// not enough - the same request succeeds with `--cacert` and fails without
/// it, with the identity present either way.
///
/// Sources, in order: `VAULT_CACERT` (inline PEM), `VAULT_CACERT_PATH`, then
/// [`DEFAULT_VAULT_CA_PATH`] when that file exists. An empty vector means
/// nothing is configured and the default file is absent, which is correct for
/// a Vault behind a publicly trusted certificate. A CA that IS configured but
/// unreadable or unparsable fails loudly, for the same reason
/// `load_mtls_identity` fails: silent degradation is what hid the bug.
fn load_vault_root_certificates() -> Result<Vec<Certificate>, String> {
    let pem = match env_nonblank("VAULT_CACERT") {
        Some(pem) => Some(pem),
        None => match env_nonblank("VAULT_CACERT_PATH") {
            Some(path) => Some(std::fs::read_to_string(&path).map_err(|error| {
                format!("VAULT_CACERT_PATH '{}' is unreadable: {}", path, error)
            })?),
            None => std::fs::read_to_string(DEFAULT_VAULT_CA_PATH).ok(),
        },
    };

    let pem = match pem {
        Some(pem) => pem,
        None => return Ok(Vec::new()),
    };

    // A CA file may hold a chain. `Certificate::from_pem` takes one
    // certificate, so split on the end marker and add each.
    const END: &str = "-----END CERTIFICATE-----";
    let mut certificates = Vec::new();
    for (index, chunk) in pem.split_inclusive(END).enumerate() {
        if !chunk.contains("-----BEGIN CERTIFICATE-----") {
            continue;
        }
        let certificate = Certificate::from_pem(chunk.trim().as_bytes()).map_err(|error| {
            format!(
                "Vault CA certificate #{} could not be parsed: {}",
                index + 1,
                error
            )
        })?;
        certificates.push(certificate);
    }

    if certificates.is_empty() {
        return Err("Vault CA source holds no PEM certificate".to_string());
    }
    debug!(
        "loaded {} root certificate(s) for Vault connections",
        certificates.len()
    );
    Ok(certificates)
}

/// Apply the mTLS identity and the Vault CA to a client builder.
///
/// Both client construction sites need the same two steps; keeping them in one
/// place is what stops the next one from being added with only half of them.
/// Whether the public root store should stay trusted for Vault connections.
///
/// Once a private CA is configured it is the only issuer that can legitimately
/// have signed the store's certificate, so keeping the ~150 public roots as
/// well only widens the attack surface: a certificate mis-issued by any
/// public CA for the store's hostname would be accepted. With no private CA
/// configured the public store is all there is, and removing it would refuse
/// every connection.
fn trust_public_roots(private_root_count: usize) -> bool {
    private_root_count == 0
}

fn apply_vault_tls(mut builder: ClientBuilder) -> Result<ClientBuilder> {
    let identity = load_mtls_identity()
        .map_err(|error| anyhow::anyhow!("Vault mTLS client identity unusable: {error}"))?;
    if let Some(identity) = identity {
        builder = builder.identity(identity);
    }

    let roots = load_vault_root_certificates()
        .map_err(|error| anyhow::anyhow!("Vault CA certificate unusable: {error}"))?;
    let private_root_count = roots.len();
    for certificate in roots {
        builder = builder.add_root_certificate(certificate);
    }
    if !trust_public_roots(private_root_count) {
        builder = builder.tls_built_in_root_certs(false);
        debug!("Vault connections trust the configured CA only");
    }

    Ok(builder)
}

// =============================================================================
// Vault Client Implementation
// =============================================================================

/// Vault client for fetching and managing agent tokens and configurations.
///
/// ## Security Design
///
/// This client is designed with several security principles in mind:
///
/// ### 1. Token-Based Authentication
/// The client authenticates to Vault using a token (`VAULT_TOKEN`), which should
/// be provisioned with minimal required permissions via Vault policies.
///
/// ### 2. Path-Based Access Control
/// All operations are scoped to `{prefix}/{deployment_hash}/*`, ensuring
/// that even if this client's token is compromised, it cannot access
/// other deployments' secrets.
///
/// ### 3. Secure Defaults
/// - HTTP timeout of 10 seconds prevents hanging connections
/// - TLS verification is enabled by default (reqwest default behavior)
/// - Sensitive data is not logged (token values, config contents)
///
/// ### 4. Error Handling
/// Errors are logged without exposing secret content. Status codes are
/// reported to help with debugging without leaking sensitive information.
#[derive(Clone)]
pub struct VaultClient {
    /// Base URL of the Vault server (e.g., https://vault.example.com:8200).
    /// Security: Should use HTTPS in production to encrypt traffic.
    base_url: String,
    /// Authentication token for Vault API calls.
    /// Security: Never logged or exposed in error messages.
    token: String,
    /// KV mount/prefix path (e.g., "status_panel" or "kv/status_panel").
    /// Security: Defines the namespace boundary for this client's access.
    prefix: String,
    /// HTTP client with configured timeouts and TLS.
    http_client: reqwest::Client,
    transport: Arc<dyn VaultTransport>,
}

impl fmt::Debug for VaultClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultClient")
            .field("base_url", &self.base_url)
            .field("prefix", &self.prefix)
            .field("token", &"[REDACTED]")
            .finish()
    }
}

impl VaultClient {
    /// Create a new Vault client from environment variables.
    ///
    /// ## Environment Variables
    ///
    /// | Variable | Description | Example |
    /// |----------|-------------|---------|
    /// | `VAULT_ADDRESS` | Vault server URL | `https://vault.example.com:8200` |
    /// | `VAULT_TOKEN` | Authentication token | (provisioned by Install Service) |
    /// | `VAULT_AGENT_PATH_PREFIX` | KV mount/prefix | `status_panel` |
    ///
    /// ## Security Notes
    ///
    /// - **VAULT_TOKEN** should be a short-lived, scoped token created during
    ///   deployment provisioning (by Install Service). It should have a Vault
    ///   policy that only permits access to this deployment's path.
    ///
    /// - In production, tokens should have TTLs and require renewal. This limits
    ///   exposure if an agent is compromised.
    ///
    /// - Returns `Ok(None)` if Vault is not configured, allowing agents to
    ///   operate in environments without Vault (development, testing).
    pub fn from_env() -> Result<Option<Self>> {
        // Blank means unset (provided config is blanked by bake; see
        // `utils::env`): a blank VAULT_TOKEN must degrade to "Vault not
        // configured", not to a client authenticating with an empty token.
        let base_url = crate::utils::env::env_nonblank("VAULT_ADDRESS");
        let token = crate::utils::env::env_nonblank("VAULT_TOKEN");
        let prefix = crate::utils::env::env_nonblank("VAULT_AGENT_PATH_PREFIX");

        match (base_url, token, prefix) {
            (Some(base), Some(tok), Some(pref)) => {
                // Configure HTTP client with security-conscious defaults:
                // - 10 second timeout prevents resource exhaustion from hanging connections
                // - TLS certificate validation enabled by default (reqwest behavior)
                // - mTLS client identity loaded from VAULT_CLIENT_CERT / VAULT_CLIENT_KEY
                // - internal CA added from VAULT_CACERT[_PATH] or the path the role writes
                let builder =
                    apply_vault_tls(Client::builder().timeout(std::time::Duration::from_secs(10)))?;

                let http_client = builder.build().context("creating HTTP client")?;

                // Note: We log the base_url but NEVER log the token
                debug!("Vault client initialized with base_url={}", base);

                Ok(Some(VaultClient {
                    base_url: base,
                    token: tok,
                    prefix: pref,
                    http_client,
                    transport: Arc::new(ReqwestVaultTransport),
                }))
            }
            _ => {
                // Graceful degradation: Vault is optional for development/testing
                debug!("Vault not configured (missing VAULT_ADDRESS, VAULT_TOKEN, or VAULT_AGENT_PATH_PREFIX)");
                Ok(None)
            }
        }
    }

    #[cfg(test)]
    fn with_transport(
        base_url: String,
        token: String,
        prefix: String,
        transport: Arc<dyn VaultTransport>,
    ) -> Self {
        let http_client = Client::builder()
            .timeout(std::time::Duration::from_secs(10))
            .build()
            .expect("http client");

        Self {
            base_url,
            token,
            prefix,
            http_client,
            transport,
        }
    }

    fn configured_npm_credentials_path() -> Option<String> {
        std::env::var("STATUS_PANEL_NPM_CREDENTIAL_PATH")
            .ok()
            .map(|value| value.trim().trim_matches('/').to_string())
            .filter(|value| !value.is_empty())
    }

    fn vault_prefix(&self) -> String {
        self.prefix.trim_matches('/').to_string()
    }

    fn parse_npm_credentials_envelope(
        envelope: VaultNpmSecretEnvelope,
        path: &str,
    ) -> std::result::Result<NpmCredentials, NpmCredentialError> {
        let payload_value = envelope
            .data
            .get("data")
            .filter(|value| value.is_object())
            .cloned()
            .unwrap_or(envelope.data);

        let payload: VaultNpmSecretPayload =
            serde_json::from_value(payload_value).map_err(|error| {
                warn!(path = %path, error = %error, "Invalid Vault NPM credential payload");
                NpmCredentialError::InvalidPayload {
                    path: path.to_string(),
                    reason: "credential payload is malformed".to_string(),
                }
            })?;

        Self::parse_npm_credentials_payload(payload, path)
    }

    pub fn npm_credentials_path(&self, server_id: &str) -> String {
        if let Some(path) = Self::configured_npm_credentials_path() {
            return path;
        }

        format!(
            "{}/hosts/{}/npm_credentials",
            self.vault_prefix(),
            server_id.trim()
        )
    }

    fn npm_credentials_url(&self, server_id: &str) -> String {
        format!(
            "{}/v1/{}",
            self.base_url,
            self.npm_credentials_path(server_id)
        )
    }

    async fn lookup_token_ttl(&self) -> Result<Option<u64>> {
        let url = format!("{}/v1/auth/token/lookup-self", self.base_url);
        let response = self.transport.get(&url, &self.token).await?;
        if !response.status.is_success() {
            return Ok(None);
        }

        let lookup: VaultLookupSelfResponse = response.json()?;
        Ok(lookup.data.ttl)
    }

    async fn renew_self(&self) -> Result<()> {
        let url = format!("{}/v1/auth/token/renew-self", self.base_url);
        let response = self
            .transport
            .post_json(&url, &self.token, &serde_json::json!({}))
            .await?;

        if !response.status.is_success() {
            anyhow::bail!("Vault token renewal failed with status {}", response.status);
        }

        Ok(())
    }

    async fn prepare_token_for_secret_read(&self) {
        match self.lookup_token_ttl().await {
            Ok(Some(ttl)) if ttl < 60 => {
                if let Err(error) = self.renew_self().await {
                    warn!(error = %error, "Vault token renewal failed before NPM credential read");
                }
            }
            Ok(_) => {}
            Err(error) => {
                warn!(error = %error, "Vault token TTL lookup failed before NPM credential read");
            }
        }
    }

    fn parse_npm_credentials_payload(
        payload: VaultNpmSecretPayload,
        path: &str,
    ) -> std::result::Result<NpmCredentials, NpmCredentialError> {
        let schema_version_is_one = match payload.schema_version.as_ref() {
            Some(serde_json::Value::Number(value)) => value.as_u64() == Some(1),
            Some(serde_json::Value::String(value)) => value.trim() == "1",
            _ => false,
        };
        if !schema_version_is_one {
            return Err(NpmCredentialError::InvalidPayload {
                path: path.to_string(),
                reason: "schema_version must be 1".to_string(),
            });
        }

        if let Some(auth_mode) = payload.auth_mode {
            if auth_mode != "email_password" {
                return Err(NpmCredentialError::UnknownAuthMode {
                    path: path.to_string(),
                    auth_mode,
                });
            }
        }

        let host = payload
            .host
            .filter(|value| !value.trim().is_empty())
            .ok_or_else(|| NpmCredentialError::InvalidPayload {
                path: path.to_string(),
                reason: "host is required".to_string(),
            })?;
        let email = payload
            .email
            .filter(|value| !value.trim().is_empty())
            .ok_or_else(|| NpmCredentialError::InvalidPayload {
                path: path.to_string(),
                reason: "email is required".to_string(),
            })?;
        let password = payload
            .password
            .filter(|value| !value.trim().is_empty())
            .ok_or_else(|| NpmCredentialError::InvalidPayload {
                path: path.to_string(),
                reason: "password is required".to_string(),
            })?;

        Ok(NpmCredentials::new(host, email, password))
    }

    #[tracing::instrument(name = "Fetch NPM credentials from Vault", skip_all)]
    pub async fn fetch_npm_credentials(
        &self,
        server_id: &str,
    ) -> std::result::Result<NpmCredentials, NpmCredentialError> {
        self.prepare_token_for_secret_read().await;

        let path = self.npm_credentials_path(server_id);
        let url = self.npm_credentials_url(server_id);
        let mut renewed_after_auth_failure = false;

        loop {
            let response = self
                .transport
                .get(&url, &self.token)
                .await
                .map_err(|error| {
                    warn!(path = %path, error = %error, "Vault NPM credential lookup failed");
                    NpmCredentialError::VaultUnavailable {
                        reason: format!(
                            "request to {} failed: {}",
                            sanitized_endpoint(&self.base_url),
                            error
                        ),
                    }
                })?;

            match response.status {
                StatusCode::NOT_FOUND => {
                    return Err(NpmCredentialError::MissingSecret { path });
                }
                StatusCode::FORBIDDEN | StatusCode::UNAUTHORIZED => {
                    if renewed_after_auth_failure {
                        return Err(NpmCredentialError::AuthRevoked);
                    }
                    renewed_after_auth_failure = true;
                    self.renew_self()
                        .await
                        .map_err(|_| NpmCredentialError::AuthRevoked)?;
                    continue;
                }
                status if !status.is_success() => {
                    warn!(path = %path, status = %status, "Vault returned an unexpected status");
                    return Err(NpmCredentialError::VaultUnavailable {
                        reason: format!(
                            "{} returned HTTP {}",
                            sanitized_endpoint(&self.base_url),
                            status
                        ),
                    });
                }
                _ => {}
            }

            let envelope: VaultNpmSecretEnvelope = response.json().map_err(|error| {
                warn!(path = %path, error = %error, "Invalid Vault NPM credential envelope");
                NpmCredentialError::InvalidPayload {
                    path: path.clone(),
                    reason: "response envelope is malformed".to_string(),
                }
            })?;

            return Self::parse_npm_credentials_envelope(envelope, &path);
        }
    }

    // =========================================================================
    // Agent Token Management
    // =========================================================================
    // These methods manage authentication tokens for Status Panel agents.
    // Each deployment has its own token, providing tenant isolation.

    /// Fetch agent token from Vault KV store.
    ///
    /// ## Security Purpose
    ///
    /// This retrieves the authentication token that this agent uses to communicate
    /// with the TryDirect backend. Each deployment has a unique token, ensuring:
    ///
    /// 1. **Tenant Isolation**: One customer's compromised agent cannot impersonate
    ///    another customer's deployment.
    /// 2. **Revocation**: Individual agents can be revoked without affecting others.
    /// 3. **Audit Trail**: Vault logs all token accesses for forensic analysis.
    ///
    /// ## Path Structure
    ///
    /// `GET {base_url}/v1/{prefix}/{deployment_hash}/{token_key}`
    ///
    /// Where `token_key` is typically "status_panel_token" or "compose_agent_token".
    ///
    /// ## Response Format
    ///
    /// Vault KV v2 response: `{"data":{"data":{"token":"..."}}}`
    pub async fn fetch_agent_token(
        &self,
        deployment_hash: &str,
        token_key: Option<&str>,
    ) -> Result<String> {
        let key = token_key.unwrap_or("status_panel_token");
        // Construct the Vault path - each deployment has isolated namespace
        let url = format!(
            "{}/v1/{}/{}/{}",
            self.base_url, self.prefix, deployment_hash, key
        );

        // Note: We log the URL (path) but never the token value
        debug!("Fetching token from Vault: {}", url);

        let response = self
            .http_client
            .get(&url)
            // X-Vault-Token header authenticates this request to Vault
            // This token determines what paths we're allowed to access
            .header("X-Vault-Token", &self.token)
            .send()
            .await
            .context("sending Vault request")?;

        if !response.status().is_success() {
            let status = response.status();
            // Log error details but never the actual secret content
            let body = response.text().await.unwrap_or_default();
            return Err(anyhow::anyhow!(
                "Vault fetch failed with status {}: {}",
                status,
                body
            ));
        }

        let vault_resp: VaultKvResponse =
            response.json().await.context("parsing Vault response")?;

        // Extract token from nested Vault response structure
        vault_resp
            .data
            .data
            .token
            .context("token not found in Vault response")
    }

    /// Store agent token in Vault KV store (for registration or update).
    ///
    /// ## Security Purpose
    ///
    /// This is called during deployment provisioning (by Install Service) to
    /// store the newly generated agent token. The token is then retrieved by
    /// the agent when it starts up.
    ///
    /// ## Why Store in Vault?
    ///
    /// 1. **Encryption at Rest**: Vault encrypts all secrets before storing.
    /// 2. **Access Control**: Only authorized services can write tokens.
    /// 3. **Audit Logging**: All writes are logged for compliance.
    /// 4. **Versioning**: Previous token versions are preserved for rollback.
    ///
    /// ## Path Structure
    ///
    /// `POST {base_url}/v1/{prefix}/{deployment_hash}/{token_key}`
    pub async fn store_agent_token(
        &self,
        deployment_hash: &str,
        token: &str,
        token_key: Option<&str>,
    ) -> Result<()> {
        let key = token_key.unwrap_or("status_panel_token");
        // Each deployment gets its own isolated path in Vault
        let url = format!(
            "{}/v1/{}/{}/{}",
            self.base_url, self.prefix, deployment_hash, key
        );

        // Security: Never log the actual token value
        debug!("Storing token in Vault: {}", url);

        // Vault KV v2 requires data to be wrapped in {"data": {...}}
        let payload = serde_json::json!({
            "data": {
                "token": token
            }
        });

        let response = self
            .http_client
            .post(&url)
            .header("X-Vault-Token", &self.token)
            .json(&payload)
            .send()
            .await
            .context("sending Vault store request")?;

        if !response.status().is_success() {
            let status = response.status();
            // Log error without exposing the token value
            let body = response.text().await.unwrap_or_default();
            return Err(anyhow::anyhow!(
                "Vault store failed with status {}: {}",
                status,
                body
            ));
        }

        // Log success with identifiers but not the secret value
        info!(
            "Token successfully stored in Vault for {} ({})",
            deployment_hash, key
        );
        Ok(())
    }

    /// Delete agent token from Vault KV store (for revocation).
    ///
    /// ## Security Purpose
    ///
    /// Token deletion is critical for:
    ///
    /// 1. **Decommissioning**: When a deployment is destroyed, its tokens must
    ///    be deleted to prevent reuse.
    /// 2. **Incident Response**: If an agent is compromised, immediately delete
    ///    its token to revoke access.
    /// 3. **Key Rotation**: Old tokens should be deleted after rotating to new ones.
    ///
    /// ## Soft vs Hard Delete
    ///
    /// Vault KV v2 supports soft deletes (versioned). For complete removal,
    /// consider using the `metadata` endpoint to permanently destroy secrets.
    ///
    /// ## Path Structure
    ///
    /// `DELETE {base_url}/v1/{prefix}/{deployment_hash}/{token_key}`
    pub async fn delete_agent_token(
        &self,
        deployment_hash: &str,
        token_key: Option<&str>,
    ) -> Result<()> {
        let key = token_key.unwrap_or("status_panel_token");
        // Construct path for this deployment's token
        let url = format!(
            "{}/v1/{}/{}/{}",
            self.base_url, self.prefix, deployment_hash, key
        );

        debug!("Deleting token from Vault: {}", url);

        let response = self
            .http_client
            .delete(&url)
            .header("X-Vault-Token", &self.token)
            .send()
            .await
            .context("sending Vault delete request")?;

        // 204 No Content is a valid success response for DELETE
        // Some Vault configurations may return 200 or 204
        if !response.status().is_success() && response.status() != 204 {
            let status = response.status();
            let body = response.text().await.unwrap_or_default();
            // Warn but don't fail - token may already be deleted
            warn!(
                "Vault delete returned status {}: {} (may still be deleted)",
                status, body
            );
        }

        info!("Token deleted from Vault for {} ({})", deployment_hash, key);
        Ok(())
    }

    // =========================================================================
    // App Configuration Methods
    // =========================================================================
    //
    // These methods manage application-specific configurations stored in Vault.
    // Configurations include docker-compose.yml, .env files, nginx configs, etc.
    //
    // ## Security Model
    //
    // App configs are stored under: {prefix}/{deployment_hash}/apps/{app_code}/{config_type}
    // Where config_type is "_compose" for docker-compose.yml or "_config" for app-specific configs
    //
    // This path structure ensures:
    // - Each deployment's configs are isolated from others
    // - Apps within a deployment are organized but share the deployment namespace
    // - Vault policies can grant access at deployment or app level granularity

    /// Build the Vault path for app configuration.
    ///
    /// ## Path Template
    ///
    /// `{base_url}/v1/{prefix}/{deployment_hash}/apps/{app_code}/{config_type}`
    ///
    /// This creates a hierarchical structure where:
    /// - `deployment_hash` isolates tenants
    /// - `apps/{app_code}/` groups all configs for an app
    /// - `{config_type}` is "_compose" or "_config"
    ///
    /// ## app_name format
    /// - "telegraf" -> apps/telegraf/_compose
    /// - "telegraf_env" -> apps/telegraf/_env
    /// - "telegraf_config" -> apps/telegraf/_config
    /// - "telegraf_configs" -> apps/telegraf/_configs
    /// - "_compose" -> apps/_compose/_compose (legacy global compose)
    fn config_path(&self, deployment_hash: &str, app_name: &str) -> String {
        // Parse app_name to determine app_code and config_type
        let (app_code, config_type) = if app_name == "_compose" {
            ("_compose", "_compose")
        } else if let Some(app_code) = app_name.strip_suffix("_env") {
            (app_code, "_env")
        } else if let Some(app_code) = app_name.strip_suffix("_configs") {
            (app_code, "_configs")
        } else if let Some(app_code) = app_name.strip_suffix("_config") {
            (app_code, "_config")
        } else {
            (app_name, "_compose")
        };

        format!(
            "{}/v1/{}/{}/apps/{}/{}",
            self.base_url, self.prefix, deployment_hash, app_code, config_type
        )
    }

    /// Fetch app configuration from Vault.
    ///
    /// ## Security Purpose
    ///
    /// This retrieves the rendered configuration for an app, which may contain:
    /// - Database connection strings with passwords
    /// - API keys and secrets
    /// - TLS certificates and private keys
    /// - OAuth client credentials
    ///
    /// ## Why Fetch from Vault (vs. static files)?
    ///
    /// 1. **Dynamic Secrets**: Vault can generate short-lived database credentials
    /// 2. **Encryption in Transit**: Secrets travel over TLS, never stored on disk unencrypted
    /// 3. **Access Logging**: Every fetch is logged for audit purposes
    /// 4. **Centralized Rotation**: Update secrets in Vault, agents fetch new values
    ///
    /// ## Path
    ///
    /// `GET {base_url}/v1/{prefix}/{deployment_hash}/apps/{app_name}/config`
    ///
    /// ## Returns
    ///
    /// `AppConfig` containing the file content, destination path, and permissions.
    pub async fn fetch_app_config(
        &self,
        deployment_hash: &str,
        app_name: &str,
    ) -> Result<AppConfig> {
        let url = self.config_path(deployment_hash, app_name);

        // Security: Log path but never log config content
        debug!("Fetching app config from Vault: {}", url);

        let response = self
            .http_client
            .get(&url)
            .header("X-Vault-Token", &self.token)
            .send()
            .await
            .context("sending Vault config request")?;

        if !response.status().is_success() {
            let status = response.status();
            // Don't expose config content in error messages
            let body = response.text().await.unwrap_or_default();
            return Err(anyhow::anyhow!(
                "Vault config fetch failed with status {}: {}",
                status,
                body
            ));
        }

        let vault_resp: VaultConfigResponse = response
            .json()
            .await
            .context("parsing Vault config response")?;

        // Extract AppConfig fields from the Vault response
        // Vault KV v2 wraps data in nested {"data": {"data": {...}}}
        let data = &vault_resp.data.data;

        // Content is required - this is the actual configuration file content
        // WARNING: May contain sensitive data, never log
        let content = data
            .get("content")
            .and_then(|v| v.as_str())
            .context("config content not found in Vault response")?
            .to_string();

        // Content type helps the agent validate and apply the config correctly
        let content_type = data
            .get("content_type")
            .and_then(|v| v.as_str())
            .unwrap_or("text")
            .to_string();

        // Destination path is where the config file will be written on the server
        // Security: This should be validated to prevent path traversal attacks
        let destination_path = data
            .get("destination_path")
            .and_then(|v| v.as_str())
            .context("destination_path not found in Vault response")?
            .to_string();

        // File mode controls OS-level access permissions
        // Sensitive configs should use restrictive modes like 0600
        let file_mode = data
            .get("file_mode")
            .and_then(|v| v.as_str())
            .unwrap_or("0644")
            .to_string();

        // Owner/group for chown - enables OS-level access control
        let owner = data
            .get("owner")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());

        let group = data
            .get("group")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        let force_overwrite = data
            .get("force_overwrite")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let drift_check = data
            .get("drift_check")
            .cloned()
            .map(serde_json::from_value)
            .transpose()
            .context("parsing config drift_check")?;

        // Log metadata but never the actual content
        info!(
            "Fetched config for {}/{} from Vault (type: {}, dest: {})",
            deployment_hash, app_name, content_type, destination_path
        );

        Ok(AppConfig {
            content,
            content_type,
            destination_path,
            file_mode,
            owner,
            group,
            force_overwrite,
            drift_check,
        })
    }

    /// Store app configuration in Vault.
    ///
    /// ## Security Purpose
    ///
    /// This is called by the Stacker service when app configurations are created
    /// or updated. Storing configs in Vault provides:
    ///
    /// 1. **Encryption at Rest**: Vault encrypts all data before storage
    /// 2. **Versioning**: Previous versions are preserved for rollback
    /// 3. **Access Control**: Only authorized services can write configs
    /// 4. **Audit Trail**: All writes are logged with timestamps
    ///
    /// ## Path
    ///
    /// `POST {base_url}/v1/{prefix}/{deployment_hash}/apps/{app_name}/config`
    pub async fn store_app_config(
        &self,
        deployment_hash: &str,
        app_name: &str,
        config: &AppConfig,
    ) -> Result<()> {
        let url = self.config_path(deployment_hash, app_name);

        // Security: Never log config.content - may contain secrets
        debug!("Storing app config in Vault: {}", url);

        // Vault KV v2 requires wrapping data in {"data": {...}}
        // All fields are stored together as a single secret for atomic updates
        let payload = serde_json::json!({
            "data": {
                "content": config.content,
                "content_type": config.content_type,
                "destination_path": config.destination_path,
                "file_mode": config.file_mode,
                "owner": config.owner,
                "group": config.group,
            }
        });

        let response = self
            .http_client
            .post(&url)
            .header("X-Vault-Token", &self.token)
            .json(&payload)
            .send()
            .await
            .context("sending Vault config store request")?;

        if !response.status().is_success() {
            let status = response.status();
            // Don't log the payload - contains secrets
            let body = response.text().await.unwrap_or_default();
            return Err(anyhow::anyhow!(
                "Vault config store failed with status {}: {}",
                status,
                body
            ));
        }

        // Log metadata but not the actual secret content
        info!(
            "Config stored in Vault for {}/{} (dest: {})",
            deployment_hash, app_name, config.destination_path
        );
        Ok(())
    }

    /// List all app configs for a deployment.
    ///
    /// ## Security Purpose
    ///
    /// This enables the Status Panel agent to discover all apps that have
    /// configurations without knowing them in advance. Useful for:
    ///
    /// 1. **Bulk Config Fetch**: Agent can fetch all configs on startup
    /// 2. **Drift Detection**: Compare local files against Vault state
    /// 3. **Inventory**: Know what apps are configured for this deployment
    ///
    /// ## Path
    ///
    /// `LIST {base_url}/v1/{prefix}/{deployment_hash}/apps`
    ///
    /// ## Note on LIST Method
    ///
    /// Vault uses the non-standard HTTP "LIST" method for directory listings.
    /// This prevents accidental exposure via GET requests.
    ///
    /// ## Returns
    ///
    /// List of app names (e.g., ["nginx", "redis", "postgres"]) that have
    /// configurations stored in Vault for this deployment.
    pub async fn list_app_configs(&self, deployment_hash: &str) -> Result<Vec<String>> {
        // Construct list path - deployment-scoped apps directory
        let url = format!(
            "{}/v1/{}/{}/apps",
            self.base_url, self.prefix, deployment_hash
        );

        debug!("Listing app configs from Vault: {}", url);

        // Vault uses the non-standard HTTP LIST method for directory operations
        // This is a security feature - prevents accidental disclosure via GET
        let response = self
            .http_client
            .request(
                reqwest::Method::from_bytes(b"LIST").unwrap_or(reqwest::Method::GET),
                &url,
            )
            .header("X-Vault-Token", &self.token)
            .send()
            .await
            .context("sending Vault list request")?;

        // 404 means the apps/ path doesn't exist yet (no configs stored)
        // This is not an error - just return empty list
        if response.status() == 404 {
            return Ok(vec![]);
        }

        if !response.status().is_success() {
            let status = response.status();
            let body = response.text().await.unwrap_or_default();
            return Err(anyhow::anyhow!(
                "Vault list failed with status {}: {}",
                status,
                body
            ));
        }

        // Response structure for LIST operations
        #[derive(Deserialize)]
        struct ListResponse {
            data: ListData,
        }

        #[derive(Deserialize)]
        struct ListData {
            keys: Vec<String>,
        }

        let list_resp: ListResponse = response
            .json()
            .await
            .context("parsing Vault list response")?;

        // Filter out subdirectories (ending with /) - we only want app names
        // Vault returns both files and directories in the keys list
        let apps: Vec<String> = list_resp
            .data
            .keys
            .into_iter()
            .filter(|k| !k.ends_with('/'))
            .collect();

        info!(
            "Found {} app configs for deployment {}",
            apps.len(),
            deployment_hash
        );
        Ok(apps)
    }

    /// Delete app configuration from Vault.
    ///
    /// ## Security Purpose
    ///
    /// Configuration deletion is important for:
    ///
    /// 1. **App Removal**: When an app is removed from a stack, its secrets
    ///    should be deleted to prevent accumulation of stale credentials.
    /// 2. **Key Rotation**: Delete old configs after rotating to new credentials.
    /// 3. **Decommissioning**: Clean up all secrets when a deployment is destroyed.
    ///
    /// ## Soft Delete Behavior
    ///
    /// Vault KV v2 performs soft deletes by default - the secret is marked as
    /// deleted but previous versions are preserved. Use metadata destroy
    /// endpoint for permanent removal if required by compliance policies.
    ///
    /// ## Path
    ///
    /// `DELETE {base_url}/v1/{prefix}/{deployment_hash}/apps/{app_name}/config`
    pub async fn delete_app_config(&self, deployment_hash: &str, app_name: &str) -> Result<()> {
        let url = self.config_path(deployment_hash, app_name);

        debug!("Deleting app config from Vault: {}", url);

        let response = self
            .http_client
            .delete(&url)
            .header("X-Vault-Token", &self.token)
            .send()
            .await
            .context("sending Vault config delete request")?;

        // 204 No Content is a valid success response for DELETE
        // Don't fail if already deleted - idempotent operation
        if !response.status().is_success() && response.status() != 204 {
            let status = response.status();
            let body = response.text().await.unwrap_or_default();
            // Warn but don't fail - config may already be deleted
            warn!(
                "Vault config delete returned status {}: {} (may still be deleted)",
                status, body
            );
        }

        info!(
            "Config deleted from Vault for {}/{}",
            deployment_hash, app_name
        );
        Ok(())
    }

    /// Fetch multiple app configs at once (for deployment).
    ///
    /// ## Security Purpose
    ///
    /// Bulk fetching is used during:
    ///
    /// 1. **Initial Deployment**: Agent needs all configs to set up the stack
    /// 2. **Sync Operations**: Periodic check to ensure configs match Vault state
    /// 3. **Rollback**: Restore all configs to a known-good state
    ///
    /// ## Failure Handling
    ///
    /// This method is resilient - if one app's config fails to fetch, it logs
    /// a warning and continues with the others. This prevents a single missing
    /// config from blocking the entire deployment.
    ///
    /// ## Returns
    ///
    /// Map of `app_name -> AppConfig` for all successfully fetched configurations.
    /// Apps that failed to fetch are logged but not included in the result.
    pub async fn fetch_all_app_configs(
        &self,
        deployment_hash: &str,
        app_names: &[String],
    ) -> Result<HashMap<String, AppConfig>> {
        let mut configs = HashMap::new();

        // Fetch each app's config sequentially
        // Note: Could be parallelized with tokio::join! for performance,
        // but sequential is simpler and avoids overwhelming Vault
        for app_name in app_names {
            match self.fetch_app_config(deployment_hash, app_name).await {
                Ok(config) => {
                    configs.insert(app_name.clone(), config);
                }
                Err(e) => {
                    // Log warning but continue - don't let one failure block others
                    // This is a design choice: partial success is better than total failure
                    warn!(
                        "Failed to fetch config for {}/{}: {}",
                        deployment_hash, app_name, e
                    );
                }
            }
        }

        Ok(configs)
    }
}

// =============================================================================
// Tests
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    use std::sync::Mutex;

    static ENV_LOCK: Mutex<()> = Mutex::new(());

    /// A throwaway self-signed certificate. Only its shape matters: these
    /// tests check that a configured CA is parsed and that a broken one is
    /// reported, never that it validates anything.
    const FIXTURE_CA_PEM: &str = "-----BEGIN CERTIFICATE-----\nMIIDMjCCAhqgAwIBAgIUOMl33lE2lEtAlMPNToppTF8AfXwwDQYJKoZIhvcNAQEL\nBQAwOTELMAkGA1UEBhMCTUQxEDAOBgNVBAoMB0ZpeHR1cmUxGDAWBgNVBAMMD0Zp\neHR1cmUgVGVzdCBDQTAeFw0yNjExMTUxMjExNDFaFw00NjExMTAxMjExNDFaMDkx\nCzAJBgNVBAYTAk1EMRAwDgYDVQQKDAdGaXh0dXJlMRgwFgYDVQQDDA9GaXh0dXJl\nIFRlc3QgQ0EwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQCRxqTMspKQ\nTZHqR//rg8aI6n+75x2f3GP70Mye9n1K7rJzXmnx776m4xQenZq9gsRX7zZXir32\nDErkMeJHHlvcgKS55aPJFwC4qmmt2X6ukK6GOc9kefaOSkwjWLKhsw4XyP8mWvAZ\niiTKiTUqWJgjh5OkU32l7apUOz5SDD1dTj7V4S/9LhpyEhN6QTDki1scdVeeramR\n/+4rQxeT/yJlnZ4RRLp8+6Jbnd230BCO9casPTgh1qzg/jnOzkSUzfDYSXA1rnOn\nV+hrPM9Yei6gyKN38WU+WvS7Wkh2Ee5+e0yNghYL/SGQIvhqjEAlsCSwmVBp22k1\nUbsxED0dH/1nAgMBAAGjMjAwMB0GA1UdDgQWBBTOrIsswd4obqK2Yr7twgg3S0VK\nTzAPBgNVHRMBAf8EBTADAQH/MA0GCSqGSIb3DQEBCwUAA4IBAQASwOj3E+o0b8yG\nBJkBu/o9GeBX1/rrrdVthcpkFcqMNmcwPhG+GzVw3mj+Y6ASIr6mIZz9ZdpAMtXp\n+n8vw3cK5mR7Cuc4i1lt5rX7s8oVUD3Ge83xM9W+HA1DHES22UXQPkpX+VfgURHh\ngRAJ+9ZrNeofjKH75ZN4DEyWYLCc5boE6JyZtMjy5UF5knREeIR1b8Lscs2JfXcn\nNu7vXdBSsKYy/k9vT7Jui9fT5qdIS9BjddHtb6CHsbTy3ykWoXulZI1L3VyndvQM\nXANBqF7y1RvSkWFyK0oSfOJ4yQwu2OxaGvPYcc5PLZKZnonqce1egBW5nd1gjnbV\nTbwVJlKp\n-----END CERTIFICATE-----";

    fn clear_vault_ca_env() {
        std::env::remove_var("VAULT_CACERT");
        std::env::remove_var("VAULT_CACERT_PATH");
    }

    #[test]
    fn the_public_root_store_is_dropped_once_a_private_ca_is_configured() {
        assert!(!trust_public_roots(1));
        assert!(!trust_public_roots(3));
    }

    #[test]
    fn the_public_root_store_is_kept_when_no_private_ca_is_configured() {
        // A store behind a publicly trusted certificate must keep working.
        assert!(trust_public_roots(0));
    }

    #[test]
    fn a_client_still_builds_with_only_the_private_ca_trusted() {
        let _guard = ENV_LOCK.lock().unwrap();
        clear_vault_ca_env();
        std::env::set_var("VAULT_CACERT", FIXTURE_CA_PEM);

        let builder = apply_vault_tls(Client::builder()).expect("TLS setup must succeed");
        builder
            .build()
            .expect("client must build with the public roots disabled");

        clear_vault_ca_env();
    }

    #[test]
    fn an_inline_vault_ca_is_loaded() {
        let _guard = ENV_LOCK.lock().unwrap();
        clear_vault_ca_env();
        std::env::set_var("VAULT_CACERT", FIXTURE_CA_PEM);

        let roots = load_vault_root_certificates().expect("inline CA must parse");
        assert_eq!(roots.len(), 1);

        clear_vault_ca_env();
    }

    /// Bake blanks `provided` values, so a clone carries `VAULT_CLIENT_CERT=`.
    /// The blank must count as unset: the file-based credentials have to stay
    /// usable (review on #159).
    #[test]
    fn a_blank_inline_pem_is_unset_and_the_file_paths_are_tried() {
        let _guard = ENV_LOCK.lock().unwrap();
        clear_vault_ca_env();
        std::env::remove_var("VAULT_CLIENT_CERT");
        std::env::remove_var("VAULT_CLIENT_CERT_PATH");
        std::env::remove_var("VAULT_CLIENT_KEY");
        std::env::remove_var("VAULT_CLIENT_KEY_PATH");
        std::env::set_var("VAULT_CLIENT_CERT", " ");
        std::env::set_var("VAULT_CLIENT_KEY", "");
        std::env::set_var("VAULT_CLIENT_CERT_PATH", "/nonexistent/for-test.crt");
        std::env::set_var("VAULT_CLIENT_KEY_PATH", "/nonexistent/for-test.key");

        let err = load_mtls_identity().expect_err("the fixture files do not exist");
        assert!(
            err.contains("VAULT_CLIENT_CERT_PATH"),
            "the blank inline PEM shadowed the file lookup: {err}"
        );

        std::env::remove_var("VAULT_CLIENT_CERT");
        std::env::remove_var("VAULT_CLIENT_KEY");
        std::env::remove_var("VAULT_CLIENT_CERT_PATH");
        std::env::remove_var("VAULT_CLIENT_KEY_PATH");
    }

    /// The same for the inline CA: `VAULT_CACERT=` must fall through to
    /// `VAULT_CACERT_PATH`.
    #[test]
    fn a_blank_inline_ca_is_unset_and_the_file_path_is_tried() {
        let _guard = ENV_LOCK.lock().unwrap();
        clear_vault_ca_env();
        std::env::set_var("VAULT_CACERT", "");
        std::env::set_var("VAULT_CACERT_PATH", "/nonexistent/for-test-ca.crt");

        let err = load_vault_root_certificates().expect_err("the fixture file does not exist");
        assert!(
            err.contains("VAULT_CACERT_PATH"),
            "the blank inline CA shadowed the file lookup: {err}"
        );

        clear_vault_ca_env();
    }

    #[test]
    fn a_blank_value_counts_as_unset() {
        let _guard = ENV_LOCK.lock().unwrap();
        std::env::set_var("VAULT_TEST_BLANK", "  \t ");
        assert!(env_nonblank("VAULT_TEST_BLANK").is_none());
        assert!(env_nonblank("VAULT_TEST_UNSET_KEY").is_none());
        std::env::remove_var("VAULT_TEST_BLANK");
    }

    #[test]
    fn a_ca_bundle_contributes_every_certificate() {
        let _guard = ENV_LOCK.lock().unwrap();
        clear_vault_ca_env();
        let bundle = format!("{}\n{}\n", FIXTURE_CA_PEM, FIXTURE_CA_PEM);
        std::env::set_var("VAULT_CACERT", bundle);

        let roots = load_vault_root_certificates().expect("bundle must parse");
        assert_eq!(
            roots.len(),
            2,
            "a chain must not be truncated to its first certificate"
        );

        clear_vault_ca_env();
    }

    #[test]
    fn a_ca_path_is_read_from_disk() {
        let _guard = ENV_LOCK.lock().unwrap();
        clear_vault_ca_env();
        let path = std::env::temp_dir().join("vault_ca_fixture_from_path.crt");
        std::fs::write(&path, FIXTURE_CA_PEM).expect("write fixture");
        std::env::set_var("VAULT_CACERT_PATH", &path);

        let roots = load_vault_root_certificates().expect("CA from path must parse");
        assert_eq!(roots.len(), 1);

        clear_vault_ca_env();
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn a_configured_but_unreadable_ca_path_fails_loudly() {
        let _guard = ENV_LOCK.lock().unwrap();
        clear_vault_ca_env();
        std::env::set_var("VAULT_CACERT_PATH", "/nonexistent/vault-ca.crt");

        let error = load_vault_root_certificates().expect_err("a missing CA file must fail");
        assert!(error.contains("VAULT_CACERT_PATH"), "{error}");

        clear_vault_ca_env();
    }

    #[test]
    fn a_source_that_holds_no_certificate_fails() {
        let _guard = ENV_LOCK.lock().unwrap();
        clear_vault_ca_env();
        std::env::set_var("VAULT_CACERT", "this is not a certificate");

        let error = load_vault_root_certificates().expect_err("a CA without PEM must fail");
        assert!(error.contains("no PEM certificate"), "{error}");

        clear_vault_ca_env();
    }

    #[test]
    fn nothing_configured_is_not_an_error() {
        let _guard = ENV_LOCK.lock().unwrap();
        clear_vault_ca_env();

        // On a server the role has provisioned, the default path exists and is
        // used; everywhere else the absence of a CA is correct and silent.
        if std::path::Path::new(DEFAULT_VAULT_CA_PATH).exists() {
            let roots = load_vault_root_certificates().expect("the delivered CA must parse");
            assert!(
                !roots.is_empty(),
                "the default CA path exists but produced no root"
            );
        } else {
            let roots = load_vault_root_certificates().expect("no CA configured is not an error");
            assert!(roots.is_empty());
        }
    }

    #[test]
    fn the_client_builder_applies_the_ca() {
        let _guard = ENV_LOCK.lock().unwrap();
        clear_vault_ca_env();
        std::env::set_var("VAULT_CACERT", FIXTURE_CA_PEM);

        // Both client sites go through apply_vault_tls; if it refused the CA
        // the build would fail here rather than at the first Vault read.
        let builder = apply_vault_tls(Client::builder()).expect("TLS setup must succeed");
        builder
            .build()
            .expect("client must build with the CA added");

        clear_vault_ca_env();
    }

    #[derive(Debug)]
    struct StubTransport {
        responses: Mutex<VecDeque<VaultHttpResponse>>,
        requested_urls: Mutex<Vec<String>>,
    }

    impl StubTransport {
        fn new(responses: Vec<VaultHttpResponse>) -> Self {
            Self {
                responses: Mutex::new(VecDeque::from(responses)),
                requested_urls: Mutex::new(Vec::new()),
            }
        }

        fn requested_urls(&self) -> Vec<String> {
            self.requested_urls.lock().unwrap().clone()
        }
    }

    #[async_trait]
    impl VaultTransport for StubTransport {
        async fn get(&self, url: &str, _token: &str) -> Result<VaultHttpResponse> {
            self.requested_urls.lock().unwrap().push(url.to_string());
            self.responses
                .lock()
                .unwrap()
                .pop_front()
                .context("missing stubbed GET response")
        }

        async fn post_json(
            &self,
            url: &str,
            _token: &str,
            _payload: &serde_json::Value,
        ) -> Result<VaultHttpResponse> {
            self.requested_urls.lock().unwrap().push(url.to_string());
            Ok(VaultHttpResponse {
                status: StatusCode::OK,
                body: "{}".to_string(),
            })
        }
    }

    /// Test that VaultClient::from_env returns None when Vault is not configured.
    /// This ensures graceful degradation in development/testing environments.
    #[test]
    fn test_vault_client_from_env_missing() {
        // Clear env vars to simulate unconfigured Vault
        std::env::remove_var("VAULT_ADDRESS");
        std::env::remove_var("VAULT_TOKEN");
        std::env::remove_var("VAULT_AGENT_PATH_PREFIX");

        let result = VaultClient::from_env();
        assert!(result.is_ok());
        assert!(result.unwrap().is_none());
    }

    #[test]
    fn npm_credentials_path_uses_documented_vault_v1_path() {
        let _guard = ENV_LOCK.lock().unwrap();
        std::env::remove_var("STATUS_PANEL_NPM_CREDENTIAL_PATH");

        let transport: Arc<dyn VaultTransport> = Arc::new(StubTransport::new(Vec::new()));
        let client = VaultClient::with_transport(
            "http://vault.test".to_string(),
            "token".to_string(),
            "secret/base/status_panel".to_string(),
            transport,
        );

        assert_eq!(
            client.npm_credentials_path("server-123"),
            "secret/base/status_panel/hosts/server-123/npm_credentials"
        );
    }

    #[test]
    fn npm_credentials_path_prefers_explicit_env_path() {
        let _guard = ENV_LOCK.lock().unwrap();
        std::env::set_var(
            "STATUS_PANEL_NPM_CREDENTIAL_PATH",
            "secret/debug/status_panel/hosts/91/npm_credentials",
        );

        let transport: Arc<dyn VaultTransport> = Arc::new(StubTransport::new(Vec::new()));
        let client = VaultClient::with_transport(
            "http://vault.test".to_string(),
            "token".to_string(),
            "secret/base/status_panel".to_string(),
            transport,
        );

        assert_eq!(
            client.npm_credentials_path("server-123"),
            "secret/debug/status_panel/hosts/91/npm_credentials"
        );

        std::env::remove_var("STATUS_PANEL_NPM_CREDENTIAL_PATH");
    }

    fn npm_fixture_payload() -> serde_json::Value {
        serde_json::from_str(include_str!(
            "../../tests/fixtures/npm_credentials/v1_email_password.json"
        ))
        .expect("npm credential fixture should be valid json")
    }

    // The env lock is a std mutex shared with the sync tests of this module;
    // holding it across the awaits of this test serializes env access only.
    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn fetch_npm_credentials_reads_vault_v2_fixture_shape() {
        let _guard = ENV_LOCK.lock().unwrap();
        std::env::remove_var("STATUS_PANEL_NPM_CREDENTIAL_PATH");

        let fixture = npm_fixture_payload();
        let transport = Arc::new(StubTransport::new(vec![
            VaultHttpResponse {
                status: StatusCode::OK,
                body: r#"{"data":{"ttl":3600}}"#.to_string(),
            },
            VaultHttpResponse {
                status: StatusCode::OK,
                body: serde_json::json!({
                    "data": {
                        "data": fixture,
                        "metadata": { "version": 1 }
                    }
                })
                .to_string(),
            },
        ]));
        let client = VaultClient::with_transport(
            "http://vault.test".to_string(),
            "token".to_string(),
            "secret/base/status_panel".to_string(),
            transport.clone(),
        );

        let credentials = client
            .fetch_npm_credentials("server-123")
            .await
            .expect("credentials");

        assert_eq!(credentials.host(), "http://nginx-proxy-manager:81");
        assert_eq!(credentials.email(), "admin@example.com");
        assert_eq!(credentials.password(), "secret");
        assert!(transport
            .requested_urls()
            .iter()
            .any(|url| url
                .ends_with("/v1/secret/base/status_panel/hosts/server-123/npm_credentials")));
    }

    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn fetch_npm_credentials_reads_documented_vault_v1_fixture_shape() {
        let _guard = ENV_LOCK.lock().unwrap();
        std::env::remove_var("STATUS_PANEL_NPM_CREDENTIAL_PATH");

        let fixture = npm_fixture_payload();
        let transport = Arc::new(StubTransport::new(vec![
            VaultHttpResponse {
                status: StatusCode::OK,
                body: r#"{"data":{"ttl":3600}}"#.to_string(),
            },
            VaultHttpResponse {
                status: StatusCode::OK,
                body: serde_json::json!({
                    "data": fixture
                })
                .to_string(),
            },
        ]));
        let client = VaultClient::with_transport(
            "http://vault.test".to_string(),
            "token".to_string(),
            "secret/base/status_panel".to_string(),
            transport.clone(),
        );

        let credentials = client
            .fetch_npm_credentials("server-123")
            .await
            .expect("credentials");

        assert_eq!(credentials.host(), "http://nginx-proxy-manager:81");
        assert_eq!(credentials.email(), "admin@example.com");
        assert_eq!(credentials.password(), "secret");
    }

    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn fetch_npm_credentials_accepts_string_schema_version() {
        let _guard = ENV_LOCK.lock().unwrap();
        std::env::remove_var("STATUS_PANEL_NPM_CREDENTIAL_PATH");

        let mut fixture = npm_fixture_payload();
        fixture["schema_version"] = serde_json::Value::String("1".to_string());
        let transport = Arc::new(StubTransport::new(vec![
            VaultHttpResponse {
                status: StatusCode::OK,
                body: r#"{"data":{"ttl":3600}}"#.to_string(),
            },
            VaultHttpResponse {
                status: StatusCode::OK,
                body: serde_json::json!({
                    "data": fixture
                })
                .to_string(),
            },
        ]));
        let client = VaultClient::with_transport(
            "http://vault.test".to_string(),
            "token".to_string(),
            "secret/base/status_panel".to_string(),
            transport,
        );

        let credentials = client
            .fetch_npm_credentials("server-123")
            .await
            .expect("credentials");

        assert_eq!(credentials.host(), "http://nginx-proxy-manager:81");
        assert_eq!(credentials.email(), "admin@example.com");
        assert_eq!(credentials.password(), "secret");
    }

    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn fetch_npm_credentials_rejects_unsupported_string_schema_version() {
        let _guard = ENV_LOCK.lock().unwrap();
        std::env::remove_var("STATUS_PANEL_NPM_CREDENTIAL_PATH");

        let mut fixture = npm_fixture_payload();
        fixture["schema_version"] = serde_json::Value::String("2".to_string());
        let transport: Arc<dyn VaultTransport> = Arc::new(StubTransport::new(vec![
            VaultHttpResponse {
                status: StatusCode::OK,
                body: r#"{"data":{"ttl":3600}}"#.to_string(),
            },
            VaultHttpResponse {
                status: StatusCode::OK,
                body: serde_json::json!({ "data": fixture }).to_string(),
            },
        ]));
        let client = VaultClient::with_transport(
            "http://vault.test".to_string(),
            "token".to_string(),
            "secret/base/status_panel".to_string(),
            transport,
        );

        let error = client
            .fetch_npm_credentials("server-123")
            .await
            .expect_err("schema version validation");

        assert!(matches!(error, NpmCredentialError::InvalidPayload { .. }));
    }

    #[tokio::test]
    async fn fetch_npm_credentials_reports_missing_secret() {
        let transport: Arc<dyn VaultTransport> = Arc::new(StubTransport::new(vec![
            VaultHttpResponse {
                status: StatusCode::OK,
                body: r#"{"data":{"ttl":3600}}"#.to_string(),
            },
            VaultHttpResponse {
                status: StatusCode::NOT_FOUND,
                body: "{}".to_string(),
            },
        ]));
        let client = VaultClient::with_transport(
            "http://vault.test".to_string(),
            "token".to_string(),
            "secret/base/status_panel".to_string(),
            transport,
        );

        let error = client
            .fetch_npm_credentials("server-123")
            .await
            .expect_err("missing secret");

        assert!(matches!(error, NpmCredentialError::MissingSecret { .. }));
    }

    #[tokio::test]
    async fn fetch_npm_credentials_rejects_unknown_auth_mode() {
        let mut fixture = npm_fixture_payload();
        fixture["auth_mode"] = serde_json::Value::String("api_token".to_string());
        let transport: Arc<dyn VaultTransport> = Arc::new(StubTransport::new(vec![
            VaultHttpResponse {
                status: StatusCode::OK,
                body: r#"{"data":{"ttl":3600}}"#.to_string(),
            },
            VaultHttpResponse {
                status: StatusCode::OK,
                body: serde_json::json!({ "data": { "data": fixture } }).to_string(),
            },
        ]));
        let client = VaultClient::with_transport(
            "http://vault.test".to_string(),
            "token".to_string(),
            "secret/base/status_panel".to_string(),
            transport,
        );

        let error = client
            .fetch_npm_credentials("server-123")
            .await
            .expect_err("auth mode validation");

        assert!(matches!(error, NpmCredentialError::UnknownAuthMode { .. }));
    }

    // stacker BUGS.md #38: the failure must carry the endpoint and cause — a
    // context-free "Vault is unavailable" left every remote proxy command
    // undiagnosable.
    #[test]
    fn vault_unavailable_operator_message_carries_reason() {
        let error = NpmCredentialError::VaultUnavailable {
            reason: "https://vault.try.direct:8443 — connection refused".to_string(),
        };
        assert_eq!(error.code(), "vault_unavailable");
        let message = error.operator_message();
        assert!(
            message.contains("https://vault.try.direct:8443"),
            "{message}"
        );
        assert!(message.contains("connection refused"), "{message}");
    }

    #[test]
    fn sanitized_endpoint_drops_path_and_query() {
        assert_eq!(
            sanitized_endpoint(
                "https://vault.try.direct:8443/v1/secret/base/status_panel/hosts/9/npm_credentials"
            ),
            "https://vault.try.direct:8443"
        );
        assert_eq!(sanitized_endpoint("http://vault:8200"), "http://vault:8200");
    }

    // stacker BUGS.md #38: a configured-but-unusable client certificate is a
    // misconfiguration — it must fail loudly instead of silently degrading to
    // a TLS connection Vault refuses.
    #[test]
    fn load_mtls_identity_fails_loudly_when_configured_certificate_is_missing() {
        let _guard = ENV_LOCK.lock().unwrap();
        std::env::remove_var("VAULT_CLIENT_CERT");
        std::env::remove_var("VAULT_CLIENT_KEY");
        std::env::set_var("VAULT_CLIENT_CERT_PATH", "/nonexistent/mtls-client.crt");
        std::env::set_var("VAULT_CLIENT_KEY_PATH", "/nonexistent/mtls-client.key");

        let error = load_mtls_identity().expect_err("missing cert files must fail");
        assert!(error.contains("VAULT_CLIENT_CERT_PATH"), "{error}");

        std::env::remove_var("VAULT_CLIENT_CERT_PATH");
        std::env::remove_var("VAULT_CLIENT_KEY_PATH");
        assert!(load_mtls_identity()
            .expect("unconfigured mTLS degrades gracefully")
            .is_none());
    }
}
