//! `build_release`: build and run one commit of a git repository with
//! supplied build files, keeping the previous version running until the new
//! one is healthy.
//!
//! Security rules:
//! - the git token lives only in the environment of the git child process and
//!   is offered by a credential helper to the repository's own host; it is
//!   never written to disk, into `.git/config`, a URL, a log or the result;
//! - only `https` is allowed for git (also for submodules);
//! - every build file is written inside the release workspace (no absolute
//!   paths, no `..`, nothing under `.git`);
//! - nothing runs before the whole request is validated;
//! - git and `docker compose` start with an empty environment plus a short
//!   allowlist, so nothing of the agent's own environment (its token, its
//!   Vault settings) reaches them or the release;
//! - release `env_vars` are never written into the workspace (it is the
//!   build context, so a file there ends up in the image): they go to
//!   `.releases/<app>/<sha>.env` next to it (0600), which compose gets as
//!   `--env-file` for `${VAR}` interpolation and, through a generated
//!   override, as `env_file:` of every service built from the repository;
//!   values are quoted so compose reads them back byte for byte;
//! - every service built from the repository is tagged per release
//!   (`<project>-<service>:<sha>`), so a rollback starts the previous image,
//!   not the one the failed release just built.

use std::collections::HashMap;
use std::path::{Component, Path, PathBuf};

/// One build file of a release: a path relative to the repository root.
#[derive(Clone, PartialEq, Eq, serde::Deserialize)]
pub struct ReleaseFile {
    pub path: String,
    pub content: String,
}

impl std::fmt::Debug for ReleaseFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReleaseFile")
            .field("path", &self.path)
            .field("bytes", &self.content.len())
            .finish()
    }
}

/// A failed step: a stable code plus a human message (never the token).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StepError {
    pub code: &'static str,
    pub message: String,
}

impl StepError {
    fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

/// What the command asks for, after `normalize`.
#[derive(Clone)]
pub struct Request {
    pub app_code: String,
    pub repo_url: String,
    pub commit: String,
    pub git_token: String,
    pub files: Vec<ReleaseFile>,
    pub env_vars: HashMap<String, String>,
    pub compose_file: String,
}

impl std::fmt::Debug for Request {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Request")
            .field("app_code", &self.app_code)
            .field("repo_url", &self.repo_url)
            .field("commit", &self.commit)
            .field("git_token", &"[REDACTED]")
            .field("files", &self.files)
            .field("env_vars", &self.env_vars.keys().collect::<Vec<_>>())
            .field("compose_file", &self.compose_file)
            .finish()
    }
}

/// Validate everything before anything runs (production: https only).
pub fn validate(request: &Request) -> Result<(), StepError> {
    validate_with(request, GitOptions::default())
}

/// [`validate`], with `allow_file` accepting a local `file://` repository
/// (tests only).
fn validate_with(request: &Request, git: GitOptions) -> Result<(), StepError> {
    let invalid = |message: &str| Err(StepError::new("invalid_payload", message));
    let app_ok = !request.app_code.is_empty()
        && request.app_code.len() <= 64
        && request
            .app_code
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        && !request.app_code.starts_with('-');
    if !app_ok {
        return invalid("app_code must be letters, digits, '-' or '_'");
    }
    let commit_ok = request.commit.len() == 40
        && request
            .commit
            .chars()
            .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c));
    if !commit_ok {
        return invalid("commit must be a full 40-character lowercase SHA");
    }
    let local = git.allow_file && request.repo_url.starts_with("file://");
    if !local && repo_host(&request.repo_url).is_none() {
        return invalid("repo_url must be https://<host>/<path> without credentials");
    }
    if request.git_token.trim().is_empty() {
        return invalid("git_token is required");
    }
    for path in request
        .files
        .iter()
        .map(|f| f.path.as_str())
        .chain(std::iter::once(request.compose_file.as_str()))
    {
        if !safe_relative_path(path) {
            return Err(StepError::new(
                "path_outside_workspace",
                format!("{path:?} is not a path inside the release workspace"),
            ));
        }
    }
    for key in request.env_vars.keys() {
        let key_ok = !key.is_empty()
            && key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
            && !key.starts_with(|c: char| c.is_ascii_digit());
        if !key_ok {
            return invalid("env_vars keys must be [A-Za-z_][A-Za-z0-9_]*");
        }
        if reserved_env_key(key) {
            return invalid(&format!(
                "env_vars key {key:?} is reserved: it would change how docker compose runs"
            ));
        }
    }
    if request
        .env_vars
        .values()
        .any(|v| v.contains('\n') || v.contains('\r') || v.contains('\0'))
    {
        return invalid("env_vars values must be single-line");
    }
    Ok(())
}

/// Names a release may not set: they reach the `docker compose` process
/// environment and would change the Docker CLI itself (its daemon, its
/// config, its plugins, the dynamic loader) rather than the application.
fn reserved_env_key(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    COMPOSE_ENV_ALLOWLIST.contains(&upper.as_str())
        || [
            "DOCKER_",
            "COMPOSE_",
            "BUILDKIT_",
            "BUILDX_",
            "LD_",
            "DYLD_",
        ]
        .iter()
        .any(|prefix| upper.starts_with(prefix))
}

/// The only variables of the agent's environment `docker compose` inherits:
/// `PATH` to find the CLI and its plugins, `HOME` for `~/.docker` (contexts,
/// registry credentials, CLI plugins) and the documented Docker CLI
/// connection settings. Everything else - the agent token, Vault settings,
/// the deployment hash - stays in the agent.
const COMPOSE_ENV_ALLOWLIST: &[&str] = &[
    "PATH",
    "HOME",
    "DOCKER_HOST",
    "DOCKER_CONTEXT",
    "DOCKER_CONFIG",
    "DOCKER_CERT_PATH",
    "DOCKER_TLS_VERIFY",
    "DOCKER_API_VERSION",
];

/// The only variables of the agent's environment git inherits: `PATH` and
/// `HOME`, plus TLS trust and proxy settings an https fetch may need on a
/// server.
const GIT_ENV_ALLOWLIST: &[&str] = &[
    "PATH",
    "HOME",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "HTTPS_PROXY",
    "https_proxy",
    "HTTP_PROXY",
    "http_proxy",
    "NO_PROXY",
    "no_proxy",
];

/// The environment of a child process: the `allowlist` part of `inherited`,
/// then `extra` (which wins).
fn child_env(
    inherited: impl IntoIterator<Item = (String, String)>,
    allowlist: &[&str],
    extra: &HashMap<String, String>,
) -> Vec<(String, String)> {
    let mut env: Vec<(String, String)> = inherited
        .into_iter()
        .filter(|(key, _)| allowlist.contains(&key.as_str()) && !extra.contains_key(key))
        .collect();
    let mut added: Vec<_> = extra.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
    added.sort();
    env.extend(added);
    env
}

/// The host of a plain `https://host/path` URL: no credentials, no port
/// games with spaces, a non-empty path. `None` for anything else.
pub fn repo_host(url: &str) -> Option<String> {
    let rest = url.strip_prefix("https://")?;
    if url.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return None;
    }
    let (authority, path) = rest.split_once('/')?;
    if authority.is_empty() || authority.contains('@') || path.trim_matches('/').is_empty() {
        return None;
    }
    let host_ok = authority
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == ':');
    host_ok.then(|| authority.to_ascii_lowercase())
}

/// Is `path` a safe relative path inside a workspace: relative, no `..`, no
/// `.git` component, not empty or `.`?
pub fn safe_relative_path(path: &str) -> bool {
    if path.is_empty() || path.contains('\\') || path.contains('\0') {
        return false;
    }
    let p = Path::new(path);
    if p.is_absolute() {
        return false;
    }
    let mut normal = 0;
    for component in p.components() {
        match component {
            Component::Normal(part) => {
                if part == ".git" {
                    return false;
                }
                normal += 1;
            }
            Component::CurDir => {}
            _ => return false,
        }
    }
    normal > 0
}

/// `<base>/.releases/<app_code>`: where the workspaces of an app live.
pub fn releases_dir(base: &Path, app_code: &str) -> PathBuf {
    base.join(".releases").join(app_code)
}

/// Environment variable the credential helper reads the token from. Set only
/// on the git child processes.
const TOKEN_ENV: &str = "BUILD_RELEASE_GIT_TOKEN";

/// Git options for fetching. `allow_file` exists for tests (a local
/// repository); production allows https only.
#[derive(Debug, Clone, Copy, Default)]
pub struct GitOptions {
    pub allow_file: bool,
}

/// Git `-c` options for one command: reset any configured helper, offer the
/// token only to `host` over https, allow https only (`allow_file` adds the
/// local protocol for tests). `-c` reaches spawned git processes (submodules)
/// through `GIT_CONFIG_PARAMETERS`, and nothing is written to `.git/config`.
fn git_auth_args(host: &str, options: GitOptions) -> Vec<String> {
    let helper =
        format!(r#"!f() {{ echo username=x-access-token; echo password="${TOKEN_ENV}"; }}; f"#);
    let mut pairs = vec![
        "credential.helper=".to_string(),
        format!("credential.https://{host}.helper={helper}"),
        "protocol.allow=never".to_string(),
        "protocol.https.allow=always".to_string(),
    ];
    if options.allow_file {
        pairs.push("protocol.file.allow=always".to_string());
    }
    pairs
        .into_iter()
        .flat_map(|pair| ["-c".to_string(), pair])
        .collect()
}

/// Run one git command in `dir` with the token in its environment only.
async fn run_git(
    dir: &Path,
    args: &[&str],
    host: &str,
    token: &str,
    options: GitOptions,
) -> Result<String, String> {
    let mut command = tokio::process::Command::new("git");
    command
        .arg("-C")
        .arg(dir)
        .args(git_auth_args(host, options))
        .args(args)
        .env_clear()
        .envs(child_env(
            std::env::vars(),
            GIT_ENV_ALLOWLIST,
            &HashMap::from([
                (TOKEN_ENV.to_string(), token.to_string()),
                ("GIT_TERMINAL_PROMPT".to_string(), "0".to_string()),
            ]),
        ))
        .stdin(std::process::Stdio::null())
        .kill_on_drop(true);
    let output = tokio::time::timeout(std::time::Duration::from_secs(300), command.output())
        .await
        .map_err(|_| "git timed out after 300s".to_string())?
        .map_err(|error| format!("git could not start: {error}"))?;
    let scrub = |text: &[u8]| String::from_utf8_lossy(text).replace(token, "[REDACTED]");
    if output.status.success() {
        Ok(scrub(&output.stdout).trim().to_string())
    } else {
        Err(scrub(&output.stderr).trim().to_string())
    }
}

/// Fetch exactly `commit` of `url` into a fresh `dir` and check it out
/// (detached). The token is offered only to the URL's host.
pub async fn fetch_commit(
    url: &str,
    token: &str,
    commit: &str,
    dir: &Path,
    options: GitOptions,
) -> Result<(), StepError> {
    let host = if options.allow_file && url.starts_with("file://") {
        "localhost".to_string()
    } else {
        repo_host(url)
            .ok_or_else(|| StepError::new("clone_failed", "repo_url is not plain https"))?
    };
    if dir.exists() {
        tokio::fs::remove_dir_all(dir)
            .await
            .map_err(|error| StepError::new("clone_failed", format!("clear workspace: {error}")))?;
    }
    tokio::fs::create_dir_all(dir)
        .await
        .map_err(|error| StepError::new("clone_failed", format!("create workspace: {error}")))?;
    private_dir(dir)
        .await
        .map_err(|error| StepError::new("clone_failed", format!("create workspace: {error}")))?;
    let fail = |code: &'static str| move |message: String| StepError::new(code, message);

    run_git(dir, &["init", "-q"], &host, token, options)
        .await
        .map_err(fail("clone_failed"))?;
    if let Err(message) = run_git(
        dir,
        &["fetch", "-q", "--depth", "1", "--no-tags", url, commit],
        &host,
        token,
        options,
    )
    .await
    {
        let lower = message.to_ascii_lowercase();
        let missing = [
            "not our ref",
            "couldn't find remote ref",
            "no such remote ref",
            "unadvertised object",
            "not found",
        ]
        .iter()
        .any(|marker| lower.contains(marker));
        return Err(StepError::new(
            if missing {
                "commit_not_found"
            } else {
                "clone_failed"
            },
            message,
        ));
    }
    run_git(
        dir,
        &["checkout", "-q", "--detach", "FETCH_HEAD"],
        &host,
        token,
        options,
    )
    .await
    .map_err(fail("clone_failed"))?;
    run_git(
        dir,
        &[
            "submodule",
            "update",
            "--init",
            "--recursive",
            "--depth",
            "1",
        ],
        &host,
        token,
        options,
    )
    .await
    .map_err(fail("clone_failed"))?;
    let head = run_git(dir, &["rev-parse", "HEAD"], &host, token, options)
        .await
        .map_err(fail("clone_failed"))?;
    if head != commit {
        return Err(StepError::new(
            "commit_not_found",
            format!("workspace is at {head}, not {commit}"),
        ));
    }
    Ok(())
}

/// One `docker compose` invocation of a release.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Invocation {
    /// `-f` files in order: the release compose file first (relative to the
    /// workspace, so the compose project directory stays its directory),
    /// then generated overrides (absolute paths outside the workspace).
    pub files: Vec<String>,
    /// `--env-file` files in order (a later one wins), absolute.
    pub env_files: Vec<PathBuf>,
    pub project: String,
}

impl Invocation {
    /// The global compose arguments: `-p`, every `-f`, every `--env-file`.
    fn args(&self) -> Vec<String> {
        let mut args = vec!["-p".to_string(), self.project.clone()];
        for file in &self.files {
            args.push("-f".to_string());
            args.push(file.clone());
        }
        for env_file in &self.env_files {
            args.push("--env-file".to_string());
            args.push(env_file.to_string_lossy().into_owned());
        }
        args
    }

    fn first_file(&self) -> &str {
        self.files.first().map(String::as_str).unwrap_or_default()
    }
}

/// Docker Compose, behind a trait so the release flow tests without Docker.
#[async_trait::async_trait]
pub trait Compose: Send + Sync {
    /// `docker compose -p <project> -f <file> build` in `dir`.
    async fn build(&self, dir: &Path, file: &str, project: &str) -> Result<(), String>;
    /// `docker compose -p <project> -f <file> up -d --wait` in `dir`: Ok only
    /// when the services are running and healthy.
    async fn up(&self, dir: &Path, file: &str, project: &str) -> Result<(), String>;

    /// `docker compose <invocation> config --format json` in `dir`: the
    /// resolved project. The default (for fakes) is an empty project, so no
    /// service gets an override; [`DockerCompose`] runs the real command.
    async fn config_with(&self, dir: &Path, invocation: &Invocation) -> Result<String, String> {
        let _ = (dir, invocation);
        Ok("{}".to_string())
    }

    /// [`Compose::build`] with every `-f` and `--env-file` of `invocation`.
    /// The default calls [`Compose::build`] with the release compose file.
    async fn build_with(&self, dir: &Path, invocation: &Invocation) -> Result<(), String> {
        self.build(dir, invocation.first_file(), &invocation.project)
            .await
    }

    /// [`Compose::up`] with every `-f` and `--env-file` of `invocation`.
    /// The default calls [`Compose::up`] with the release compose file.
    async fn up_with(&self, dir: &Path, invocation: &Invocation) -> Result<(), String> {
        self.up(dir, invocation.first_file(), &invocation.project)
            .await
    }

    /// `docker image rm <images>`: the images of a pruned release. Best
    /// effort (an image still in use stays). The default does nothing.
    async fn remove_images(&self, images: &[String]) -> Result<(), String> {
        let _ = images;
        Ok(())
    }
}

/// The env file of release `sha`: next to its workspace, outside the build
/// context.
fn env_file_path(dir: &Path, sha: &str) -> PathBuf {
    dir.join(format!("{sha}.env"))
}

/// The generated compose override of release `sha`, next to its workspace.
fn override_path(dir: &Path, sha: &str) -> PathBuf {
    dir.join(format!("{sha}.override.yml"))
}

/// One `KEY=value` line of a compose env file, written so compose reads the
/// value back byte for byte: plain values as they are; otherwise single
/// quotes (no interpolation, no escapes inside), or, for a value with a
/// `'`, double quotes with `\`, `"` and `$` escaped.
fn env_file_line(key: &str, value: &str) -> String {
    let plain = !value.is_empty()
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "_-./:@+,%".contains(c));
    if plain {
        format!("{key}={value}\n")
    } else if !value.contains('\'') {
        format!("{key}='{value}'\n")
    } else {
        let escaped = value
            .replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('$', "\\$");
        format!("{key}=\"{escaped}\"\n")
    }
}

/// The body of a release env file (keys sorted).
fn env_file_body(env_vars: &HashMap<String, String>) -> String {
    let mut keys: Vec<_> = env_vars.keys().collect();
    keys.sort();
    keys.into_iter()
        .map(|key| env_file_line(key, &env_vars[key]))
        .collect()
}

/// The services of a resolved compose project (`config --format json`) that
/// are built from the repository (`build:`): the app's own services. Image-
/// only services (a database, a proxy) do not get the release secrets.
fn built_services(config_json: &str) -> Result<Vec<String>, String> {
    let value: serde_json::Value = serde_json::from_str(config_json)
        .map_err(|error| format!("docker compose config is not JSON: {error}"))?;
    let mut names: Vec<String> = value
        .get("services")
        .and_then(|services| services.as_object())
        .map(|services| {
            services
                .iter()
                .filter(|(_, service)| service.get("build").is_some())
                .map(|(name, _)| name.clone())
                .collect()
        })
        .unwrap_or_default();
    names.sort();
    Ok(names)
}

/// The override for the built `services`: each gets the release env file as
/// `env_file:`, so the container sees every release variable even when the
/// compose file does not reference it. JSON is YAML, and serde quotes the
/// names and the path.
#[cfg(test)]
fn release_override(services: &[String], env_file: &Path) -> String {
    override_body(&release_override_value(services, env_file))
}

fn release_override_value(services: &[String], env_file: &Path) -> serde_json::Value {
    let services: serde_json::Map<String, serde_json::Value> = services
        .iter()
        .map(|name| {
            (
                name.clone(),
                serde_json::json!({ "env_file": [env_file.to_string_lossy()] }),
            )
        })
        .collect();
    serde_json::json!({ "services": services })
}

fn override_body(value: &serde_json::Value) -> String {
    let mut body = serde_json::to_string_pretty(value).unwrap_or_else(|_| "{}".to_string());
    body.push('\n');
    body
}

/// The image of built `service` in release `sha`. Compose would name it
/// `<project>-<service>` for every release, so a new build overwrote the
/// image a rollback needs; a tag per release keeps it.
fn release_image(project: &str, service: &str, sha: &str) -> String {
    format!("{project}-{}:{sha}", service.to_ascii_lowercase())
}

/// The release images named in an override file (empty when unreadable).
fn images_in_override(body: &str) -> Vec<String> {
    let Ok(value) = serde_json::from_str::<serde_json::Value>(body) else {
        return Vec::new();
    };
    let mut images: Vec<String> = value
        .get("services")
        .and_then(|services| services.as_object())
        .map(|services| {
            services
                .values()
                .filter_map(|service| service.get("image")?.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    images.sort();
    images
}

/// The `.env` compose itself reads from the project directory (the compose
/// file's directory) when no `--env-file` is given. Passing `--env-file`
/// turns that lookup off, so it is passed explicitly, first; it must stay
/// inside the workspace (a repository symlink could point anywhere).
async fn project_dotenv(
    workspace: &Path,
    compose_file: &str,
) -> Result<Option<PathBuf>, StepError> {
    let Some(project_dir) = workspace.join(compose_file).parent().map(Path::to_path_buf) else {
        return Ok(None);
    };
    let dotenv = project_dir.join(".env");
    if tokio::fs::symlink_metadata(&dotenv).await.is_err() {
        return Ok(None);
    }
    let outside = || {
        StepError::new(
            "path_outside_workspace",
            "the compose project's .env is not a file inside the release workspace",
        )
    };
    let real = tokio::fs::canonicalize(&dotenv)
        .await
        .map_err(|_| outside())?;
    let root = tokio::fs::canonicalize(workspace)
        .await
        .map_err(|_| outside())?;
    if !real.starts_with(&root) || !real.is_file() {
        return Err(outside());
    }
    Ok(Some(real))
}

/// The compose invocation for the release in `workspace` (named `sha`):
/// the release compose file plus the generated override (written to the
/// releases `dir`), the project's own `.env` (if any) and `env_file`.
#[allow(clippy::too_many_arguments)]
async fn prepare(
    compose: &dyn Compose,
    dir: &Path,
    workspace: &Path,
    sha: &str,
    compose_file: &str,
    project: &str,
    env_file: &Path,
) -> Result<Invocation, String> {
    let mut env_files = Vec::new();
    if let Some(dotenv) = project_dotenv(workspace, compose_file)
        .await
        .map_err(|error| error.message)?
    {
        env_files.push(dotenv);
    }
    env_files.push(env_file.to_path_buf());
    let mut invocation = Invocation {
        files: vec![compose_file.to_string()],
        env_files,
        project: project.to_string(),
    };
    let config = compose.config_with(workspace, &invocation).await?;
    let services = built_services(&config)?;
    let mut value = release_override_value(&services, env_file);
    for service in &services {
        value["services"][service.as_str()]["image"] =
            serde_json::Value::String(release_image(project, service, sha));
    }
    let overlay = override_path(dir, sha);
    let name = format!("{sha}.override.yml");
    write_inside(dir, &name, override_body(&value).as_bytes(), 0o600)
        .await
        .map_err(|error| error.message)?;
    invocation
        .files
        .push(overlay.to_string_lossy().into_owned());
    Ok(invocation)
}

/// A release file in the releases dir: `<sha>`, `<sha>.env` or
/// `<sha>.override.yml`; returns the SHA.
fn release_sha_of(name: &str) -> Option<&str> {
    let sha = name
        .strip_suffix(".env")
        .or_else(|| name.strip_suffix(".override.yml"))
        .unwrap_or(name);
    (sha.len() == 40 && sha.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))).then_some(sha)
}

/// The outcome of a successful release.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Released {
    pub commit: String,
    pub previous: Option<String>,
}

/// Write `content` to `workspace/rel` without leaving the workspace: every
/// directory on the way must be a real directory (a symlink from the
/// repository could point anywhere), and a symlink at the destination is
/// replaced, not followed.
async fn write_inside(
    workspace: &Path,
    rel: &str,
    content: &[u8],
    mode: u32,
) -> Result<(), StepError> {
    let outside = || {
        StepError::new(
            "path_outside_workspace",
            format!("{rel:?} leaves the release workspace through a symlink"),
        )
    };
    let io = |error: std::io::Error| StepError::new("write_failed", format!("{rel}: {error}"));
    let target = workspace.join(rel);
    let mut current = workspace.to_path_buf();
    let parts: Vec<_> = Path::new(rel).components().collect();
    for part in &parts[..parts.len().saturating_sub(1)] {
        if let Component::Normal(name) = part {
            current.push(name);
            match tokio::fs::symlink_metadata(&current).await {
                Ok(meta) if meta.file_type().is_symlink() => return Err(outside()),
                Ok(meta) if meta.is_dir() => {}
                Ok(_) => return Err(outside()),
                Err(_) => tokio::fs::create_dir(&current).await.map_err(io)?,
            }
        }
    }
    if let Ok(meta) = tokio::fs::symlink_metadata(&target).await {
        if meta.file_type().is_symlink() || meta.is_file() {
            tokio::fs::remove_file(&target).await.map_err(io)?;
        } else {
            return Err(outside());
        }
    }
    let mut options = tokio::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(mode);
    #[cfg(not(unix))]
    let _ = mode;
    let mut file = options.open(&target).await.map_err(io)?;
    use tokio::io::AsyncWriteExt;
    file.write_all(content).await.map_err(io)?;
    file.flush().await.map_err(io)?;
    Ok(())
}

/// The last `max` characters of `text`, for a result.
fn tail(text: &str, max: usize) -> String {
    let count = text.chars().count();
    if count <= max {
        return text.to_string();
    }
    text.chars().skip(count - max).collect()
}

const CURRENT: &str = "current";

/// A release workspace holds source; only the owning user may read
/// it.
#[cfg(unix)]
async fn private_dir(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    tokio::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).await
}

#[cfg(not(unix))]
async fn private_dir(_path: &Path) -> std::io::Result<()> {
    Ok(())
}

/// Build and run `request` under `base` (the app's project directory).
/// Keeps the previous version running until the new one is healthy; rolls
/// back to it when the new one fails to start.
pub async fn run(
    request: &Request,
    base: &Path,
    compose: &dyn Compose,
    git: GitOptions,
) -> Result<Released, StepError> {
    validate_with(request, git)?;
    // N3a F1: a build/up log tail may echo an env value as well as the git
    // token, so scrub every secret-ish string in the same pass. Values under
    // 8 characters are left alone - they would mangle ordinary output (the
    // same threshold the secret redaction uses elsewhere).
    let secrets: Vec<&str> = std::iter::once(request.git_token.as_str())
        .chain(
            request
                .env_vars
                .values()
                .map(String::as_str)
                .filter(|value| value.len() >= 8),
        )
        .collect();
    let scrub = |text: String| {
        let mut out = text;
        for secret in &secrets {
            out = out.replace(secret, "[REDACTED]");
        }
        out
    };
    let dir = releases_dir(base, &request.app_code);
    tokio::fs::create_dir_all(&dir)
        .await
        .map_err(|error| StepError::new("write_failed", format!("releases dir: {error}")))?;
    private_dir(&dir)
        .await
        .map_err(|error| StepError::new("write_failed", format!("releases dir: {error}")))?;
    let previous = tokio::fs::read_to_string(dir.join(CURRENT))
        .await
        .ok()
        .map(|text| text.trim().to_string())
        .filter(|commit| !commit.is_empty() && commit != &request.commit);
    let workspace = dir.join(&request.commit);
    let project = request.app_code.to_ascii_lowercase();

    fetch_commit(
        &request.repo_url,
        &request.git_token,
        &request.commit,
        &workspace,
        git,
    )
    .await?;
    for file in &request.files {
        write_inside(&workspace, &file.path, file.content.as_bytes(), 0o644).await?;
    }
    // `env_vars` are not written into the workspace: the workspace is the
    // build context, so a `.env` there would be copied into the image (and
    // served as a file by a static site). They go next to it instead.
    let env_file = env_file_path(&dir, &request.commit);
    write_inside(
        &dir,
        &format!("{}.env", request.commit),
        env_file_body(&request.env_vars).as_bytes(),
        0o600,
    )
    .await?;
    let remove_release_files = || async {
        let _ = tokio::fs::remove_file(&env_file).await;
        let _ = tokio::fs::remove_file(override_path(&dir, &request.commit)).await;
    };

    let invocation = match prepare(
        compose,
        &dir,
        &workspace,
        &request.commit,
        &request.compose_file,
        &project,
        &env_file,
    )
    .await
    {
        Ok(invocation) => invocation,
        Err(output) => {
            remove_release_files().await;
            return Err(StepError::new("build_failed", tail(&scrub(output), 4000)));
        }
    };
    if let Err(output) = compose.build_with(&workspace, &invocation).await {
        // Nothing of this release runs: its secrets need not stay on disk.
        remove_release_files().await;
        return Err(StepError::new("build_failed", tail(&scrub(output), 4000)));
    }
    if let Err(output) = compose.up_with(&workspace, &invocation).await {
        let reason = tail(&scrub(output), 4000);
        let Some(previous) = previous else {
            return Err(StepError::new(
                "start_failed",
                format!("{reason}\nno previous version to roll back to"),
            ));
        };
        // The rollback starts the previous code with the env of THIS request:
        // the control plane sends the current secrets with every release, and
        // a secret rotated since the previous release must not come back.
        let previous_workspace = dir.join(&previous);
        let rollback = match prepare(
            compose,
            &dir,
            &previous_workspace,
            &previous,
            &request.compose_file,
            &project,
            &env_file,
        )
        .await
        {
            Ok(invocation) => compose.up_with(&previous_workspace, &invocation).await,
            Err(output) => Err(output),
        };
        return match rollback {
            Ok(()) => Err(StepError::new(
                "start_failed",
                format!("{reason}\nrolled back to {previous}"),
            )),
            Err(again) => Err(StepError::new(
                "rollback_failed",
                format!(
                    "{reason}\nrollback to {previous} failed: {}",
                    tail(&scrub(again), 2000)
                ),
            )),
        };
    }

    tokio::fs::write(dir.join(CURRENT), format!("{}\n", request.commit))
        .await
        .map_err(|error| StepError::new("write_failed", format!("current: {error}")))?;
    // Keep the running release and the one before it (one rollback): their
    // workspaces, env files and overrides. Only release entries (named by a
    // full commit SHA) are pruned.
    if let Ok(mut entries) = tokio::fs::read_dir(&dir).await {
        while let Ok(Some(entry)) = entries.next_entry().await {
            let name = entry.file_name().to_string_lossy().into_owned();
            let Some(sha) = release_sha_of(&name) else {
                continue;
            };
            if sha == request.commit || Some(sha) == previous.as_deref() {
                continue;
            }
            let Ok(meta) = tokio::fs::symlink_metadata(entry.path()).await else {
                continue;
            };
            if name == sha && meta.is_dir() {
                let _ = tokio::fs::remove_dir_all(entry.path()).await;
            } else if name != sha && meta.is_file() {
                if name.ends_with(".override.yml") {
                    if let Ok(body) = tokio::fs::read_to_string(entry.path()).await {
                        let images = images_in_override(&body);
                        if !images.is_empty() {
                            let _ = compose.remove_images(&images).await;
                        }
                    }
                }
                let _ = tokio::fs::remove_file(entry.path()).await;
            }
        }
    }
    Ok(Released {
        commit: request.commit.clone(),
        previous,
    })
}

/// The `build_release` command as it arrives from the control plane.
#[derive(Clone, serde::Deserialize)]
pub struct BuildReleaseCommand {
    #[serde(default)]
    pub deployment_hash: String,
    #[serde(default)]
    pub app_code: String,
    #[serde(default)]
    pub repo_url: String,
    #[serde(default)]
    pub commit: String,
    /// Short-lived HTTPS token with read access to the repository. Secret.
    #[serde(default)]
    pub git_token: String,
    #[serde(default)]
    pub files: Vec<ReleaseFile>,
    #[serde(default)]
    pub env_vars: HashMap<String, String>,
    /// Compose file of the release, relative to the repository root.
    #[serde(default = "default_compose_file")]
    pub compose_file: String,
}

fn default_compose_file() -> String {
    "docker-compose.yml".to_string()
}

impl std::fmt::Debug for BuildReleaseCommand {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BuildReleaseCommand")
            .field("deployment_hash", &self.deployment_hash)
            .field("app_code", &self.app_code)
            .field("repo_url", &self.repo_url)
            .field("commit", &self.commit)
            .field("git_token", &"[REDACTED]")
            .field("files", &self.files)
            .field("env_vars", &self.env_vars.keys().collect::<Vec<_>>())
            .field("compose_file", &self.compose_file)
            .finish()
    }
}

impl BuildReleaseCommand {
    pub fn normalize(mut self) -> Self {
        self.deployment_hash = self.deployment_hash.trim().to_string();
        self.app_code = self.app_code.trim().to_string();
        self.repo_url = self.repo_url.trim().to_string();
        self.commit = self.commit.trim().to_string();
        self.compose_file = self.compose_file.trim().to_string();
        self
    }

    /// Fill the deployment and app from the command envelope when absent.
    pub fn with_context(mut self, deployment_hash: Option<&str>, app_code: Option<&str>) -> Self {
        if self.deployment_hash.is_empty() {
            if let Some(hash) = deployment_hash {
                self.deployment_hash = hash.to_string();
            }
        }
        if self.app_code.is_empty() {
            if let Some(code) = app_code {
                self.app_code = code.to_string();
            }
        }
        self
    }

    /// Envelope checks at parse time; the full check runs in [`run`].
    pub fn validate(&self) -> anyhow::Result<()> {
        if self.deployment_hash.is_empty() {
            anyhow::bail!("deployment_hash is required");
        }
        if self.app_code.is_empty() {
            anyhow::bail!("app_code is required");
        }
        Ok(())
    }

    pub fn request(&self) -> Request {
        Request {
            app_code: self.app_code.clone(),
            repo_url: self.repo_url.clone(),
            commit: self.commit.clone(),
            git_token: self.git_token.clone(),
            files: self.files.clone(),
            env_vars: self.env_vars.clone(),
            compose_file: self.compose_file.clone(),
        }
    }
}

/// The real Docker Compose (`docker compose` CLI).
pub struct DockerCompose;

/// A compose CLI at `program` (`docker` in production; a fake in tests).
struct CliCompose<'a> {
    program: &'a Path,
}

impl CliCompose<'_> {
    /// Run `<program> compose <args>` in `dir` with an empty environment
    /// plus [`COMPOSE_ENV_ALLOWLIST`]; Ok carries stdout. Release values come
    /// from the `--env-file` arguments, never from this environment.
    async fn run(&self, dir: &Path, args: &[String], timeout_secs: u64) -> Result<String, String> {
        let mut full = vec!["compose".to_string()];
        full.extend_from_slice(args);
        self.exec(dir, &full, timeout_secs).await
    }

    /// Run `<program> <args>` in `dir` with the same environment rules.
    async fn exec(&self, dir: &Path, args: &[String], timeout_secs: u64) -> Result<String, String> {
        let mut command = tokio::process::Command::new(self.program);
        command
            .current_dir(dir)
            .args(args)
            .env_clear()
            .envs(child_env(
                std::env::vars(),
                COMPOSE_ENV_ALLOWLIST,
                &HashMap::new(),
            ))
            .stdin(std::process::Stdio::null())
            .kill_on_drop(true);
        let output = tokio::time::timeout(
            std::time::Duration::from_secs(timeout_secs),
            command.output(),
        )
        .await
        .map_err(|_| format!("docker {} timed out after {timeout_secs}s", args.join(" ")))?
        .map_err(|error| format!("docker could not start: {error}"))?;
        if output.status.success() {
            Ok(String::from_utf8_lossy(&output.stdout).into_owned())
        } else {
            let mut text = String::from_utf8_lossy(&output.stdout).into_owned();
            text.push_str(&String::from_utf8_lossy(&output.stderr));
            Err(text)
        }
    }

    fn with(invocation: &Invocation, tail: &[&str]) -> Vec<String> {
        let mut args = invocation.args();
        args.extend(tail.iter().map(|arg| arg.to_string()));
        args
    }
}

#[async_trait::async_trait]
impl Compose for CliCompose<'_> {
    async fn build(&self, dir: &Path, file: &str, project: &str) -> Result<(), String> {
        self.build_with(dir, &plain_invocation(file, project)).await
    }

    async fn up(&self, dir: &Path, file: &str, project: &str) -> Result<(), String> {
        self.up_with(dir, &plain_invocation(file, project)).await
    }

    async fn config_with(&self, dir: &Path, invocation: &Invocation) -> Result<String, String> {
        let args = Self::with(invocation, &["config", "--format", "json"]);
        self.run(dir, &args, 120).await
    }

    async fn build_with(&self, dir: &Path, invocation: &Invocation) -> Result<(), String> {
        let args = Self::with(invocation, &["build"]);
        self.run(dir, &args, 1200).await.map(|_| ())
    }

    async fn up_with(&self, dir: &Path, invocation: &Invocation) -> Result<(), String> {
        let args = Self::with(
            invocation,
            &[
                "up",
                "-d",
                "--remove-orphans",
                "--wait",
                "--wait-timeout",
                "180",
            ],
        );
        self.run(dir, &args, 300).await.map(|_| ())
    }

    async fn remove_images(&self, images: &[String]) -> Result<(), String> {
        let mut args = vec!["image".to_string(), "rm".to_string()];
        args.extend_from_slice(images);
        self.exec(&std::env::temp_dir(), &args, 120)
            .await
            .map(|_| ())
    }
}

fn plain_invocation(file: &str, project: &str) -> Invocation {
    Invocation {
        files: vec![file.to_string()],
        env_files: Vec::new(),
        project: project.to_string(),
    }
}

impl DockerCompose {
    fn cli() -> CliCompose<'static> {
        CliCompose {
            program: Path::new("docker"),
        }
    }
}

#[async_trait::async_trait]
impl Compose for DockerCompose {
    async fn build(&self, dir: &Path, file: &str, project: &str) -> Result<(), String> {
        Self::cli().build(dir, file, project).await
    }

    async fn up(&self, dir: &Path, file: &str, project: &str) -> Result<(), String> {
        Self::cli().up(dir, file, project).await
    }

    async fn config_with(&self, dir: &Path, invocation: &Invocation) -> Result<String, String> {
        Self::cli().config_with(dir, invocation).await
    }

    async fn build_with(&self, dir: &Path, invocation: &Invocation) -> Result<(), String> {
        Self::cli().build_with(dir, invocation).await
    }

    async fn up_with(&self, dir: &Path, invocation: &Invocation) -> Result<(), String> {
        Self::cli().up_with(dir, invocation).await
    }

    async fn remove_images(&self, images: &[String]) -> Result<(), String> {
        Self::cli().remove_images(images).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHA: &str = "0123456789abcdef0123456789abcdef01234567";

    fn request() -> Request {
        Request {
            app_code: "shop".into(),
            repo_url: "https://github.com/acme/shop".into(),
            commit: SHA.into(),
            git_token: "ghs_secret_token_value".into(),
            files: vec![ReleaseFile {
                path: "Dockerfile".into(),
                content: "FROM node:22\n".into(),
            }],
            env_vars: HashMap::new(),
            compose_file: ".stacker/docker-compose.yml".into(),
        }
    }

    #[test]
    fn a_complete_request_is_valid() {
        assert_eq!(validate(&request()), Ok(()));
    }

    #[test]
    fn a_commit_must_be_a_full_lowercase_sha() {
        for commit in [
            "main",
            "0123456",
            &SHA.to_uppercase(),
            &format!("{SHA}0"),
            "",
        ] {
            let mut r = request();
            r.commit = commit.to_string();
            assert_eq!(
                validate(&r).unwrap_err().code,
                "invalid_payload",
                "{commit}"
            );
        }
    }

    #[test]
    fn the_repository_url_must_be_plain_https() {
        for url in [
            "git@github.com:acme/shop.git",
            "http://github.com/acme/shop",
            "file:///etc",
            "https://user:pass@github.com/acme/shop",
            "https://github.com/acme/shop with space",
            "https://",
            "ext::sh -c id",
        ] {
            let mut r = request();
            r.repo_url = url.to_string();
            assert_eq!(validate(&r).unwrap_err().code, "invalid_payload", "{url}");
        }
    }

    #[test]
    fn a_token_and_an_app_code_are_required() {
        let mut r = request();
        r.git_token = String::new();
        assert_eq!(validate(&r).unwrap_err().code, "invalid_payload");
        let mut r = request();
        r.app_code = "../x".into();
        assert_eq!(validate(&r).unwrap_err().code, "invalid_payload");
    }

    #[test]
    fn build_files_outside_the_workspace_are_refused() {
        for path in [
            "../etc/passwd",
            "/etc/cron.d/x",
            ".git/config",
            "a/../../escape",
            "a/.git/hooks/x",
            "",
            ".",
        ] {
            let mut r = request();
            r.files[0].path = path.to_string();
            assert_eq!(
                validate(&r).unwrap_err().code,
                "path_outside_workspace",
                "{path:?}"
            );
        }
        let mut r = request();
        r.compose_file = "../compose.yml".into();
        assert_eq!(validate(&r).unwrap_err().code, "path_outside_workspace");
    }

    #[test]
    fn safe_paths_stay_inside() {
        for ok in [
            "Dockerfile",
            ".stacker/docker-compose.yml",
            "config/nginx.conf",
            ".dockerignore",
        ] {
            assert!(safe_relative_path(ok), "{ok}");
        }
    }

    #[test]
    fn debug_output_never_shows_the_token_or_file_contents() {
        let mut r = request();
        r.env_vars
            .insert("STRIPE_KEY".into(), "sk_live_value".into());
        let shown = format!("{r:?}");
        assert!(!shown.contains("ghs_secret_token_value"), "{shown}");
        assert!(!shown.contains("sk_live_value"), "{shown}");
        assert!(!shown.contains("FROM node"), "{shown}");
    }

    // --- fetching the commit ---------------------------------------------

    fn git(dir: &Path, args: &[&str]) -> String {
        let out = std::process::Command::new("git")
            .arg("-C")
            .arg(dir)
            .args([
                "-c",
                "user.name=t",
                "-c",
                "user.email=t@t",
                "-c",
                "init.defaultBranch=main",
            ])
            .args(args)
            .output()
            .expect("git is installed");
        assert!(
            out.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }

    fn temp(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("build-release-{tag}-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// A repository with two commits; returns (url, first sha, second sha).
    fn source_repo() -> (String, String, String) {
        let src = temp("src");
        git(&src, &["init", "-q"]);
        git(&src, &["config", "uploadpack.allowAnySHA1InWant", "true"]);
        std::fs::write(src.join("app.js"), "v1").unwrap();
        git(&src, &["add", "."]);
        git(&src, &["commit", "-qm", "one"]);
        let first = git(&src, &["rev-parse", "HEAD"]);
        std::fs::write(src.join("app.js"), "v2").unwrap();
        git(&src, &["commit", "-qam", "two"]);
        let second = git(&src, &["rev-parse", "HEAD"]);
        (format!("file://{}", src.display()), first, second)
    }

    fn files_containing(root: &Path, needle: &str) -> Vec<PathBuf> {
        let mut found = Vec::new();
        let mut stack = vec![root.to_path_buf()];
        while let Some(dir) = stack.pop() {
            for entry in std::fs::read_dir(&dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    stack.push(path);
                } else if std::fs::read(&path)
                    .map(|b| String::from_utf8_lossy(&b).contains(needle))
                    .unwrap_or(false)
                {
                    found.push(path);
                }
            }
        }
        found
    }

    const TEST_GIT: GitOptions = GitOptions { allow_file: true };

    #[tokio::test]
    async fn the_workspace_is_exactly_the_requested_commit() {
        let (url, first, _second) = source_repo();
        let dir = temp("ws").join("w");
        fetch_commit(&url, "ghs_secret_token_value", &first, &dir, TEST_GIT)
            .await
            .unwrap();
        assert_eq!(git(&dir, &["rev-parse", "HEAD"]), first);
        assert_eq!(std::fs::read_to_string(dir.join("app.js")).unwrap(), "v1");
    }

    #[tokio::test]
    async fn the_token_never_reaches_the_disk() {
        let (url, _first, second) = source_repo();
        let dir = temp("tok").join("w");
        fetch_commit(&url, "ghs_secret_token_value", &second, &dir, TEST_GIT)
            .await
            .unwrap();
        assert!(files_containing(&dir, "ghs_secret_token_value").is_empty());
        let config = std::fs::read_to_string(dir.join(".git/config")).unwrap();
        assert!(!config.contains("ghs_"), "{config}");
        assert!(!config.contains("helper"), "no helper persisted: {config}");
    }

    #[tokio::test]
    async fn a_commit_the_repository_does_not_have_is_commit_not_found() {
        let (url, _, _) = source_repo();
        let dir = temp("miss").join("w");
        let error = fetch_commit(
            &url,
            "ghs_secret_token_value",
            "ffffffffffffffffffffffffffffffffffffffff",
            &dir,
            TEST_GIT,
        )
        .await
        .unwrap_err();
        assert_eq!(error.code, "commit_not_found", "{error:?}");
        assert!(!error.message.contains("ghs_secret_token_value"));
    }

    #[tokio::test]
    async fn file_urls_are_refused_outside_tests() {
        let (url, first, _) = source_repo();
        let dir = temp("nofile").join("w");
        let error = fetch_commit(&url, "t", &first, &dir, GitOptions::default())
            .await
            .unwrap_err();
        assert_eq!(error.code, "clone_failed", "{error:?}");
    }

    // --- the release flow --------------------------------------------------

    /// A Compose that records calls and fails where told.
    #[derive(Default)]
    struct FakeCompose {
        calls: std::sync::Mutex<Vec<String>>,
        fail_build_for: Option<String>,
        fail_up_for: Vec<String>,
    }

    fn commit_of(dir: &Path) -> String {
        git(dir, &["rev-parse", "HEAD"])
    }

    #[async_trait::async_trait]
    impl Compose for FakeCompose {
        async fn build(&self, dir: &Path, file: &str, project: &str) -> Result<(), String> {
            let c = commit_of(dir);
            self.calls
                .lock()
                .unwrap()
                .push(format!("build {project} {file} {}", &c[..7]));
            match &self.fail_build_for {
                Some(f) if *f == c => Err("ERROR: npm ci failed".into()),
                _ => Ok(()),
            }
        }
        async fn up(&self, dir: &Path, file: &str, project: &str) -> Result<(), String> {
            let c = commit_of(dir);
            self.calls
                .lock()
                .unwrap()
                .push(format!("up {project} {file} {}", &c[..7]));
            if self.fail_up_for.contains(&c) {
                Err("container shop-app-1 is unhealthy".into())
            } else {
                Ok(())
            }
        }
    }

    fn release_request(url: &str, commit: &str) -> Request {
        Request {
            app_code: "shop".into(),
            repo_url: url.into(),
            commit: commit.into(),
            git_token: "ghs_secret_token_value".into(),
            files: vec![
                ReleaseFile {
                    path: "Dockerfile".into(),
                    content: "FROM node:22@sha256:abc\n".into(),
                },
                ReleaseFile {
                    path: ".stacker/docker-compose.yml".into(),
                    content: "services: {}\n".into(),
                },
            ],
            env_vars: HashMap::from([("STRIPE_KEY".to_string(), "sk_live_value".to_string())]),
            compose_file: ".stacker/docker-compose.yml".into(),
        }
    }

    fn calls(compose: &FakeCompose) -> Vec<String> {
        compose.calls.lock().unwrap().clone()
    }

    #[tokio::test]
    async fn a_healthy_release_runs_with_its_build_files_and_env() {
        let (url, first, _) = source_repo();
        let base = temp("base");
        let compose = FakeCompose::default();
        let out = run(&release_request(&url, &first), &base, &compose, TEST_GIT)
            .await
            .unwrap();
        assert_eq!(
            out,
            Released {
                commit: first.clone(),
                previous: None
            }
        );
        let ws = releases_dir(&base, "shop").join(&first);
        assert_eq!(
            std::fs::read_to_string(ws.join("Dockerfile")).unwrap(),
            "FROM node:22@sha256:abc\n"
        );
        assert!(!ws.join(".env").exists(), "no .env in the build context");
        let env_file = releases_dir(&base, "shop").join(format!("{first}.env"));
        let env = std::fs::read_to_string(&env_file).unwrap();
        assert!(env.contains("STRIPE_KEY=sk_live_value"), "{env}");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&env_file).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        assert_eq!(
            calls(&compose),
            vec![
                format!("build shop .stacker/docker-compose.yml {}", &first[..7]),
                format!("up shop .stacker/docker-compose.yml {}", &first[..7]),
            ]
        );
        assert!(files_containing(&base, "ghs_secret_token_value").is_empty());
    }

    #[tokio::test]
    async fn a_failed_build_leaves_the_running_version_untouched() {
        let (url, first, second) = source_repo();
        let base = temp("base-fail");
        run(
            &release_request(&url, &first),
            &base,
            &FakeCompose::default(),
            TEST_GIT,
        )
        .await
        .unwrap();
        let compose = FakeCompose {
            fail_build_for: Some(second.clone()),
            ..Default::default()
        };
        let error = run(&release_request(&url, &second), &base, &compose, TEST_GIT)
            .await
            .unwrap_err();
        assert_eq!(error.code, "build_failed");
        assert!(error.message.contains("npm ci failed"), "{error:?}");
        assert!(
            calls(&compose).iter().all(|c| !c.starts_with("up")),
            "nothing restarted: {:?}",
            calls(&compose)
        );
        assert_eq!(
            std::fs::read_to_string(releases_dir(&base, "shop").join("current"))
                .unwrap()
                .trim(),
            first
        );
    }

    #[tokio::test]
    async fn an_unhealthy_release_is_rolled_back() {
        let (url, first, second) = source_repo();
        let base = temp("base-rb");
        run(
            &release_request(&url, &first),
            &base,
            &FakeCompose::default(),
            TEST_GIT,
        )
        .await
        .unwrap();
        let compose = FakeCompose {
            fail_up_for: vec![second.clone()],
            ..Default::default()
        };
        let error = run(&release_request(&url, &second), &base, &compose, TEST_GIT)
            .await
            .unwrap_err();
        assert_eq!(error.code, "start_failed");
        assert!(
            error.message.contains(&format!("rolled back to {first}")),
            "{error:?}"
        );
        assert_eq!(
            calls(&compose).last().unwrap(),
            &format!("up shop .stacker/docker-compose.yml {}", &first[..7]),
            "the previous version is started again"
        );
        assert_eq!(
            std::fs::read_to_string(releases_dir(&base, "shop").join("current"))
                .unwrap()
                .trim(),
            first
        );
    }

    #[tokio::test]
    async fn a_failed_rollback_is_its_own_error() {
        let (url, first, second) = source_repo();
        let base = temp("base-rbf");
        run(
            &release_request(&url, &first),
            &base,
            &FakeCompose::default(),
            TEST_GIT,
        )
        .await
        .unwrap();
        let compose = FakeCompose {
            fail_up_for: vec![first.clone(), second.clone()],
            ..Default::default()
        };
        let error = run(&release_request(&url, &second), &base, &compose, TEST_GIT)
            .await
            .unwrap_err();
        assert_eq!(error.code, "rollback_failed", "{error:?}");
    }

    #[tokio::test]
    async fn a_healthy_release_replaces_the_previous_one_and_keeps_it_for_one_rollback() {
        let (url, first, second) = source_repo();
        let base = temp("base-ok");
        run(
            &release_request(&url, &first),
            &base,
            &FakeCompose::default(),
            TEST_GIT,
        )
        .await
        .unwrap();
        let out = run(
            &release_request(&url, &second),
            &base,
            &FakeCompose::default(),
            TEST_GIT,
        )
        .await
        .unwrap();
        assert_eq!(
            out,
            Released {
                commit: second.clone(),
                previous: Some(first.clone())
            }
        );
        let dir = releases_dir(&base, "shop");
        assert_eq!(
            std::fs::read_to_string(dir.join("current")).unwrap().trim(),
            second
        );
        assert!(dir.join(&first).is_dir(), "kept for one rollback");
    }

    #[tokio::test]
    async fn only_the_current_and_the_previous_workspace_are_kept() {
        let src = temp("src3");
        git(&src, &["init", "-q"]);
        git(&src, &["config", "uploadpack.allowAnySHA1InWant", "true"]);
        let mut shas = Vec::new();
        for v in ["v1", "v2", "v3"] {
            std::fs::write(src.join("app.js"), v).unwrap();
            git(&src, &["add", "."]);
            git(&src, &["commit", "-qm", v]);
            shas.push(git(&src, &["rev-parse", "HEAD"]));
        }
        let url = format!("file://{}", src.display());
        let base = temp("base-prune");
        for sha in &shas {
            run(
                &release_request(&url, sha),
                &base,
                &FakeCompose::default(),
                TEST_GIT,
            )
            .await
            .unwrap();
        }
        let dir = releases_dir(&base, "shop");
        assert!(
            !dir.join(&shas[0]).exists(),
            "the oldest workspace is removed"
        );
        assert!(dir.join(&shas[1]).is_dir() && dir.join(&shas[2]).is_dir());
    }

    #[tokio::test]
    async fn an_invalid_request_runs_nothing() {
        let (url, first, _) = source_repo();
        let base = temp("base-bad");
        let mut request = release_request(&url, &first);
        request.files[0].path = "../escape".into();
        let compose = FakeCompose::default();
        let error = run(&request, &base, &compose, TEST_GIT).await.unwrap_err();
        assert_eq!(error.code, "path_outside_workspace");
        assert!(calls(&compose).is_empty());
        assert!(
            !releases_dir(&base, "shop").exists(),
            "nothing was cloned or written"
        );
    }

    /// A symlink in the repository must not carry a build file outside the
    /// workspace (`config -> /some/dir` + build file `config/x`).
    #[cfg(unix)]
    #[tokio::test]
    async fn a_repository_symlink_cannot_carry_a_build_file_outside() {
        let outside = temp("outside");
        let src = temp("src-link");
        git(&src, &["init", "-q"]);
        git(&src, &["config", "uploadpack.allowAnySHA1InWant", "true"]);
        std::os::unix::fs::symlink(&outside, src.join("config")).unwrap();
        std::os::unix::fs::symlink(outside.join("victim"), src.join("Dockerfile")).unwrap();
        git(&src, &["add", "."]);
        git(&src, &["commit", "-qm", "links"]);
        let sha = git(&src, &["rev-parse", "HEAD"]);
        let url = format!("file://{}", src.display());

        let mut request = release_request(&url, &sha);
        request.files = vec![ReleaseFile {
            path: "config/x".into(),
            content: "pwned".into(),
        }];
        let error = run(
            &request,
            &temp("base-link"),
            &FakeCompose::default(),
            TEST_GIT,
        )
        .await
        .unwrap_err();
        assert_eq!(error.code, "path_outside_workspace", "{error:?}");
        assert!(
            !outside.join("x").exists(),
            "nothing written through the symlink"
        );

        // A symlink AT the destination is replaced, not followed.
        let mut request = release_request(&url, &sha);
        request.files = vec![ReleaseFile {
            path: "Dockerfile".into(),
            content: "FROM x\n".into(),
        }];
        request.compose_file = "Dockerfile".into();
        run(
            &request,
            &temp("base-link2"),
            &FakeCompose::default(),
            TEST_GIT,
        )
        .await
        .unwrap();
        assert!(
            !outside.join("victim").exists(),
            "the symlink target was not written"
        );
    }

    #[test]
    fn multi_line_env_values_are_refused() {
        let mut r = request();
        r.env_vars.insert("A".into(), "one\nB=injected".into());
        assert_eq!(validate(&r).unwrap_err().code, "invalid_payload");
    }

    // --- N3a: the security audit follow-ups --------------------------------

    /// A Compose whose output echoes what the build saw (env values, the git
    /// token) - the shape of an accidental leak in a build log tail.
    struct LeakyCompose;

    #[async_trait::async_trait]
    impl Compose for LeakyCompose {
        async fn build(&self, _dir: &Path, _file: &str, _project: &str) -> Result<(), String> {
            Ok(())
        }
        async fn up(&self, _dir: &Path, _file: &str, _project: &str) -> Result<(), String> {
            Err(concat!(
                "ERROR: failed to start: invalid credentials ",
                "sk_live_value (STRIPE_KEY) for ghs_secret_token_value"
            )
            .into())
        }
    }

    /// N3a F1: the tail of a build/up log may carry an env value or the git
    /// token; the error that reaches `commands` must carry neither.
    #[tokio::test]
    async fn a_failure_message_carries_no_env_value_and_no_git_token() {
        let (url, first, _) = source_repo();
        let error = run(
            &release_request(&url, &first),
            &temp("base-leak"),
            &LeakyCompose,
            TEST_GIT,
        )
        .await
        .unwrap_err();
        assert!(!error.message.contains("sk_live_value"), "{error:?}");
        assert!(
            !error.message.contains("ghs_secret_token_value"),
            "{error:?}"
        );
        assert!(error.message.contains("[REDACTED]"), "{error:?}");
    }

    /// N3a: pruning removes old release workspaces only - directories named
    /// by a full commit SHA. Anything else under the releases dir (a
    /// directory an operator keeps there, or what a symlinked releases dir
    /// points at) is never deleted.
    #[tokio::test]
    async fn pruning_removes_only_release_workspaces() {
        let (url, first, _) = source_repo();
        let base = temp("base-prune-foreign");
        let foreign = releases_dir(&base, "shop").join("keep-me");
        std::fs::create_dir_all(&foreign).unwrap();
        std::fs::write(foreign.join("data"), "x").unwrap();
        run(
            &release_request(&url, &first),
            &base,
            &FakeCompose::default(),
            TEST_GIT,
        )
        .await
        .unwrap();
        assert!(
            foreign.join("data").is_file(),
            "a directory that is not a release workspace survives pruning"
        );
    }

    /// N3a F2: the release workspace holds source and `.env`; only the owning
    /// user may read it.
    #[tokio::test]
    async fn the_release_workspace_is_private_to_the_owner() {
        use std::os::unix::fs::PermissionsExt;
        let (url, first, _) = source_repo();
        let base = temp("base-perms");
        run(
            &release_request(&url, &first),
            &base,
            &FakeCompose::default(),
            TEST_GIT,
        )
        .await
        .unwrap();
        let releases = releases_dir(&base, "shop");
        let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&releases), 0o700, "releases dir {releases:?}");
        assert_eq!(mode(&releases.join(&first)), 0o700, "workspace");
    }

    // --- release env: outside the build context, never the agent's env ----

    /// The release workspace is the build context: a `.env` written there is
    /// copied into the image (and served as a file by a static site).
    #[tokio::test]
    async fn a_release_writes_no_env_file_into_the_workspace() {
        let (url, first, _) = source_repo();
        let base = temp("base-noenv");
        run(
            &release_request(&url, &first),
            &base,
            &FakeCompose::default(),
            TEST_GIT,
        )
        .await
        .unwrap();
        let ws = releases_dir(&base, "shop").join(&first);
        assert!(ws.join("Dockerfile").is_file(), "the release ran");
        assert!(!ws.join(".env").exists(), "no .env in the build context");
        assert!(
            files_containing(&ws, "sk_live_value").is_empty(),
            "no env value inside the workspace: {:?}",
            files_containing(&ws, "sk_live_value")
        );
    }

    /// The agent's own environment (its token, Vault settings, the
    /// deployment hash) is not passed on; the allowlist and the extra
    /// variables are, and the extra ones win.
    #[test]
    fn a_child_gets_only_the_allowlist_and_the_release_env() {
        let inherited = [
            ("PATH", "/usr/bin"),
            ("HOME", "/root"),
            ("DOCKER_HOST", "tcp://127.0.0.1:2375"),
            ("AGENT_TOKEN", "agent-secret"),
            ("AGENT_ID", "agent-1"),
            ("DEPLOYMENT_HASH", "dep"),
            ("STATUS_PANEL_PASSWORD", "panel-secret"),
            ("VAULT_TOKEN", "vault-secret"),
            ("STRIPE_KEY", "agent-side-value"),
        ]
        .map(|(k, v)| (k.to_string(), v.to_string()));
        let extra = HashMap::from([("STRIPE_KEY".to_string(), "release-value".to_string())]);
        let env: HashMap<_, _> = child_env(inherited, COMPOSE_ENV_ALLOWLIST, &extra)
            .into_iter()
            .collect();
        assert_eq!(
            env,
            HashMap::from([
                ("PATH".to_string(), "/usr/bin".to_string()),
                ("HOME".to_string(), "/root".to_string()),
                (
                    "DOCKER_HOST".to_string(),
                    "tcp://127.0.0.1:2375".to_string()
                ),
                ("STRIPE_KEY".to_string(), "release-value".to_string()),
            ])
        );
    }

    /// Release env names that would steer the Docker CLI itself (its daemon,
    /// its config, the loader) are refused before anything runs.
    #[test]
    fn env_names_that_steer_docker_are_refused() {
        for key in [
            "PATH",
            "HOME",
            "DOCKER_HOST",
            "DOCKER_CONFIG",
            "COMPOSE_FILE",
            "COMPOSE_PROJECT_NAME",
            "BUILDKIT_PROGRESS",
            "BUILDX_BUILDER",
            "LD_PRELOAD",
            "DYLD_INSERT_LIBRARIES",
            "docker_host",
        ] {
            let mut r = request();
            r.env_vars.insert(key.into(), "x".into());
            assert_eq!(validate(&r).unwrap_err().code, "invalid_payload", "{key}");
        }
        let mut r = request();
        r.env_vars
            .insert("DATABASE_URL".into(), "postgres://x".into());
        assert_eq!(validate(&r), Ok(()));
    }

    /// Parse `env` output (one `KEY=VALUE` per line; no value has a newline).
    fn parse_env(text: &str) -> HashMap<String, String> {
        text.lines()
            .filter_map(|line| line.split_once('='))
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    /// git runs without the agent's environment: only the allowlist, the
    /// token variable for the credential helper and `GIT_TERMINAL_PROMPT`.
    #[tokio::test]
    async fn git_runs_without_the_agent_environment() {
        assert!(
            std::env::var("CARGO_MANIFEST_DIR").is_ok(),
            "precondition: the test process has a variable outside the allowlist"
        );
        let dir = temp("git-env");
        let out = run_git(
            &dir,
            &["-c", "alias.envdump=!/usr/bin/env", "envdump"],
            "localhost",
            "ghs_secret_token_value",
            TEST_GIT,
        )
        .await
        .unwrap();
        let env = parse_env(&out);
        assert!(
            !env.contains_key("CARGO_MANIFEST_DIR"),
            "the parent's environment leaked into git: {env:?}"
        );
        assert_eq!(
            env.get(TOKEN_ENV).map(String::as_str),
            Some("[REDACTED]"),
            "the helper's token variable is there (scrubbed in output)"
        );
        assert_eq!(
            env.get("GIT_TERMINAL_PROMPT").map(String::as_str),
            Some("0")
        );
    }

    /// Values that unquoted `.env` parsing would mangle.
    fn tricky_values() -> HashMap<String, String> {
        HashMap::from([
            ("V_PLAIN".to_string(), "sk_live_value".to_string()),
            ("V_DOLLAR".to_string(), "p$ss".to_string()),
            ("V_BRACES".to_string(), "a${HOME}b".to_string()),
            ("V_HASH".to_string(), "x #y".to_string()),
            ("V_SINGLE".to_string(), "'quoted'".to_string()),
            ("V_DOUBLE".to_string(), "\"dq".to_string()),
            ("V_SPACES".to_string(), "  trail  ".to_string()),
            ("V_EMPTY".to_string(), String::new()),
            (
                "V_ALL".to_string(),
                r#"it's $HOME ${HOME} "dq" back\slash \n #c "#.to_string(),
            ),
        ])
    }

    #[test]
    fn env_file_lines_quote_what_compose_would_otherwise_parse() {
        assert_eq!(env_file_line("A", "sk_live_value"), "A=sk_live_value\n");
        assert_eq!(env_file_line("A", "p$ss #x"), "A='p$ss #x'\n");
        assert_eq!(env_file_line("A", ""), "A=''\n");
        assert_eq!(
            env_file_line("A", r#"it's $H "q" \b"#),
            "A=\"it's \\$H \\\"q\\\" \\\\b\"\n"
        );
    }

    #[test]
    fn the_override_gives_only_built_services_the_env_file() {
        let config = r#"{"services":{"web":{"build":{"context":"."}},"db":{"image":"postgres"},"worker":{"build":{}}}}"#;
        let services = built_services(config).unwrap();
        assert_eq!(services, vec!["web".to_string(), "worker".to_string()]);
        let body = release_override(&services, Path::new("/srv/.releases/shop/abc.env"));
        let value: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(
            value,
            serde_json::json!({"services": {
                "web": {"env_file": ["/srv/.releases/shop/abc.env"]},
                "worker": {"env_file": ["/srv/.releases/shop/abc.env"]},
            }})
        );
        assert!(built_services("not json").is_err());
    }

    /// The compose project's own `.env` (next to the compose file) is passed
    /// on only when it is a file inside the workspace.
    #[cfg(unix)]
    #[tokio::test]
    async fn the_project_dotenv_must_stay_inside_the_workspace() {
        let ws = temp("dotenv");
        std::fs::create_dir_all(ws.join(".stacker")).unwrap();
        assert_eq!(
            project_dotenv(&ws, ".stacker/docker-compose.yml")
                .await
                .unwrap(),
            None
        );
        std::fs::write(ws.join(".stacker/.env"), "A=1\n").unwrap();
        let found = project_dotenv(&ws, ".stacker/docker-compose.yml")
            .await
            .unwrap()
            .unwrap();
        assert!(found.ends_with(".stacker/.env"), "{found:?}");
        std::fs::remove_file(ws.join(".stacker/.env")).unwrap();
        let outside = temp("dotenv-outside").join("agent.env");
        std::fs::write(&outside, "AGENT_TOKEN=x\n").unwrap();
        std::os::unix::fs::symlink(&outside, ws.join(".stacker/.env")).unwrap();
        let error = project_dotenv(&ws, ".stacker/docker-compose.yml")
            .await
            .unwrap_err();
        assert_eq!(error.code, "path_outside_workspace");
    }

    /// A Compose that records every invocation of the release flow.
    #[derive(Default)]
    struct InvocationCompose {
        seen: std::sync::Mutex<Vec<(String, Invocation)>>,
        fail_up_for: Vec<String>,
    }

    impl InvocationCompose {
        fn seen(&self) -> Vec<(String, Invocation)> {
            self.seen.lock().unwrap().clone()
        }
        fn record(&self, step: &str, dir: &Path, invocation: &Invocation) -> String {
            let c = commit_of(dir);
            self.seen
                .lock()
                .unwrap()
                .push((format!("{step} {}", &c[..7]), invocation.clone()));
            c
        }
    }

    #[async_trait::async_trait]
    impl Compose for InvocationCompose {
        async fn build(&self, _dir: &Path, _file: &str, _project: &str) -> Result<(), String> {
            Err("build without the release invocation".into())
        }
        async fn up(&self, _dir: &Path, _file: &str, _project: &str) -> Result<(), String> {
            Err("up without the release invocation".into())
        }
        async fn config_with(&self, dir: &Path, invocation: &Invocation) -> Result<String, String> {
            self.record("config", dir, invocation);
            Ok(r#"{"services":{"app":{"build":{}},"db":{"image":"postgres"}}}"#.into())
        }
        async fn build_with(&self, dir: &Path, invocation: &Invocation) -> Result<(), String> {
            self.record("build", dir, invocation);
            Ok(())
        }
        async fn up_with(&self, dir: &Path, invocation: &Invocation) -> Result<(), String> {
            let c = self.record("up", dir, invocation);
            if self.fail_up_for.contains(&c) {
                Err("unhealthy".into())
            } else {
                Ok(())
            }
        }
    }

    fn path_string(path: PathBuf) -> String {
        path.to_string_lossy().into_owned()
    }

    /// Every compose call - config, build, up and the rollback - carries the
    /// release env file; the rollback starts the previous workspace with its
    /// own override and the env file of the current request.
    #[tokio::test]
    async fn every_compose_call_carries_the_release_env_file() {
        let (url, first, second) = source_repo();
        let base = temp("base-envcalls");
        let dir = releases_dir(&base, "shop");
        run(
            &release_request(&url, &first),
            &base,
            &InvocationCompose::default(),
            TEST_GIT,
        )
        .await
        .unwrap();
        let compose = InvocationCompose {
            fail_up_for: vec![second.clone()],
            ..Default::default()
        };
        let error = run(&release_request(&url, &second), &base, &compose, TEST_GIT)
            .await
            .unwrap_err();
        assert_eq!(error.code, "start_failed", "{error:?}");
        let env_file = env_file_path(&dir, &second);
        let new = |overlay: bool| Invocation {
            files: if overlay {
                vec![
                    ".stacker/docker-compose.yml".to_string(),
                    path_string(override_path(&dir, &second)),
                ]
            } else {
                vec![".stacker/docker-compose.yml".to_string()]
            },
            env_files: vec![env_file.clone()],
            project: "shop".to_string(),
        };
        let rollback = |overlay: bool| Invocation {
            files: if overlay {
                vec![
                    ".stacker/docker-compose.yml".to_string(),
                    path_string(override_path(&dir, &first)),
                ]
            } else {
                vec![".stacker/docker-compose.yml".to_string()]
            },
            env_files: vec![env_file.clone()],
            project: "shop".to_string(),
        };
        assert_eq!(
            compose.seen(),
            vec![
                (format!("config {}", &second[..7]), new(false)),
                (format!("build {}", &second[..7]), new(true)),
                (format!("up {}", &second[..7]), new(true)),
                (format!("config {}", &first[..7]), rollback(false)),
                (format!("up {}", &first[..7]), rollback(true)),
            ]
        );
        let overlay: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(override_path(&dir, &first)).unwrap())
                .unwrap();
        assert_eq!(
            overlay["services"]["app"]["env_file"],
            serde_json::json!([path_string(env_file)]),
            "the built service gets the env file"
        );
        assert!(
            overlay["services"].get("db").is_none(),
            "an image-only service gets nothing: {overlay}"
        );
    }

    /// A release that does not build leaves no env file of its own behind.
    #[tokio::test]
    async fn a_failed_build_leaves_no_release_secrets_on_disk() {
        let (url, first, second) = source_repo();
        let base = temp("base-buildfail-env");
        run(
            &release_request(&url, &first),
            &base,
            &FakeCompose::default(),
            TEST_GIT,
        )
        .await
        .unwrap();
        let mut request = release_request(&url, &second);
        request
            .env_vars
            .insert("STRIPE_KEY".into(), "sk_second_release".into());
        let compose = FakeCompose {
            fail_build_for: Some(second.clone()),
            ..Default::default()
        };
        let error = run(&request, &base, &compose, TEST_GIT).await.unwrap_err();
        assert_eq!(error.code, "build_failed");
        let dir = releases_dir(&base, "shop");
        assert!(!env_file_path(&dir, &second).exists());
        assert!(!override_path(&dir, &second).exists());
        assert!(files_containing(&base, "sk_second_release").is_empty());
        assert!(
            env_file_path(&dir, &first).is_file(),
            "the running one stays"
        );
    }

    /// Pruning removes the env file and the override of an old release with
    /// its workspace, and nothing that is not named by a release SHA.
    #[tokio::test]
    async fn pruning_removes_the_env_files_of_old_releases() {
        let src = temp("src-prune-env");
        git(&src, &["init", "-q"]);
        git(&src, &["config", "uploadpack.allowAnySHA1InWant", "true"]);
        let mut shas = Vec::new();
        for v in ["v1", "v2", "v3"] {
            std::fs::write(src.join("app.js"), v).unwrap();
            git(&src, &["add", "."]);
            git(&src, &["commit", "-qm", v]);
            shas.push(git(&src, &["rev-parse", "HEAD"]));
        }
        let url = format!("file://{}", src.display());
        let base = temp("base-prune-env");
        let dir = releases_dir(&base, "shop");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("notes.env"), "kept").unwrap();
        for sha in &shas {
            run(
                &release_request(&url, sha),
                &base,
                &FakeCompose::default(),
                TEST_GIT,
            )
            .await
            .unwrap();
        }
        assert!(!env_file_path(&dir, &shas[0]).exists());
        assert!(!override_path(&dir, &shas[0]).exists());
        for sha in &shas[1..] {
            assert!(env_file_path(&dir, sha).is_file(), "{sha}");
            assert!(override_path(&dir, sha).is_file(), "{sha}");
        }
        assert!(dir.join("notes.env").is_file(), "not a release file");
    }

    /// A compose CLI that logs its arguments and environment, for the real
    /// child process path. Answers `config` with one built and one image
    /// service.
    #[cfg(unix)]
    fn fake_compose_cli(log: &Path) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        std::fs::create_dir_all(log).unwrap();
        let program = log.join("docker");
        let script = format!(
            "#!/bin/sh\nprintf '%s\\n' \"$@\" >> '{log}/args.txt'\necho '--' >> '{log}/args.txt'\n/usr/bin/env > '{log}/env.txt'\ncase \" $* \" in *\" config \"*) echo '{{\"services\":{{\"app\":{{\"build\":{{}}}},\"db\":{{\"image\":\"postgres\"}}}}}}';; esac\n",
            log = log.display()
        );
        std::fs::write(&program, script).unwrap();
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
        program
    }

    /// The real child process: `docker compose` gets `--env-file` with the
    /// release env file and the override with `-f`; its environment has
    /// neither the release values nor the agent's own variables (cargo sets
    /// `CARGO_MANIFEST_DIR` for this test process).
    #[cfg(unix)]
    #[tokio::test]
    async fn the_compose_cli_gets_the_env_file_and_not_the_agent_environment() {
        assert!(
            std::env::var("CARGO_MANIFEST_DIR").is_ok(),
            "precondition: the test process has a variable outside the allowlist"
        );
        let (url, first, _) = source_repo();
        let base = temp("base-cli");
        let log = temp("cli-log");
        let program = fake_compose_cli(&log);
        run(
            &release_request(&url, &first),
            &base,
            &CliCompose { program: &program },
            TEST_GIT,
        )
        .await
        .unwrap();
        let dir = releases_dir(&base, "shop");
        let env_file = path_string(env_file_path(&dir, &first));
        let overlay = path_string(override_path(&dir, &first));
        let text = std::fs::read_to_string(log.join("args.txt")).unwrap();
        let calls: Vec<Vec<&str>> = text
            .split("--\n")
            .filter(|call| !call.is_empty())
            .map(|call| call.lines().collect())
            .collect();
        let head = |overlay_too: bool| {
            let mut head = vec!["compose", "-p", "shop", "-f", ".stacker/docker-compose.yml"];
            if overlay_too {
                head.extend(["-f", overlay.as_str()]);
            }
            head.extend(["--env-file", env_file.as_str()]);
            head
        };
        let with = |overlay_too: bool, tail: &[&'static str]| {
            let mut call = head(overlay_too);
            call.extend_from_slice(tail);
            call
        };
        assert_eq!(
            calls,
            vec![
                with(false, &["config", "--format", "json"]),
                with(true, &["build"]),
                with(
                    true,
                    &[
                        "up",
                        "-d",
                        "--remove-orphans",
                        "--wait",
                        "--wait-timeout",
                        "180"
                    ]
                ),
            ]
        );
        let env = parse_env(&std::fs::read_to_string(log.join("env.txt")).unwrap());
        assert!(
            !env.contains_key("CARGO_MANIFEST_DIR"),
            "the parent's environment leaked: {env:?}"
        );
        assert!(
            !env.contains_key("STRIPE_KEY"),
            "values come from the file only"
        );
        for key in env.keys() {
            assert!(
                COMPOSE_ENV_ALLOWLIST.contains(&key.as_str())
                    // set by the shell running the fake itself
                    || ["PWD", "SHLVL", "_", "OLDPWD"].contains(&key.as_str()),
                "unexpected variable {key}"
            );
        }
    }

    fn docker(args: &[&str]) -> std::process::Output {
        std::process::Command::new("docker")
            .args(args)
            .output()
            .expect("docker CLI")
    }

    /// The real `docker compose config` (no daemon needed) reads the release
    /// env file back byte for byte, both for `${VAR}` interpolation
    /// (`--env-file`) and for the container (`env_file:` in the override).
    #[tokio::test]
    #[ignore = "needs the docker CLI with the compose plugin"]
    async fn real_compose_reads_the_env_file_verbatim() {
        let dir = temp("real-compose");
        std::fs::create_dir_all(dir.join(".stacker")).unwrap();
        std::fs::write(
            dir.join(".stacker/docker-compose.yml"),
            "services:\n  app:\n    build: {context: ..}\n    environment:\n      I_ALL: \"${V_ALL}\"\n      I_BRACES: \"${V_BRACES}\"\n",
        )
        .unwrap();
        let values = tricky_values();
        let env_file = dir.join("release.env");
        std::fs::write(&env_file, env_file_body(&values)).unwrap();
        let cli = CliCompose {
            program: Path::new("docker"),
        };
        let base = Invocation {
            files: vec![".stacker/docker-compose.yml".to_string()],
            env_files: vec![env_file.clone()],
            project: "shop".to_string(),
        };
        let services = built_services(&cli.config_with(&dir, &base).await.unwrap()).unwrap();
        assert_eq!(services, vec!["app".to_string()]);
        let overlay = dir.join("override.yml");
        std::fs::write(&overlay, release_override(&services, &env_file)).unwrap();
        let mut invocation = base.clone();
        invocation.files.push(path_string(overlay));
        let config: serde_json::Value =
            serde_json::from_str(&cli.config_with(&dir, &invocation).await.unwrap()).unwrap();
        let environment = &config["services"]["app"]["environment"];
        // `config` prints a literal `$` as `$$`.
        let shown = |value: &str| serde_json::Value::String(value.replace('$', "$$"));
        for (key, value) in &values {
            assert_eq!(environment[key], shown(value), "{key} via env_file");
        }
        assert_eq!(
            environment["I_ALL"],
            shown(&values["V_ALL"]),
            "interpolated"
        );
        assert_eq!(environment["I_BRACES"], shown(&values["V_BRACES"]));
    }

    /// Removes the compose project of a real-Docker test, even on panic.
    struct DockerProject(String);

    impl Drop for DockerProject {
        fn drop(&mut self) {
            let label = format!("label=com.docker.compose.project={}", self.0);
            let ids = docker(&["ps", "-aq", "--filter", &label]);
            for id in String::from_utf8_lossy(&ids.stdout).split_whitespace() {
                let _ = docker(&["rm", "-f", id]);
            }
            let reference = format!("reference={}-*", self.0);
            let images = docker(&["image", "ls", "-q", "--filter", &reference]);
            for id in String::from_utf8_lossy(&images.stdout).split_whitespace() {
                let _ = docker(&["rmi", "-f", id]);
            }
            let _ = docker(&["network", "rm", &format!("{}_default", self.0)]);
        }
    }

    fn real_request(url: &str, commit: &str, app: &str, env: HashMap<String, String>) -> Request {
        Request {
            app_code: app.into(),
            repo_url: url.into(),
            commit: commit.into(),
            git_token: "ghs_secret_token_value".into(),
            files: vec![
                ReleaseFile {
                    path: ".stacker/Dockerfile".into(),
                    content: "FROM busybox:1.36\nWORKDIR /app\nCOPY . /app\nCMD [\"sleep\", \"600\"]\n"
                        .into(),
                },
                ReleaseFile {
                    path: ".stacker/docker-compose.yml".into(),
                    content: "services:\n  app:\n    build:\n      context: ..\n      dockerfile: .stacker/Dockerfile\n    environment:\n      I_ALL: \"${V_ALL}\"\n".into(),
                },
            ],
            env_vars: env,
            compose_file: ".stacker/docker-compose.yml".into(),
        }
    }

    /// Real Docker: the release secrets reach the running container (via the
    /// override's `env_file:` and via `${VAR}`), and nothing of them is in
    /// the image - no `.env` in the copied build context, no value in a
    /// layer, the history or the image config.
    #[tokio::test]
    #[ignore = "needs a Docker daemon and the busybox:1.36 image"]
    async fn real_release_secrets_reach_the_container_and_not_the_image() {
        let (url, first, _) = source_repo();
        let app = format!("brtest{}", &uuid::Uuid::new_v4().simple().to_string()[..8]);
        let _cleanup = DockerProject(app.clone());
        let values = tricky_values();
        run(
            &real_request(&url, &first, &app, values.clone()),
            &temp("base-real"),
            &DockerCompose,
            TEST_GIT,
        )
        .await
        .unwrap();
        let container = format!("{app}-app-1");
        let printenv = |key: &str| {
            let out = docker(&["exec", &container, "printenv", key]);
            assert!(out.status.success(), "printenv {key}: {out:?}");
            let text = String::from_utf8_lossy(&out.stdout).into_owned();
            text.strip_suffix('\n').unwrap_or(&text).to_string()
        };
        for (key, value) in &values {
            assert_eq!(&printenv(key), value, "{key} in the container");
        }
        assert_eq!(printenv("I_ALL"), values["V_ALL"], "interpolated");

        // The image the container actually runs, whatever its name.
        let out = docker(&["inspect", "--format", "{{.Image}}", &container]);
        assert!(out.status.success(), "inspect {container}: {out:?}");
        let image = String::from_utf8_lossy(&out.stdout).trim().to_string();
        let out = docker(&[
            "run",
            "--rm",
            "--entrypoint",
            "sh",
            &image,
            "-c",
            "test ! -e /app/.env && ! grep -rq sk_live_value /app",
        ]);
        assert!(out.status.success(), "the image has the env: {out:?}");
        for args in [
            vec!["history", "--no-trunc", image.as_str()],
            vec!["image", "inspect", image.as_str()],
        ] {
            let out = docker(&args);
            assert!(out.status.success(), "{args:?}: {out:?}");
            let text = String::from_utf8_lossy(&out.stdout);
            assert!(!text.contains("sk_live_value"), "{args:?}: {text}");
        }
    }

    // --- rollback: the previous image, not the one just built -------------

    /// A Compose that models images the way compose names them: a built
    /// service's image is its `image:` (from an override), else
    /// `<project>-<service>`; a build overwrites that name, `up` runs
    /// whatever the name points at (building it when missing). An image
    /// built from `unhealthy_commit` never becomes healthy.
    #[derive(Default)]
    struct ImageCompose {
        images: std::sync::Mutex<HashMap<String, String>>,
        running: std::sync::Mutex<Option<String>>,
        unhealthy_commit: Option<String>,
    }

    fn image_name(invocation: &Invocation) -> String {
        invocation
            .files
            .iter()
            .skip(1)
            .rev()
            .filter_map(|file| std::fs::read_to_string(file).ok())
            .filter_map(|body| serde_json::from_str::<serde_json::Value>(&body).ok())
            .find_map(|value| {
                value["services"]["app"]["image"]
                    .as_str()
                    .map(str::to_string)
            })
            .unwrap_or_else(|| format!("{}-app", invocation.project))
    }

    #[async_trait::async_trait]
    impl Compose for ImageCompose {
        async fn build(&self, _dir: &Path, _file: &str, _project: &str) -> Result<(), String> {
            Err("build without the release invocation".into())
        }
        async fn up(&self, _dir: &Path, _file: &str, _project: &str) -> Result<(), String> {
            Err("up without the release invocation".into())
        }
        async fn config_with(&self, _dir: &Path, _inv: &Invocation) -> Result<String, String> {
            Ok(r#"{"services":{"app":{"build":{}}}}"#.into())
        }
        async fn build_with(&self, dir: &Path, invocation: &Invocation) -> Result<(), String> {
            let id = format!("image-of-{}", commit_of(dir));
            self.images
                .lock()
                .unwrap()
                .insert(image_name(invocation), id);
            Ok(())
        }
        async fn up_with(&self, dir: &Path, invocation: &Invocation) -> Result<(), String> {
            let id = self
                .images
                .lock()
                .unwrap()
                .entry(image_name(invocation))
                .or_insert_with(|| format!("image-of-{}", commit_of(dir)))
                .clone();
            *self.running.lock().unwrap() = Some(id.clone());
            match &self.unhealthy_commit {
                Some(bad) if id == format!("image-of-{bad}") => Err("unhealthy".into()),
                _ => Ok(()),
            }
        }
    }

    /// After a failed `up`, the rollback runs the image of the previous
    /// release - not the image the failed release just built under the same
    /// name.
    #[tokio::test]
    async fn a_rollback_starts_the_previous_image() {
        let (url, first, second) = source_repo();
        let base = temp("base-rb-image");
        let compose = ImageCompose {
            unhealthy_commit: Some(second.clone()),
            ..Default::default()
        };
        run(&release_request(&url, &first), &base, &compose, TEST_GIT)
            .await
            .unwrap();
        assert_eq!(
            compose.running.lock().unwrap().clone(),
            Some(format!("image-of-{first}"))
        );
        let error = run(&release_request(&url, &second), &base, &compose, TEST_GIT)
            .await
            .unwrap_err();
        assert_eq!(error.code, "start_failed", "{error:?}");
        assert_eq!(
            compose.running.lock().unwrap().clone(),
            Some(format!("image-of-{first}")),
            "the rollback runs the previous image"
        );
    }

    /// Each built service gets a per-release image name; image-only services
    /// keep theirs.
    #[tokio::test]
    async fn built_images_are_tagged_per_release() {
        let (url, first, _) = source_repo();
        let base = temp("base-tags");
        run(
            &release_request(&url, &first),
            &base,
            &InvocationCompose::default(),
            TEST_GIT,
        )
        .await
        .unwrap();
        let body =
            std::fs::read_to_string(override_path(&releases_dir(&base, "shop"), &first)).unwrap();
        assert_eq!(images_in_override(&body), vec![format!("shop-app:{first}")]);
        let value: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert!(value["services"].get("db").is_none(), "{value}");
        assert_eq!(release_image("shop", "Web", "abc"), "shop-web:abc");
    }

    /// A Compose that records which images it was asked to remove.
    #[derive(Default)]
    struct PruneCompose {
        removed: std::sync::Mutex<Vec<String>>,
    }

    #[async_trait::async_trait]
    impl Compose for PruneCompose {
        async fn build(&self, _dir: &Path, _file: &str, _project: &str) -> Result<(), String> {
            Ok(())
        }
        async fn up(&self, _dir: &Path, _file: &str, _project: &str) -> Result<(), String> {
            Ok(())
        }
        async fn config_with(&self, _dir: &Path, _inv: &Invocation) -> Result<String, String> {
            Ok(r#"{"services":{"app":{"build":{}},"db":{"image":"postgres"}}}"#.into())
        }
        async fn remove_images(&self, images: &[String]) -> Result<(), String> {
            self.removed.lock().unwrap().extend_from_slice(images);
            Ok(())
        }
    }

    /// Pruning an old release removes its tagged images too, and only its.
    #[tokio::test]
    async fn pruning_removes_the_images_of_old_releases() {
        let src = temp("src-prune-img");
        git(&src, &["init", "-q"]);
        git(&src, &["config", "uploadpack.allowAnySHA1InWant", "true"]);
        let mut shas = Vec::new();
        for v in ["v1", "v2", "v3"] {
            std::fs::write(src.join("app.js"), v).unwrap();
            git(&src, &["add", "."]);
            git(&src, &["commit", "-qm", v]);
            shas.push(git(&src, &["rev-parse", "HEAD"]));
        }
        let url = format!("file://{}", src.display());
        let base = temp("base-prune-img");
        let compose = PruneCompose::default();
        for sha in &shas {
            run(&release_request(&url, sha), &base, &compose, TEST_GIT)
                .await
                .unwrap();
        }
        assert_eq!(
            compose.removed.lock().unwrap().clone(),
            vec![format!("shop-app:{}", shas[0])]
        );
    }

    fn real_rollback_request(url: &str, commit: &str, app: &str) -> Request {
        Request {
            app_code: app.into(),
            repo_url: url.into(),
            commit: commit.into(),
            git_token: "ghs_secret_token_value".into(),
            files: vec![
                ReleaseFile {
                    path: ".stacker/Dockerfile".into(),
                    content: "FROM busybox:1.36\nWORKDIR /app\nCOPY . /app\nCMD [\"sleep\", \"600\"]\n"
                        .into(),
                },
                // Healthy only for the first commit (`app.js` is "v1").
                ReleaseFile {
                    path: ".stacker/docker-compose.yml".into(),
                    content: "services:\n  app:\n    build:\n      context: ..\n      dockerfile: .stacker/Dockerfile\n    healthcheck:\n      test: [\"CMD\", \"grep\", \"-q\", \"v1\", \"/app/app.js\"]\n      interval: 1s\n      timeout: 1s\n      retries: 2\n      start_period: 0s\n".into(),
                },
            ],
            env_vars: HashMap::new(),
            compose_file: ".stacker/docker-compose.yml".into(),
        }
    }

    fn docker_text(args: &[&str]) -> String {
        let out = docker(args);
        assert!(out.status.success(), "docker {args:?}: {out:?}");
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }

    /// Real Docker: a release whose container never becomes healthy is
    /// rolled back, and the container then runs the previous release's
    /// image (by id).
    #[tokio::test]
    #[ignore = "needs a Docker daemon and the busybox:1.36 image"]
    async fn real_rollback_runs_the_previous_image() {
        let (url, first, second) = source_repo();
        let app = format!("brtest{}", &uuid::Uuid::new_v4().simple().to_string()[..8]);
        let _cleanup = DockerProject(app.clone());
        let base = temp("base-real-rb");
        run(
            &real_rollback_request(&url, &first, &app),
            &base,
            &DockerCompose,
            TEST_GIT,
        )
        .await
        .unwrap();
        let container = format!("{app}-app-1");
        let first_image = docker_text(&["inspect", "--format", "{{.Image}}", &container]);
        let error = run(
            &real_rollback_request(&url, &second, &app),
            &base,
            &DockerCompose,
            TEST_GIT,
        )
        .await
        .unwrap_err();
        assert_eq!(error.code, "start_failed", "{error:?}");
        assert_eq!(
            docker_text(&["inspect", "--format", "{{.Image}}", &container]),
            first_image,
            "the rolled-back container runs the previous image"
        );
        assert_eq!(
            docker_text(&["exec", &container, "cat", "/app/app.js"]),
            "v1"
        );
    }
}
