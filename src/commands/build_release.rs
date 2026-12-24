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
//! - nothing runs before the whole request is validated.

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
        .env(TOKEN_ENV, token)
        .env("GIT_TERMINAL_PROMPT", "0")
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

/// Docker Compose, behind a trait so the release flow tests without Docker.
#[async_trait::async_trait]
pub trait Compose: Send + Sync {
    /// `docker compose -p <project> -f <file> build` in `dir`.
    async fn build(&self, dir: &Path, file: &str, project: &str) -> Result<(), String>;
    /// `docker compose -p <project> -f <file> up -d --wait` in `dir`: Ok only
    /// when the services are running and healthy.
    async fn up(&self, dir: &Path, file: &str, project: &str) -> Result<(), String>;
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

/// N3a F2: a release workspace holds source and `.env`; only the owning user
/// may read it.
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
    if !request.env_vars.is_empty() {
        let mut keys: Vec<_> = request.env_vars.keys().collect();
        keys.sort();
        let body: String = keys
            .into_iter()
            .map(|key| format!("{key}={}\n", request.env_vars[key]))
            .collect();
        write_inside(&workspace, ".env", body.as_bytes(), 0o600).await?;
    }

    if let Err(output) = compose
        .build(&workspace, &request.compose_file, &project)
        .await
    {
        return Err(StepError::new("build_failed", tail(&scrub(output), 4000)));
    }
    if let Err(output) = compose
        .up(&workspace, &request.compose_file, &project)
        .await
    {
        let reason = tail(&scrub(output), 4000);
        let Some(previous) = previous else {
            return Err(StepError::new(
                "start_failed",
                format!("{reason}\nno previous version to roll back to"),
            ));
        };
        return match compose
            .up(&dir.join(&previous), &request.compose_file, &project)
            .await
        {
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
    // Keep the running workspace and the one before it (one rollback).
    if let Ok(mut entries) = tokio::fs::read_dir(&dir).await {
        while let Ok(Some(entry)) = entries.next_entry().await {
            let name = entry.file_name().to_string_lossy().into_owned();
            let keep =
                name == CURRENT || name == request.commit || Some(&name) == previous.as_ref();
            // Only release workspaces (named by a full commit SHA) are pruned.
            let workspace =
                name.len() == 40 && name.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
            if !keep && workspace && entry.path().is_dir() {
                let _ = tokio::fs::remove_dir_all(entry.path()).await;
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

impl DockerCompose {
    async fn compose(dir: &Path, args: &[&str], timeout_secs: u64) -> Result<(), String> {
        let mut command = tokio::process::Command::new("docker");
        command
            .current_dir(dir)
            .arg("compose")
            .args(args)
            .stdin(std::process::Stdio::null())
            .kill_on_drop(true);
        let output = tokio::time::timeout(
            std::time::Duration::from_secs(timeout_secs),
            command.output(),
        )
        .await
        .map_err(|_| {
            format!(
                "docker compose {} timed out after {timeout_secs}s",
                args.join(" ")
            )
        })?
        .map_err(|error| format!("docker compose could not start: {error}"))?;
        if output.status.success() {
            Ok(())
        } else {
            let mut text = String::from_utf8_lossy(&output.stdout).into_owned();
            text.push_str(&String::from_utf8_lossy(&output.stderr));
            Err(text)
        }
    }
}

#[async_trait::async_trait]
impl Compose for DockerCompose {
    async fn build(&self, dir: &Path, file: &str, project: &str) -> Result<(), String> {
        Self::compose(dir, &["-p", project, "-f", file, "build"], 1200).await
    }

    async fn up(&self, dir: &Path, file: &str, project: &str) -> Result<(), String> {
        Self::compose(
            dir,
            &[
                "-p",
                project,
                "-f",
                file,
                "up",
                "-d",
                "--remove-orphans",
                "--wait",
                "--wait-timeout",
                "180",
            ],
            300,
        )
        .await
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
        let env = std::fs::read_to_string(ws.join(".env")).unwrap();
        assert!(env.contains("STRIPE_KEY=sk_live_value"), "{env}");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(ws.join(".env"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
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
}
