# Changelog

## Unreleased

## 0.2.4 — 2026-12-30
### Added
- Backups authenticate with the short-lived per-run token Stacker sends in the `backup` command (`backup_token`) for `bearer` plans; the token is redacted in logs and in failure reports. `client_credentials` plans still read `BACKUP_CLIENT_ID`/`BACKUP_CLIENT_SECRET` from the environment (#173).
- `build_release` agent command: builds one commit of a git repository with build files supplied in the command and runs it with Docker Compose, keeping the previous version running until the new one is healthy and rolling back to it otherwise (docs/APP_DEPLOYMENT.md). The git token stays in the git process environment only (per-command credential helper, https only, own host only) and never reaches disk, logs or the result; build files cannot leave the release workspace (no absolute paths, `..`, `.git`, or repository symlinks).
- The status panel ships a `config_contract` (`config_contract.json`): the env keys of both compose services (`web`, `agent`) carry Stacker field policies (`fixed` / `editable` / `provided` / `generated`), so bake can sanitize the panel's `.env` by contract instead of a hardcoded key list. Identity and credentials (`AGENT_*`, `DEPLOYMENT_HASH`, `STACKER_SERVER_ID`, `VAULT_TOKEN`, `NPM_PASSWORD`, the Vault mTLS PEMs, `STATUS_PANEL_PASSWORD` (generated), and the webhook URLs) are `provided`/`generated`; host-specific paths (`COMPOSE_PROJECT_DIR`, `PIPE_RUNTIME_STATE_PATH`, `STATUS_PANEL_NPM_CREDENTIAL_PATH`) are `provided`. The image carries the contract as the `my.stacker.config_contract` OCI label and bundles the file at `/etc/status-panel/config_contract.json`.
- `provided` env keys treat a blank value as unset (`utils::env`, applied at startup and at the sensitive read sites): bake blanks `provided` values, and a blank `VAULT_TOKEN`/`COMPOSE_PROJECT_DIR`/`NPM_PASSWORD` must behave exactly like an absent one.

### Fixed
- `deploy_app` keeps the running container when the image pull fails: with `pull: true` a failed pull fails the command with `image_pull_failed` before stop/rm/up (`running_container: "kept"`); a service built by compose (`build:`, no requested image) still continues (#172).
- `build_release`: release `env_vars` stay out of the build context and the image (#170); built images are tagged per release, so a rollback runs the previous image (#171); pruning touches only release workspaces (full commit SHA names) (#169); env values are scrubbed from logs and results and release dirs are private (#166).
- `Dockerfile` and `Dockerfile.compose-agent` (musl) build again (#168).

### Changed
- Building `Dockerfile.prod` now requires the `CONFIG_CONTRACT` build-arg (`--build-arg CONFIG_CONTRACT="$(jq -c . config_contract.json)"`) and fails without it — **every build pipeline must pass it, including the external ARM build** (see `development.md`); the CI Docker job and the documented buildx command already do.
- Vault mTLS: blank inline `VAULT_CLIENT_CERT`/`VAULT_CLIENT_KEY`/`VAULT_CACERT` values no longer shadow the file-based `_PATH` credentials.

## 0.2.3 — 2026-12-09
### Added
- Native `backup` agent command (WS-1): the Stacker queue carries a typed dump/restore plan (`DumpPlan`/`RestorePlan`, backup-core wire format) and the agent runs `plan.argv` as a child process (no host shell) while streaming the archive to a pluggable backup-storage backend over its native HTTP client — multipart upload, OAuth2 client-credentials, `$ENV` resolution allowlisted to `AGENT_ID`, `BACKUP_*` and the plan's own `Auth` `*_env` names (FEATURES.md). `dump` requires `run_id`; `restore` temporarily accepts it missing (tracked in BUGS.md).
- Aggregate health (`all_health`) and successful `deploy_app` results carry an optional `stack_compose: {dir, file}` — the real compose location of the stack, so Stacker stops guessing `/home/trydirect/<name>-<id>`.
- FEATURES.md spec for the native `sandbox` agent command (WS-S).

### Fixed
- `deploy_app`/`deploy_with_configs` write relative `config_files[].destination_path` values (and the Vault-fetched `.env`) under the resolved compose project directory — the same base Compose uses for relative `env_file:` entries (`COMPOSE_PROJECT_DIR` when set) — instead of the agent process's CWD, where they landed in the container overlay and never reached the containers while the command reported success (BUGS.md). Absolute destinations keep working as-is; the `Writing config file from command payload` / `Config file written to disk` log lines now report the resolved absolute path. Drift policy and atomic writes are unchanged.
- `ensure_env_files_exist` never creates env files outside the compose project directory: `env_file` entries with `..` segments or absolute paths resolving outside the project are refused with an `env_file_outside_project` error naming the offending service and the absolute resolved path, instead of being papered over with an empty file in the container overlay (BUGS.md). Env-file collection also drops a regex false positive on keys like `my_env_file:` and no longer creates junk files for comment-only `env_file:` values.
- Command payloads with secrets are no longer logged verbatim at DEBUG (BUGS.md): the `/wait` poll response is logged as a summary (`command_id`, `type`, `app_code`, sizes), `report_result` bodies are logged with `content`/`*_content`, `env_vars`, `registry_auth`, `diff`/`*_preview` (e.g. `config_diff`'s `vault_preview`/`deployed_preview`), `command`, and `*_token`/`*_secret`/`*_password` fields redacted, and the raw payload is only ever dumped behind an explicit `COMMAND_PAYLOAD_DEBUG=1` opt-in, still redacted.
- `deploy_app` now honours its `image` field: the requested image is rewritten into the resolved service's `image:` — a unique `my.stacker.service` label match, then the exact service key — of the compose the deploy runs, applied at finalize time after every `config_files`/env write and right before `docker compose pull/up`, instead of being silently ignored while the command reported `status: "deployed"` (stacker BUGS.md §35). The override touches that service only — other services, ports, and volumes survive — the compose is replaced atomically with a backup retained, and a deploy whose override cannot be applied fails with `image_override_failed` rather than running the compose's own image.
- Container commands resolve their target once (PR #140 review): `logs`/`restart`/`stop`/`start`/`exec` no longer re-resolve an already-resolved container name — a second lookup could select a different container (`project-app-1-1` matches the fuzzy pattern for `project-app-1`) — and name resolution now prefers the `my.stacker.service` label across the whole listing, then the Compose service label, then the exact container name, then the fuzzy patterns.
- `list_containers` reports `app_code` and `scope` in every listing mode, not just when health metrics are requested; the plain listing also carries `image` and `labels` (PR #140 review).
- `ContainerInfo` no longer serializes Docker labels: they are needed internally for identity resolution but can carry credentials and deployment paths, and the struct is exposed by the unauthenticated API-mode response (PR #140 review).
- A blank `my.stacker.service` label no longer masks a valid Compose service label when deriving a container's app code (PR #140 review).
- The bundled discovery consumer retains the `app_code` the agent reports for each container, so a container named `project-app-1` matches its registered app `floci` instead of being suggested as unregistered (PR #140 review).
- Homebrew formula template uses `license any_of: ["MIT", "Apache-2.0"]` as Homebrew's alternatives syntax requires (PR #140 review); a rendering test pins it.
- Vault: the agent trusts the CA that signs Vault instead of only the public root store, and only the configured CA once one is configured; `vault_unavailable` is diagnosed instead of silently degrading mTLS (38).
- Runtime env bodies are hashed the way Stacker stamps them (`hash_env_body_semantic` normalization: comment/blank lines and Stacker-owned `DEPLOYMENT_HASH`/`STACKER_`/`DOCKER_`/`VAULT_`/`AGENT_` keys dropped, remaining pairs sorted), so an unchanged rendered `.env` is no longer reported as drifted and repeat `deploy_app` runs don't need `--force`; a changed user key is still detected as drift.

### Changed
- Dependency updates: `next` 16.2.11, `tailwindcss` 4.3.5, `js-yaml` 4.3.1, `nanoid` 3.3.18, `@types/react` 19.3.3, `@types/react-dom` 19.3.0, `serde_with` 3.22.0.

### Security
- `ws` 8.21.0 → 8.23.1 in the vendored `stacker/stacker` npm dependencies (PR #155).

## 0.2.2 — 2026-11-13
### Added
- Published to crates.io (`cargo install status-panel`) and Homebrew (`brew install trydirect/tap/status-panel`); GitHub releases now ship per-target tarballs (`status-panel-<version>-<target>.tar.gz`) with the `status` binary, web UI assets, and licenses, and the Homebrew tap formula is updated automatically on release.
- Pipe delivery supports `target_headers` for authenticated targets and `source_url` for external HTTP sources fetched by the agent (no curl needed inside the container).

### Changed
- `list_containers` and container resolution report `app_code` from the stacker label and resolve the real container before addressing Docker; platform containers (e.g. telegraf) are counted as the platform's, not the user's; the agent's call to `/api/v1/apps/status` is gone.
- The agent no longer mints tokens it cannot use.
- Probing uses curl again, with a probe timeout; label matching for container targets.
- Rust toolchain pinned to 1.98.1; release builds install cross targets into the pinned toolchain (fixes `can't find crate for core` on musl and macOS x86_64 targets).

## 0.2.1 — 2026-07-13
### Added
- Vault mTLS: client-certificate support for the Status Panel agent's Vault connection; `DEFAULT_VAULT_URL` moved to `:8443`.
- Autonomous agent token recovery via Vault self-issue.

### Changed
- README reworked with an Integrations section; deployment lock files removed and covered by `.gitignore` patterns.

## 0.2.0 — 2026-06-01
### Added
- Pipe adapter crates (`pipe-adapter-sdk`, `pipe-adapter-mail`) vendored in-repo so CI is PR-safe; SMTP pipe delivery works end to end.
- Real website deployment example; `status` shows ports.

### Changed
- Better container resolving; command probing moved from curl to reqwest.
- Vault NPM credentials accept `schema_version` as both numeric `1` and string `"1"`; npm Vault read path fixed.

## 0.1.9 — 2026-05-15
### Added
- `deploy_app` now creates adjacent `.stacker-bak-*` backups before overwriting managed compose, env, or config bundle files, retaining the five most recent backups per file.

### Changed
- Nginx Proxy Manager proxy-host creation now includes the Let's Encrypt account email only when SSL is requested.
- Failed NPM proxy-host creation results preserve the NPM response status and error message for clearer CLI feedback.

## 0.1.8 — 2026-04-21
### Added
- `status --version` now includes the git short hash (for example `0.1.8 (abc1234)`) so production builds can be identified instantly.

### Changed
- Docker builds now include the protobuf build inputs required for gRPC client code generation in musl/release images.
- Pipe-contract fixtures remain sourced from `trydirect/config`, while fork PRs and unauthorized CI runs now skip only the shared-fixture tests instead of failing the entire workflow.

## 0.1.7 — 2026-04-10
### Security — OWASP Top 10 Hardening

This is a **security release** addressing 6 Critical and 5 High severity findings from a comprehensive OWASP Top 10 audit.

#### A01: Broken Access Control
- **No default credentials** — `Credentials::from_env()` now returns an error when `STATUS_PANEL_USERNAME` / `STATUS_PANEL_PASSWORD` are unset; no admin/admin backdoor
- **Container routes require auth** — `/restart/{name}`, `/stop/{name}`, `/pause/{name}` now enforce session authentication
- **SSL routes require auth** — `/enable_ssl`, `/disable_ssl` now enforce session authentication
- **AGENT_ID enforced** — `validate_agent_id` rejects requests when `AGENT_ID` env var is unset or empty

#### A02: Cryptographic Failures
- **Secure session cookies** — `Set-Cookie` now includes `Secure; SameSite=Strict; HttpOnly`

#### A03: Injection
- **Certbot command injection prevented** — email and domain values validated against shell metacharacters before `exec_in_container`
- **Daemon shell fallback validated** — unrecognised commands now pass through `CommandValidator` before execution
- New `security::validation` module with `is_safe_shell_value()`, `is_valid_domain()`, `is_valid_email()`, `is_safe_update_url()`

#### A04: Insecure Design
- **Session TTL** — `SessionStore` now tracks creation timestamps; `cleanup_expired(duration)` removes stale sessions

#### A05: Security Misconfiguration
- **Default bind address is 127.0.0.1** — server no longer binds `0.0.0.0` by default; explicit `--bind 0.0.0.0` required for all-interfaces

#### A07: Identification and Authentication Failures
- **Logout invalidates session** — `logout_handler` extracts cookie, calls `delete_session`, and sets `Max-Age=0`

#### A08: Software and Data Integrity Failures
- **HTTPS enforced for self-update** — `start_update_job` rejects HTTP URLs
- **SHA256 always computed** — hash is calculated on every download; warns if `UPDATE_EXPECTED_SHA256` is not set

### Added
- `status init` command — generates default `config.json` and `.env` template on first run
- Friendly error message when `config.json` is missing (replaces stack trace)
- 12 automated OWASP security tests (`tests/owasp_security.rs`)

### Fixed
- RUSTSEC-2026-0049 — upgraded `rustls-webpki` 0.103.8 → 0.103.10

## 0.1.6 — 2026-04-08
### Added — Kata Containers Runtime Support

#### Container Runtime Selection (`commands/stacker.rs`)
- `ContainerRuntime` enum (`runc`/`kata`) with serde support and Docker runtime name mapping
- `detect_kata_runtime()` — cached detection via `docker info` with 5s timeout and `OnceLock`
- `inject_runtime_into_compose()` — parses compose YAML and injects `runtime:` per-service
- `DeployAppCommand` and `DeployWithConfigsCommand` accept optional `runtime` field
- Graceful fallback: if Kata is requested but unavailable, deploys with runc and emits `kata_fallback` warning
- Effective runtime reported in deploy result body

#### Capabilities Discovery (`comms/local_api.rs`)
- `/capabilities` endpoint reports `"kata"` in features list when Kata runtime is detected on the host

#### Code Quality Fixes (PR #84 review)
- `runtime_compose_tests` gated with `#[cfg(all(test, feature = "docker"))]` for minimal builds
- Replaced blocking `std::path::Path::exists()` with `tokio::fs::try_exists()` in async deploy path
- Added proper error logging in `unlink_handler` for `try_exists` failures

#### Tests
- 14 new tests: enum behavior, serde deserialization, compose YAML injection (including edge cases), command parsing with runtime field

## 0.1.5 — 2026-03-26
### Added — Long Polling, Vault Integration, Compose Agent Sidecar

## 0.1.4 — 2026-03-13
### Added — CLI Improvements, Install Script & GitHub Releases

#### CI: GitHub Releases on Tags
- Added `v*` tag trigger to CI workflow
- New `create-release` job: downloads musl binary, generates SHA256 checksum, publishes GitHub Release via `softprops/action-gh-release@v2`
- Tag-triggered artifacts now use clean names without SHA suffix (e.g. `status-linux-x86_64-musl-v0.1.4`)

#### Install Script (`install.sh`)
- POSIX `sh` installer: `curl -sSfL .../install.sh | sh`
- Detects OS/arch (Linux x86_64 only initially)
- Queries GitHub API for latest release (no `jq` dependency)
- Supports `VERSION` env var to pin a specific version
- Supports `INSTALL_DIR` env var (default `/usr/local/bin`)
- Downloads musl binary, verifies SHA256 checksum, installs with `sudo` if needed

#### New CLI Subcommands (`src/main.rs`)
- `start <name>` — Start a stopped container (Docker)
- `health [name]` — Check container health for one or all containers (Docker)
- `logs <name> [-n lines]` — Fetch container logs with configurable line count (Docker)
- `metrics [--json]` — Print system metrics: CPU, memory, disk usage
- `update check` — Check for available updates against remote server
- `update apply [--version V]` — Download and verify an update
- `update rollback` — Rollback to the previous binary version

#### README
- Added "Quick Install" section with examples for latest install, version pinning, custom directory, and verification

## 2026-02-02
### Added - Container Exec & Server Resources Commands

#### New Stacker Commands (`commands/stacker.rs`)
- `ExecCommand` / `stacker.exec`: Execute commands inside running containers
  - Parameters: deployment_hash, app_code, command, timeout (1-120s)
  - **Security**: Blocks dangerous commands (rm -rf /, mkfs, dd if, shutdown, reboot, poweroff, halt, init 0/6, fork bombs)
  - Case-insensitive pattern matching for security blocks
  - Returns exit_code, stdout, stderr (output redacted for secrets)
  - Comprehensive test suite with 27 security tests

- `ServerResourcesCommand` / `stacker.server_resources`: Collect server metrics
  - Parameters: deployment_hash, include_disk, include_network, include_processes
  - Uses MetricsCollector for CPU, memory, disk, network, and process info
  - Returns structured JSON with system resource data

- `ListContainersCommand` / `stacker.list_containers`: List deployment containers
  - Parameters: deployment_hash, include_health, include_logs, log_lines (1-1000)
  - Returns container list with status, health info, and optional recent logs

#### Docker Module Updates (`agent/docker.rs`)
- Added `exec_in_container_with_output()`: Execute commands and capture stdout/stderr separately
  - Creates exec instance, starts with output capture
  - Waits for completion and inspects exit code
  - Returns structured (exit_code, stdout, stderr) tuple

#### Test Coverage
- `exec_command_security_tests`: 27 tests covering blocked commands, validation, timeout clamping
- `server_resources_command_tests`: 3 tests for parsing and validation
- `list_containers_command_tests`: 3 tests for parsing and log_lines clamping

## 2026-01-29
### Added - Unified Configuration Management Commands

#### New Stacker Commands (`commands/stacker.rs`)
- `FetchAllConfigs` / `stacker.fetch_all_configs`: Bulk fetch all app configs from Vault
  - Parameters: deployment_hash, app_codes (optional - fetch all if empty), apply, archive
  - Lists all available configs via Vault LIST operation
  - Optionally writes all configs to disk
  - Optionally creates tar.gz archive of all configs
  - Returns detailed summary with fetched/applied counts

- `DeployWithConfigs` / `stacker.deploy_with_configs`: Unified config+deploy operation
  - Parameters: deployment_hash, app_code, pull, force_recreate, apply_configs
  - Fetches docker-compose.yml from Vault (_compose key) and app-specific .env
  - Writes configs to disk before deployment
  - Delegates to existing deploy_app handler for container orchestration
  - Combines config and deploy results in single response

- `ConfigDiff` / `stacker.config_diff`: Detect configuration drift
  - Parameters: deployment_hash, app_codes (optional), include_diff
  - Compares SHA256 hashes of Vault configs vs deployed files
  - Reports status: synced, drifted, or missing for each app
  - Optionally includes line counts and content previews for drifted configs
  - Summary with total/synced/drifted/missing counts

#### Command Infrastructure
- Added normalize/validate/with_command_context for all new commands
- Integrated all new commands into execute_with_docker dispatch
- Added test cases for command parsing

## 2026-01-23
### Added - Vault Configuration Management

#### VaultClient Extensions (`security/vault_client.rs`)
- `AppConfig` struct: content, content_type, destination_path, file_mode, owner, group
- `fetch_app_config()`: Retrieve app configuration from Vault KV v2
- `store_app_config()`: Store app configuration in Vault
- `list_app_configs()`: List all app configurations for a deployment
- `delete_app_config()`: Remove app configuration from Vault
- `fetch_all_app_configs()`: Batch fetch all configs for a deployment
- Path template: `{prefix}/{deployment_hash}/apps/{app_name}/config`

#### New Stacker Commands (`commands/stacker.rs`)
- `FetchConfig` / `stacker.fetch_config`: Fetch app config from Vault
  - Parameters: deployment_hash, app_code, apply (optional - write to disk)
  - Returns config content, metadata, and destination path
- `ApplyConfig` / `stacker.apply_config`: Apply config to running container
  - Fetches config from Vault
  - Writes to specified destination path with file mode/owner settings
  - Optionally restarts container after config application
  - Supports `config_content` override to skip Vault fetch

#### Helper Functions
- `write_config_to_disk()`: Write config file with proper permissions (chmod, chown)

## 2026-01-22
### Added - Agent-Based App Deployment & Configuration Management

#### New Stacker Commands
- `stop` / `stacker.stop`: Gracefully stop a container with configurable timeout (1-300 seconds)
- `start` / `stacker.start`: Start a previously stopped container  
- `error_summary` / `stacker.error_summary`: Analyze container logs for error patterns
  - Categorizes errors (connection, timeout, memory, permission, database, network, auth)
  - Provides sample error messages (redacted for security)
  - Generates actionable recommendations based on error patterns

#### Docker Module Updates
- Added `docker::start()` function to start stopped containers
- Added `docker::stop_with_timeout()` for configurable graceful shutdown

#### Command Structs
- `StopCommand`: deployment_hash, app_code, timeout (default 30s)
- `StartCommand`: deployment_hash, app_code
- `ErrorSummaryCommand`: deployment_hash, app_code (optional), hours (1-168), redact

## Unreleased - 2026-01-09
- Added `health`, `logs`, and `restart` command handling with structured responses, log cursors, secret redaction, and Docker-backed execution paths.
- Expanded `CommandResult` metadata (deployment_hash, app_code, command_type, structured errors) to align `/api/v1/agent/commands/report` payloads with the Stacker integration schema.
- Known issue: containerized `status` binary fails to start on hosts with glibc versions older than 2.39; rebuild against the production base image or ship a musl-linked binary to restore compatibility.
- Changed: Docker builds now produce a statically linked musl binary (Dockerfile, Dockerfile.prod) to avoid glibc drift at runtime.
- Planned: align build and runtime images to avoid glibc drift; keep the musl-based build variant as the default container target.
- Planned: update CI to build and test using the production base image so linker/runtime errors are caught early.
- Planned: add a container startup smoke check to surface missing runtime dependencies before release.
