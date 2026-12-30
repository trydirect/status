//! Environment handling shared by the agent and the web panel.
//!
//! **Blank means unset for `provided` config.** Bake sanitization blanks
//! `provided` fields of `config_contract.json` before snapshotting, so a
//! cloned box carries `VAULT_TOKEN=`, `COMPOSE_PROJECT_DIR=` and friends.
//! A blank value must therefore behave exactly like an absent one —
//! otherwise a blank `COMPOSE_PROJECT_DIR` resolves paths relative to `/`
//! and a blank `NPM_PASSWORD` sends empty credentials (review on
//! trydirect/status#159 and #160).

/// Read an environment variable, treating blank (empty/whitespace) as unset.
pub fn env_nonblank(key: &str) -> Option<String> {
    std::env::var(key)
        .ok()
        .filter(|value| !value.trim().is_empty())
}

/// Every `provided` field of `config_contract.json`, as the process
/// environment sees them.
///
/// [`sanitize_provided_env`] clears the blank ones at startup; a unit test in
/// `tests/config_contract.rs` pins this list to the contract's `provided`
/// fields, so the two cannot drift apart.
pub const PROVIDED_ENV_KEYS: &[&str] = &[
    "AGENT_ID",
    "AGENT_TOKEN",
    "ALERT_WEBHOOK_URL",
    "COMPOSE_PROJECT_DIR",
    "DEPLOYMENT_HASH",
    "METRICS_WEBHOOK",
    "NPM_PASSWORD",
    "PIPE_RUNTIME_STATE_PATH",
    "STACKER_SERVER_ID",
    "STATUS_PANEL_NPM_CREDENTIAL_PATH",
    "VAULT_CLIENT_CERT",
    "VAULT_CLIENT_KEY",
    "VAULT_TOKEN",
];

/// Drop blank `provided` values from the process environment.
///
/// Called once at startup, before any mode dispatch: after this, every read
/// site — including future ones — sees `None`/its own default for a
/// sanitized key, which is the same as "not configured". The `.env` file on
/// disk keeps its keys; only the process environment is normalized.
pub fn sanitize_provided_env() {
    for key in PROVIDED_ENV_KEYS {
        if std::env::var(key).is_ok_and(|value| value.trim().is_empty()) {
            std::env::remove_var(key);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blank_values_read_as_unset() {
        std::env::set_var("UTILS_ENV_BLANK", "   ");
        assert!(env_nonblank("UTILS_ENV_BLANK").is_none());
        assert!(env_nonblank("UTILS_ENV_MISSING_KEY").is_none());
        std::env::remove_var("UTILS_ENV_BLANK");
    }

    #[test]
    fn sanitize_clears_only_blank_provided_values() {
        std::env::set_var("VAULT_TOKEN", " ");
        std::env::set_var("AGENT_TOKEN", "kept");
        sanitize_provided_env();
        assert!(
            std::env::var("VAULT_TOKEN").is_err(),
            "the blank value is gone"
        );
        assert_eq!(
            std::env::var("AGENT_TOKEN").as_deref(),
            Ok("kept"),
            "a real value must survive"
        );
        std::env::remove_var("AGENT_TOKEN");
    }
}
