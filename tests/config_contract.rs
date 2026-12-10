//! The status panel's `config_contract`: parsed against Stacker's field-policy
//! schema and pinned to what the templates actually write.
//!
//! Why this file exists: bake sanitizes a snapshot by the stack's
//! `config_contract` — it blanks `provided`/`generated` fields and resets
//! volumes (stacker `src/cli/config_parser.rs`, `protected_keys()` /
//! `fixed_volumes()`). The status panel is a platform service in its own
//! compose project (`/home/trydirect/statuspanel`) and used to travel into
//! every snapshot with the build box's values. Its contract is
//! `config_contract.json`; these tests keep that contract honest.
//!
//! Schema fixture provenance: `tests/contracts/marketplace-field-policy.schema.json`
//! is Stacker's canonical per-field policy schema
//! (`stacker/tests/contracts/marketplace-field-policy.contract.json`, the same
//! document mirrored by `FieldPolicy` in `stacker/src/cli/config_parser.rs`).
//! Validating against it is the closest thing to "parsed by Stacker's schema"
//! available inside this repository — the authoritative parse happens in
//! Stacker when it consumes the contract. The vendored copy carries one
//! documented patch (its `_vendored_changes` key): the upstream `if`
//! antecedents lack `required`, so strict draft-07 validators reject the
//! schema's own type-less examples; the patch matches `FieldPolicy`'s
//! implemented validation, and `the_schema_fixture_validates_its_own_examples`
//! guards it.
//!
//! No secret values anywhere in this file: fixtures are names and shapes.

use status_panel::agent::init::DEFAULT_ENV;

const CONTRACT: &str = include_str!("../config_contract.json");
const SCHEMA: &str = include_str!("contracts/marketplace-field-policy.schema.json");
const DOCKERFILE_PROD: &str = include_str!("../Dockerfile.prod");

/// Identity, credential and secret-bearing keys. The snapshot must never ship
/// a build box's values for these, so the contract may only mark them
/// `provided` or `generated` — never `fixed` or `editable`, which survive the
/// bake. Webhook URLs are here because they carry tokens in their query
/// strings (review on #160).
const IDENTITY_AND_SECRET_KEYS: &[&str] = &[
    "AGENT_ID",
    "AGENT_TOKEN",
    "DEPLOYMENT_HASH",
    "STACKER_SERVER_ID",
    "VAULT_TOKEN",
    "NPM_PASSWORD",
    "VAULT_CLIENT_CERT",
    "VAULT_CLIENT_KEY",
    "STATUS_PANEL_PASSWORD",
    "ALERT_WEBHOOK_URL",
    "METRICS_WEBHOOK",
];

fn contract() -> serde_json::Value {
    serde_json::from_str(CONTRACT).expect("config_contract.json is valid JSON")
}

fn service(name: &str) -> serde_json::Map<String, serde_json::Value> {
    contract()["services"][name]
        .as_object()
        .unwrap_or_else(|| panic!("config_contract.json has a {name} service"))
        .clone()
}

fn fields(service_name: &str) -> serde_json::Map<String, serde_json::Value> {
    service(service_name)["fields"]
        .as_object()
        .expect("the service declares fields")
        .clone()
}

#[test]
fn fields_parse_with_stackers_field_policy_schema() {
    let schema: serde_json::Value = serde_json::from_str(SCHEMA).expect("schema is valid JSON");
    let validator =
        jsonschema::validator_for(&schema).expect("the Stacker field-policy schema compiles");

    for service_name in ["web", "agent"] {
        let fields = serde_json::Value::Object(fields(service_name));
        if let Err(err) = validator.validate(&fields) {
            panic!(
                "{service_name}.fields violates the Stacker field-policy schema at {}: {err}",
                err.instance_path()
            );
        }
    }
}

#[test]
fn the_schema_fixture_validates_its_own_examples() {
    // Guards the vendored fixture against the over-rejection bug its upstream
    // carries (see `_vendored_changes` in the schema and the module docs): if
    // a change to the fixture makes its own documented examples invalid, the
    // fixture is wrong, not the examples.
    let schema: serde_json::Value = serde_json::from_str(SCHEMA).expect("schema is valid JSON");
    let validator =
        jsonschema::validator_for(&schema).expect("the Stacker field-policy schema compiles");
    let examples = schema["examples"]
        .as_array()
        .expect("schema carries examples");
    assert!(!examples.is_empty());
    for (i, example) in examples.iter().enumerate() {
        if let Err(err) = validator.validate(example) {
            panic!(
                "the schema rejects its own example #{i} at {}: {err}",
                err.instance_path()
            );
        }
    }
}

#[test]
fn both_services_declare_the_same_fields() {
    // One .env serves both compose services (`env_file: .env` in the tfa
    // template), so the declarations must not drift apart.
    let web = service("web");
    let agent = service("agent");
    assert_eq!(
        web.get("fields"),
        agent.get("fields"),
        "web and agent must declare identical fields: they read the same .env"
    );
}

#[test]
fn every_default_env_key_is_declared() {
    let declared = fields("agent");
    let mut checked = 0;
    for line in DEFAULT_ENV.lines() {
        let trimmed = line.trim_start().trim_start_matches("# ").trim_start();
        let Some((key, _)) = trimmed.split_once('=') else {
            continue;
        };
        let key = key.trim();
        if key.is_empty() {
            continue;
        }
        checked += 1;
        assert!(
            declared.contains_key(key),
            "DEFAULT_ENV writes {key} but config_contract.json does not declare it"
        );
    }
    assert!(checked > 20, "DEFAULT_ENV barely parsed: {checked} keys");
}

#[test]
fn identity_and_secret_fields_never_survive_the_bake() {
    for service_name in ["web", "agent"] {
        let fields = fields(service_name);
        for key in IDENTITY_AND_SECRET_KEYS {
            let policy = fields
                .get(*key)
                .unwrap_or_else(|| panic!("{key} is not declared in {service_name}.fields"));
            let mode = policy["mutability"].as_str().unwrap_or_default();
            assert!(
                matches!(mode, "provided" | "generated"),
                "{key} is `{mode}` in {service_name}: an author's value would ship \
                 into every snapshot. Only provided/generated are blanked by the bake."
            );
        }
    }
}

#[test]
fn generated_fields_carry_a_generation_type() {
    // Stacker's parser rejects `generated` without `type` (FieldPolicy
    // validation); pin the one generated field here so the intent is explicit.
    let fields = fields("agent");
    let password = &fields["STATUS_PANEL_PASSWORD"];
    assert_eq!(password["mutability"], "generated");
    assert!(
        password["type"].is_string(),
        "generated needs a type to generate from"
    );
    assert_eq!(
        password["display"], "password",
        "the UI must render it as a password (the wire schema has no `type: password`)"
    );
}

#[test]
fn volumes_allow_only_fixed_or_generated() {
    // Stacker rejects provided/editable for volumes at parse time; an
    // undeclared volume resets (generated) — the safe direction. The status
    // panel declares none today: its state lives in bind mounts
    // (/home/trydirect, /data/encrypted, .vault/certs), and the identity among
    // those is covered by fields plus the bake identity reset.
    for service_name in ["web", "agent"] {
        let svc = service(service_name);
        let volumes = svc["volumes"]
            .as_object()
            .expect("the service declares volumes (may be empty)");
        for (name, policy) in volumes {
            let mode = policy["mutability"].as_str().unwrap_or_default();
            assert!(
                matches!(mode, "fixed" | "generated"),
                "{service_name}.volumes.{name} is `{mode}`: a volume holds state, \
                 only fixed/generated are meaningful"
            );
        }
    }
}

#[test]
fn every_env_key_read_in_src_is_declared() {
    // Mechanical sweep: any env key non-test code reads must have a policy in
    // the contract. (Review on #159 found ALERT_*, COMPOSE_PROJECT_DIR and
    // PIPE_* read by the agent but undeclared.) Test modules are cut away at
    // the first `#[cfg(test)]` — they set fixture keys that are not
    // configuration. Container-provided `HOSTNAME` is not a template key.
    //
    // Known limit: keys read through a variable (`env::var(k)`) are invisible
    // to a text sweep; those are covered by the declaration tests above.
    const ALLOWED_UNDECLARED: &[&str] = &["HOSTNAME"];
    const READ_MARKERS: &[&str] = &[
        "env::var(",
        "env::var_os(",
        "env_flag_enabled(",
        "env_nonblank(",
        "parse(",
    ];

    let declared = fields("agent");
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut seen = std::collections::BTreeSet::new();

    for entry in walk(&src) {
        let source = std::fs::read_to_string(&entry).expect("src file is readable");
        for line in source.lines() {
            if line.trim_start().starts_with("#[cfg(test)]") {
                break; // the rest of the file is the test module
            }
            for marker in READ_MARKERS {
                for (at, _) in line.match_indices(marker) {
                    let rest = line[at + marker.len()..].trim_start();
                    let Some(quoted) = rest.strip_prefix('"') else {
                        continue;
                    };
                    let Some(end) = quoted.find('"') else {
                        continue;
                    };
                    let key = &quoted[..end];
                    if key.len() >= 4
                        && key
                            .chars()
                            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
                    {
                        seen.insert(key.to_string());
                    }
                }
            }
        }
    }

    assert!(
        seen.len() >= 45,
        "the sweep barely found anything ({} keys) — its markers broke",
        seen.len()
    );
    for key in &seen {
        assert!(
            declared.contains_key(key) || ALLOWED_UNDECLARED.contains(&key.as_str()),
            "{key} is read from the environment but not declared in config_contract.json"
        );
    }
}

/// Every `*.rs` file under `dir`, recursively (no walkdir dependency here).
fn walk(dir: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut files = Vec::new();
    for entry in std::fs::read_dir(dir).expect("src/ exists") {
        let path = entry.expect("dir entry").path();
        if path.is_dir() {
            files.extend(walk(&path));
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            files.push(path);
        }
    }
    files
}

#[test]
fn the_env_sanitize_list_matches_the_contract() {
    // `utils::env::sanitize_provided_env` clears blank provided values at
    // startup ("blank means unset", review on #160). Its key list must be
    // exactly the contract's `provided` fields — a contract change without a
    // list update would silently keep a baked value alive.
    let all_fields = fields("agent");
    let provided: std::collections::BTreeSet<&str> = all_fields
        .iter()
        .filter(|(_, policy)| policy["mutability"] == "provided")
        .map(|(key, _)| key.as_str())
        .collect();
    let sanitize: std::collections::BTreeSet<&str> = status_panel::utils::env::PROVIDED_ENV_KEYS
        .iter()
        .copied()
        .collect();
    assert_eq!(
        provided, sanitize,
        "utils::env::PROVIDED_ENV_KEYS must mirror the contract's provided fields"
    );
}

#[test]
fn the_image_ships_the_contract() {
    // The contract must travel with the image, so what bake reads on the
    // build box always matches the code on that box. Two channels, one file:
    // the OCI label (read via docker inspect) and the bundled file (fallback
    // and on-box readability).
    assert!(
        DOCKERFILE_PROD.contains("my.stacker.config_contract"),
        "Dockerfile.prod must expose the contract as an OCI label"
    );
    assert!(
        DOCKERFILE_PROD.contains("config_contract.json"),
        "Dockerfile.prod must bundle config_contract.json into the image"
    );
}
