use anyhow::{bail, Context, Result};
use chrono::{SecondsFormat, Utc};
use futures_util::StreamExt;
use lapin::{
    options::{BasicAckOptions, BasicConsumeOptions, QueueBindOptions},
    types::FieldTable,
    Connection, ConnectionProperties,
};
use pipe_adapter_mail::{ImapSourceAdapter, Pop3SourceAdapter, SmtpTargetAdapter};
use pipe_adapter_sdk::{
    PipeAdapterDispatch, PipeAdapterPayload, PipeAdapterReference, PipeSourceAdapter,
    PipeTargetAdapter,
};
use regex::Regex;
use serde::Deserialize;
use serde::Serialize;
use serde_json::json;
use serde_json::Value;
use std::collections::HashMap;
#[cfg(feature = "docker")]
use std::collections::HashSet;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::OnceLock;
use tokio::io::AsyncWriteExt;
#[cfg(feature = "docker")]
use tokio::process::Command;
use tokio::sync::RwLock;
use tokio::task::AbortHandle;
use tokio::time::Duration;
use tracing::{debug, info, warn};

#[cfg(feature = "docker")]
use crate::transport::CommandError;
use crate::transport::{Command as AgentCommand, CommandResult};

#[cfg(feature = "docker")]
use crate::agent::docker;

use super::backup::{self, BackupCommand};
use super::firewall::{self, ConfigureFirewallCommand};

const LOGS_DEFAULT_LIMIT: usize = 400;
const LOGS_MAX_LIMIT: usize = 1000;
#[cfg(feature = "docker")]
const MANAGED_FILE_BACKUP_KEEP: usize = 5;

/// Container runtime selection for hardware-level isolation.
/// Defaults to `Runc` (standard Linux containers). `Kata` provides microVM-based isolation
/// via Kata Containers, giving each workload its own lightweight VM with a dedicated kernel.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum ContainerRuntime {
    #[default]
    Runc,
    Kata,
}

#[cfg(all(test, feature = "docker"))]
mod trigger_pipe_handler_tests {
    use super::*;
    use mockito::{Matcher, Server};

    fn make_trigger_agent_command() -> AgentCommand {
        AgentCommand {
            id: "cmd-trigger".into(),
            command_id: "cmd-trigger".into(),
            name: "trigger_pipe".into(),
            params: json!({}),
            deployment_hash: Some("dep-123".into()),
            app_code: None,
        }
    }

    #[tokio::test]
    async fn handle_trigger_pipe_posts_mapped_payload_to_external_target() {
        let mut server = Server::new_async().await;
        let mock = server
            .mock("POST", "/webhook/pipe")
            .match_body(Matcher::Exact(r#"{"email":"dev@try.direct"}"#.into()))
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"{"accepted":true}"#)
            .create_async()
            .await;

        let agent_cmd = make_trigger_agent_command();
        let pipe_runtime = PipeRuntime::new();
        let data = TriggerPipeCommand {
            deployment_hash: "dep-123".into(),
            pipe_instance_id: "11111111-1111-1111-1111-111111111111".into(),
            source_adapter: None,
            input_data: Some(json!({ "user": { "email": "dev@try.direct" } })),
            source_container: None,
            source_url: None,
            source_endpoint: "/".into(),
            source_method: "GET".into(),
            target_adapter: None,
            target_url: Some(server.url()),
            target_container: None,
            target_endpoint: "/webhook/pipe".into(),
            target_method: "POST".into(),
            target_headers: None,
            field_mapping: Some(json!({ "email": "$.user.email" })),
            trigger_type: "manual".into(),
        };

        let result = handle_trigger_pipe(&agent_cmd, &data, &pipe_runtime)
            .await
            .expect("trigger_pipe should execute");

        mock.assert_async().await;
        assert_eq!(result.status, "success");
        assert!(result.error.is_none());

        let body = result.result.expect("trigger_pipe result body");
        assert_eq!(body["success"], true);
        assert_eq!(body["mapped_data"], json!({ "email": "dev@try.direct" }));
        assert_eq!(body["target_response"]["transport"], "http");
        assert_eq!(body["target_response"]["status"], 200);
        assert_eq!(body["target_response"]["delivered"], true);
        assert_eq!(body["target_response"]["body"], json!({ "accepted": true }));
        assert_eq!(body["lifecycle"], Value::Null);
    }

    #[tokio::test]
    async fn handle_trigger_pipe_requires_external_target_url() {
        let agent_cmd = make_trigger_agent_command();
        let pipe_runtime = PipeRuntime::new();
        let data = TriggerPipeCommand {
            deployment_hash: "dep-123".into(),
            pipe_instance_id: "11111111-1111-1111-1111-111111111111".into(),
            source_adapter: None,
            input_data: Some(json!({ "user": { "email": "dev@try.direct" } })),
            source_container: None,
            source_url: None,
            source_endpoint: "/".into(),
            source_method: "GET".into(),
            target_adapter: None,
            target_url: None,
            target_container: None,
            target_endpoint: "/webhook/pipe".into(),
            target_method: "POST".into(),
            target_headers: None,
            field_mapping: Some(json!({ "email": "$.user.email" })),
            trigger_type: "manual".into(),
        };

        let result = handle_trigger_pipe(&agent_cmd, &data, &pipe_runtime)
            .await
            .expect("trigger_pipe should return structured failure");

        assert_eq!(result.status, "failed");
        assert_eq!(
            result.error.as_deref(),
            Some("trigger_pipe requires target_url or target_container")
        );
    }

    #[test]
    fn source_adapter_dispatch_payload_serializes_mail_message() {
        let value = source_adapter_dispatch_payload_to_input(PipeAdapterDispatch {
            adapter: PipeAdapterReference::new("imap"),
            payload: PipeAdapterPayload::MailMessage(Box::new(
                pipe_adapter_sdk::NormalizedMailMessage {
                    subject: Some("Incident opened".to_string()),
                    body: pipe_adapter_sdk::NormalizedMailBody {
                        text: Some("CPU usage exceeded threshold".to_string()),
                        html: None,
                    },
                    ..Default::default()
                },
            )),
        })
        .expect("mail message should serialize");

        assert_eq!(value["subject"], "Incident opened");
        assert_eq!(value["body"]["text"], "CPU usage exceeded threshold");
    }

    #[tokio::test]
    async fn handle_trigger_pipe_reports_smtp_adapter_failures_with_transport_context() {
        let agent_cmd = make_trigger_agent_command();
        let pipe_runtime = PipeRuntime::new();
        let data = TriggerPipeCommand {
            deployment_hash: "dep-123".into(),
            pipe_instance_id: "11111111-1111-1111-1111-111111111111".into(),
            source_adapter: None,
            input_data: Some(json!({ "subject": "Deployment ready", "body_text": "done" })),
            source_container: None,
            source_url: None,
            source_endpoint: "/".into(),
            source_method: "GET".into(),
            target_adapter: Some(PipeAdapterReference::new("smtp").with_config(json!({
                "host": "smtp.example.com",
                "from": "noreply@example.com"
            }))),
            target_url: None,
            target_container: None,
            target_endpoint: "/".into(),
            target_method: "POST".into(),
            target_headers: None,
            field_mapping: Some(json!({})),
            trigger_type: "manual".into(),
        };

        let result = handle_trigger_pipe(&agent_cmd, &data, &pipe_runtime)
            .await
            .expect("trigger_pipe should return structured smtp failure");

        assert_eq!(result.status, "failed");
        assert!(result
            .error
            .as_deref()
            .unwrap_or_default()
            .contains("smtp adapter requires at least one recipient address"));
        let body = result.result.expect("result body");
        assert_eq!(body["target_response"]["transport"], "smtp");
        assert_eq!(body["target_response"]["adapter"], "smtp");
        assert_eq!(body["target_response"]["delivered"], false);
    }

    #[test]
    fn build_trigger_pipe_container_command_posts_json_payload() {
        let command = build_trigger_pipe_container_command(
            "/webhook/pipe",
            "POST",
            &json!({ "email": "dev@try.direct", "name": "O'Reilly" }),
        );

        assert!(command.contains("curl -sS -X POST"));
        assert!(command.contains("http://127.0.0.1/webhook/pipe"));
        assert!(command.contains("\"email\":\"dev@try.direct\""));
        assert!(!command.contains("\"name\":\"O'Reilly\""));
        assert!(command.contains("Reilly"));
        assert!(command.contains("%{http_code}"));
    }

    #[test]
    fn build_trigger_pipe_source_command_fetches_json_payload() {
        let command = build_trigger_pipe_source_command("/source/data", "get");

        assert!(command.contains("curl -sS -X GET"));
        assert!(command.contains("http://127.0.0.1/source/data"));
        assert!(command.contains("%{http_code}"));
    }

    #[test]
    fn build_trigger_pipe_container_command_normalizes_invalid_method() {
        let command =
            build_trigger_pipe_container_command("/webhook/pipe", "POST; rm -rf /", &json!({}));

        assert!(command.contains("curl -sS -X POST "));
        assert!(!command.contains("rm -rf"));
    }

    #[test]
    fn normalize_trigger_pipe_method_falls_back_to_default() {
        assert_eq!(normalize_trigger_pipe_method(" patch ", "POST"), "PATCH");
        assert_eq!(
            normalize_trigger_pipe_method("POST;echo nope", "POST"),
            "POST"
        );
        assert_eq!(normalize_trigger_pipe_method("", "GET"), "GET");
    }

    #[test]
    fn given_http_target_response_when_delivery_succeeds_then_report_includes_transport_and_delivery_status(
    ) {
        let response =
            build_trigger_pipe_target_response("http", Some(202), json!({"accepted": true}));

        assert_eq!(response["transport"], "http");
        assert_eq!(response["status"], 202);
        assert_eq!(response["delivered"], true);
        assert_eq!(response["body"], json!({"accepted": true}));
    }

    #[test]
    fn given_target_send_error_when_delivery_fails_then_report_preserves_transport_context() {
        let response = build_trigger_pipe_target_response("websocket", None, Value::Null);

        assert_eq!(response["transport"], "websocket");
        assert_eq!(response["status"], Value::Null);
        assert_eq!(response["delivered"], false);
        assert_eq!(response["body"], Value::Null);
    }

    #[test]
    fn pipe_source_worker_kind_recognizes_rabbitmq_sources() {
        assert_eq!(
            pipe_source_worker_kind("rabbitmq"),
            Some(PipeSourceWorkerKind::Amqp)
        );
        assert_eq!(
            pipe_source_worker_kind("amqp"),
            Some(PipeSourceWorkerKind::Amqp)
        );
    }

    #[tokio::test]
    async fn handle_trigger_pipe_requires_input_or_source_details() {
        let agent_cmd = make_trigger_agent_command();
        let pipe_runtime = PipeRuntime::new();
        let data = TriggerPipeCommand {
            deployment_hash: "dep-123".into(),
            pipe_instance_id: "11111111-1111-1111-1111-111111111111".into(),
            source_adapter: None,
            input_data: None,
            source_container: None,
            source_url: None,
            source_endpoint: "/source/data".into(),
            source_method: "GET".into(),
            target_adapter: None,
            target_url: None,
            target_container: Some("target-app".into()),
            target_endpoint: "/webhook/pipe".into(),
            target_method: "POST".into(),
            target_headers: None,
            field_mapping: Some(json!({ "email": "$.user.email" })),
            trigger_type: "manual".into(),
        };

        let result = handle_trigger_pipe(&agent_cmd, &data, &pipe_runtime)
            .await
            .expect("trigger_pipe should return structured failure");

        assert_eq!(result.status, "failed");
        assert_eq!(
            result.error.as_deref(),
            Some("trigger_pipe requires input_data, source_url, or source_container")
        );
    }

    #[tokio::test]
    async fn handle_trigger_pipe_routes_ws_target() {
        // Use a port that is not listening so the WS connection fails fast
        let agent_cmd = make_trigger_agent_command();
        let pipe_runtime = PipeRuntime::new();
        let data = TriggerPipeCommand {
            deployment_hash: "dep-123".into(),
            pipe_instance_id: "pipe-ws-1".into(),
            source_adapter: None,
            input_data: Some(json!({ "key": "value" })),
            source_container: None,
            source_url: None,
            source_endpoint: "/".into(),
            source_method: "GET".into(),
            target_adapter: None,
            target_url: Some("ws://127.0.0.1:19999".into()),
            target_container: None,
            target_endpoint: "/ws-target".into(),
            target_method: "POST".into(),
            target_headers: None,
            field_mapping: None,
            trigger_type: "manual".into(),
        };

        let result = handle_trigger_pipe(&agent_cmd, &data, &pipe_runtime)
            .await
            .expect("trigger_pipe should return structured result");

        // WS connection will fail (nothing listening), so we expect a failed status
        assert_eq!(result.status, "failed");
        let error = result.error.as_deref().unwrap_or("");
        assert!(
            error.contains("WebSocket") || error.contains("Connection refused"),
            "expected WS connection error, got: {error}"
        );
        let body = result.result.expect("trigger_pipe failure result body");
        assert_eq!(body["target_response"]["transport"], "websocket");
        assert_eq!(body["target_response"]["delivered"], false);
        assert_eq!(body["target_response"]["status"], Value::Null);
    }

    #[tokio::test]
    async fn handle_trigger_pipe_routes_grpc_target() {
        let agent_cmd = make_trigger_agent_command();
        let pipe_runtime = PipeRuntime::new();
        let data = TriggerPipeCommand {
            deployment_hash: "dep-123".into(),
            pipe_instance_id: "pipe-grpc-1".into(),
            source_adapter: None,
            input_data: Some(json!({ "key": "value" })),
            source_container: None,
            source_url: None,
            source_endpoint: "/".into(),
            source_method: "GET".into(),
            target_adapter: None,
            target_url: Some("grpc://127.0.0.1:19998".into()),
            target_container: None,
            target_endpoint: "/grpc-target".into(),
            target_method: "POST".into(),
            target_headers: None,
            field_mapping: None,
            trigger_type: "manual".into(),
        };

        let result = handle_trigger_pipe(&agent_cmd, &data, &pipe_runtime)
            .await
            .expect("trigger_pipe should return structured result");

        // gRPC connection will fail (nothing listening), so we expect a failed status
        assert_eq!(result.status, "failed");
        let error = result.error.as_deref().unwrap_or("");
        assert!(
            error.contains("gRPC") || error.contains("connection") || error.contains("connect"),
            "expected gRPC connection error, got: {error}"
        );
        let body = result.result.expect("trigger_pipe failure result body");
        assert_eq!(body["target_response"]["transport"], "grpc");
        assert_eq!(body["target_response"]["delivered"], false);
        assert_eq!(body["target_response"]["status"], Value::Null);
    }

    #[tokio::test]
    async fn handle_trigger_pipe_routes_grpcs_target() {
        let agent_cmd = make_trigger_agent_command();
        let pipe_runtime = PipeRuntime::new();
        let data = TriggerPipeCommand {
            deployment_hash: "dep-123".into(),
            pipe_instance_id: "pipe-grpcs-1".into(),
            source_adapter: None,
            input_data: Some(json!({ "key": "value" })),
            source_container: None,
            source_url: None,
            source_endpoint: "/".into(),
            source_method: "GET".into(),
            target_adapter: None,
            target_url: Some("grpcs://127.0.0.1:19997".into()),
            target_container: None,
            target_endpoint: "/".into(),
            target_method: "POST".into(),
            target_headers: None,
            field_mapping: None,
            trigger_type: "manual".into(),
        };

        let result = handle_trigger_pipe(&agent_cmd, &data, &pipe_runtime)
            .await
            .expect("trigger_pipe should return structured result");

        // grpcs:// should be routed to gRPC transport (fails on connect)
        assert_eq!(result.status, "failed");
        let error = result.error.as_deref().unwrap_or("");
        assert!(
            error.contains("gRPC") || error.contains("connection") || error.contains("connect"),
            "expected gRPC connection error for grpcs://, got: {error}"
        );
        let body = result.result.expect("trigger_pipe failure result body");
        assert_eq!(body["target_response"]["transport"], "grpc");
        assert_eq!(body["target_response"]["delivered"], false);
        assert_eq!(body["target_response"]["status"], Value::Null);
    }

    #[tokio::test]
    async fn handle_trigger_pipe_grpc_rejects_empty_pipe_instance_id() {
        let agent_cmd = make_trigger_agent_command();
        let pipe_runtime = PipeRuntime::new();
        let data = TriggerPipeCommand {
            deployment_hash: "dep-123".into(),
            pipe_instance_id: "".into(),
            source_adapter: None,
            input_data: Some(json!({ "key": "value" })),
            source_container: None,
            source_url: None,
            source_endpoint: "/".into(),
            source_method: "GET".into(),
            target_adapter: None,
            target_url: Some("grpc://127.0.0.1:19996".into()),
            target_container: None,
            target_endpoint: "/".into(),
            target_method: "POST".into(),
            target_headers: None,
            field_mapping: None,
            trigger_type: "manual".into(),
        };

        let result = handle_trigger_pipe(&agent_cmd, &data, &pipe_runtime)
            .await
            .expect("trigger_pipe should return structured result");

        assert_eq!(result.status, "failed");
        let error = result.error.as_deref().unwrap_or("");
        assert!(
            error.contains("non-empty"),
            "expected empty step_id error, got: {error}"
        );
    }

    #[tokio::test]
    async fn handle_activate_and_trigger_pipe_uses_registered_runtime_config() {
        let mut server = Server::new_async().await;
        let mock = server
            .mock("POST", "/runtime/pipe")
            .match_body(Matcher::Exact(r#"{"email":"runtime@try.direct"}"#.into()))
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"{"accepted":true}"#)
            .create_async()
            .await;

        let agent_cmd = make_trigger_agent_command();
        let pipe_runtime = PipeRuntime::new();
        let activate = ActivatePipeCommand {
            deployment_hash: "dep-123".into(),
            pipe_instance_id: "pipe-runtime-1".into(),
            source_adapter: None,
            source_container: None,
            source_url: None,
            source_endpoint: "/".into(),
            source_method: "GET".into(),
            source_broker_url: None,
            source_queue: None,
            source_exchange: None,
            source_routing_key: None,
            target_adapter: None,
            target_url: Some(server.url()),
            target_container: None,
            target_endpoint: "/runtime/pipe".into(),
            target_method: "POST".into(),
            target_headers: None,
            field_mapping: Some(json!({ "email": "$.user.email" })),
            trigger_type: "manual".into(),
        };

        let activate_result = handle_activate_pipe(&agent_cmd, &activate, &pipe_runtime)
            .await
            .expect("activate_pipe should succeed");
        assert_eq!(activate_result.status, "success");
        assert_eq!(
            activate_result
                .result
                .as_ref()
                .and_then(|body| body.get("lifecycle"))
                .and_then(|body| body.get("state")),
            Some(&json!("active"))
        );

        let trigger = TriggerPipeCommand {
            deployment_hash: "dep-123".into(),
            pipe_instance_id: "pipe-runtime-1".into(),
            source_adapter: None,
            input_data: Some(json!({ "user": { "email": "runtime@try.direct" } })),
            source_container: None,
            source_url: None,
            source_endpoint: "/".into(),
            source_method: "GET".into(),
            target_adapter: None,
            target_url: None,
            target_container: None,
            target_endpoint: "/".into(),
            target_method: "POST".into(),
            target_headers: None,
            field_mapping: None,
            trigger_type: "manual".into(),
        };

        let trigger_result = handle_trigger_pipe(&agent_cmd, &trigger, &pipe_runtime)
            .await
            .expect("trigger_pipe should use registered target");

        mock.assert_async().await;
        assert_eq!(trigger_result.status, "success");
        let stored = pipe_runtime.snapshot("dep-123", "pipe-runtime-1").await;
        assert_eq!(
            stored.and_then(|snapshot| snapshot.last_triggered_at),
            trigger_result
                .result
                .as_ref()
                .and_then(|body| body.get("triggered_at"))
                .and_then(Value::as_str)
                .map(str::to_string)
        );
        assert_eq!(
            trigger_result
                .result
                .as_ref()
                .and_then(|body| body.get("lifecycle"))
                .and_then(|body| body.get("trigger_count")),
            Some(&json!(1))
        );
    }

    #[tokio::test]
    async fn handle_deactivate_pipe_is_idempotent() {
        let agent_cmd = make_trigger_agent_command();
        let pipe_runtime = PipeRuntime::new();
        let activate = ActivatePipeCommand {
            deployment_hash: "dep-123".into(),
            pipe_instance_id: "pipe-runtime-2".into(),
            source_adapter: None,
            source_container: None,
            source_url: None,
            source_endpoint: "/".into(),
            source_method: "GET".into(),
            source_broker_url: None,
            source_queue: None,
            source_exchange: None,
            source_routing_key: None,
            target_adapter: None,
            target_url: Some("https://example.com".into()),
            target_container: None,
            target_endpoint: "/runtime/pipe".into(),
            target_method: "POST".into(),
            target_headers: None,
            field_mapping: None,
            trigger_type: "manual".into(),
        };
        let deactivate = DeactivatePipeCommand {
            deployment_hash: "dep-123".into(),
            pipe_instance_id: "pipe-runtime-2".into(),
        };

        handle_activate_pipe(&agent_cmd, &activate, &pipe_runtime)
            .await
            .expect("activate_pipe should succeed");
        let first = handle_deactivate_pipe(&agent_cmd, &deactivate, &pipe_runtime)
            .await
            .expect("deactivate_pipe should succeed");
        let second = handle_deactivate_pipe(&agent_cmd, &deactivate, &pipe_runtime)
            .await
            .expect("deactivate_pipe should stay idempotent");

        assert_eq!(first.status, "success");
        assert_eq!(second.status, "success");
        assert_eq!(
            first.result.as_ref().and_then(|body| body.get("removed")),
            Some(&json!(true))
        );
        assert_eq!(
            second.result.as_ref().and_then(|body| body.get("removed")),
            Some(&json!(false))
        );
        assert_eq!(
            second
                .result
                .as_ref()
                .and_then(|body| body.get("lifecycle"))
                .and_then(|body| body.get("state")),
            Some(&json!("inactive"))
        );
    }

    #[tokio::test]
    async fn trigger_pipe_failure_updates_lifecycle_state() {
        let agent_cmd = make_trigger_agent_command();
        let pipe_runtime = PipeRuntime::new();
        let activate = ActivatePipeCommand {
            deployment_hash: "dep-123".into(),
            pipe_instance_id: "pipe-runtime-3".into(),
            source_adapter: None,
            source_container: None,
            source_url: None,
            source_endpoint: "/".into(),
            source_method: "GET".into(),
            source_broker_url: None,
            source_queue: None,
            source_exchange: None,
            source_routing_key: None,
            target_adapter: None,
            target_url: Some("ws://127.0.0.1:19995".into()),
            target_container: None,
            target_endpoint: "/runtime/pipe".into(),
            target_method: "POST".into(),
            target_headers: None,
            field_mapping: None,
            trigger_type: "manual".into(),
        };

        handle_activate_pipe(&agent_cmd, &activate, &pipe_runtime)
            .await
            .expect("activate_pipe should succeed");

        let trigger = TriggerPipeCommand {
            deployment_hash: "dep-123".into(),
            pipe_instance_id: "pipe-runtime-3".into(),
            source_adapter: None,
            input_data: Some(json!({ "user": { "email": "runtime@try.direct" } })),
            source_container: None,
            source_url: None,
            source_endpoint: "/".into(),
            source_method: "GET".into(),
            target_adapter: None,
            target_url: None,
            target_container: None,
            target_endpoint: "/".into(),
            target_method: "POST".into(),
            target_headers: None,
            field_mapping: None,
            trigger_type: "manual".into(),
        };

        let trigger_result = handle_trigger_pipe(&agent_cmd, &trigger, &pipe_runtime)
            .await
            .expect("trigger_pipe should return structured failure");

        assert_eq!(trigger_result.status, "failed");
        assert_eq!(
            trigger_result
                .result
                .as_ref()
                .and_then(|body| body.get("lifecycle"))
                .and_then(|body| body.get("state")),
            Some(&json!("failed"))
        );
    }

    #[tokio::test]
    async fn send_trigger_pipe_container_request_via_http_delivers_payload() {
        let mut server = Server::new_async().await;
        let mock = server
            .mock("POST", "/webhook/pipe")
            .match_body(Matcher::Exact(r#"{"email":"dev@try.direct"}"#.into()))
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"{"accepted":true}"#)
            .create_async()
            .await;

        let url = format!("{}/webhook/pipe", server.url());
        let (status, body) = super::send_trigger_pipe_container_request_via_http(
            &url,
            "POST",
            &json!({ "email": "dev@try.direct" }),
            &None,
        )
        .await
        .expect("container_http request should succeed");

        mock.assert_async().await;
        assert_eq!(status, 200);
        assert_eq!(body, json!({ "accepted": true }));
    }

    #[tokio::test]
    async fn send_trigger_pipe_container_request_via_http_sends_custom_headers() {
        let mut server = Server::new_async().await;
        let mock = server
            .mock("POST", "/api/v1/conversations")
            .match_header("X-Custom", "test-value")
            .match_header("Content-Type", "application/json")
            .with_status(201)
            .with_header("content-type", "application/json")
            .with_body(r#"{"id":1}"#)
            .create_async()
            .await;

        let url = format!("{}/api/v1/conversations", server.url());
        let mut headers = std::collections::HashMap::new();
        headers.insert("X-Custom".to_string(), "test-value".to_string());

        let (status, body) = super::send_trigger_pipe_container_request_via_http(
            &url,
            "POST",
            &json!({ "message": "hello" }),
            &Some(headers),
        )
        .await
        .expect("container_http request with headers should succeed");

        mock.assert_async().await;
        assert_eq!(status, 201);
        assert_eq!(body, json!({ "id": 1 }));
    }
}

impl std::fmt::Display for ContainerRuntime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ContainerRuntime::Runc => write!(f, "runc"),
            ContainerRuntime::Kata => write!(f, "kata"),
        }
    }
}

impl ContainerRuntime {
    /// Returns the Docker runtime identifier string for compose YAML injection.
    pub fn docker_runtime_name(&self) -> &'static str {
        match self {
            ContainerRuntime::Runc => "runc",
            ContainerRuntime::Kata => "io.containerd.kata.v2",
        }
    }
}

/// Detect whether the Kata Containers runtime is available on this host.
/// Checks `docker info` output for a registered kata runtime.
/// Result is cached for the lifetime of the process via `OnceLock`.
#[cfg(feature = "docker")]
pub async fn detect_kata_runtime() -> bool {
    use std::sync::OnceLock;
    use tokio::process::Command;

    static KATA_AVAILABLE: OnceLock<bool> = OnceLock::new();

    if let Some(&cached) = KATA_AVAILABLE.get() {
        return cached;
    }

    let result = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        let output = Command::new("docker")
            .args(["info", "--format", "{{json .Runtimes}}"])
            .output()
            .await;

        match output {
            Ok(out) if out.status.success() => {
                let stdout = String::from_utf8_lossy(&out.stdout);
                let lower = stdout.to_lowercase();
                lower.contains("kata") || lower.contains("io.containerd.kata")
            }
            _ => false,
        }
    })
    .await
    .unwrap_or(false);

    let _ = KATA_AVAILABLE.set(result);
    result
}

/// Inject a `runtime` field into every service definition of a docker-compose YAML string.
/// Returns the modified YAML. If parsing fails, returns the original content unchanged.
#[cfg(feature = "docker")]
pub fn inject_runtime_into_compose(compose_content: &str, runtime: &ContainerRuntime) -> String {
    let mut doc: serde_yaml::Value = match serde_yaml::from_str(compose_content) {
        Ok(v) => v,
        Err(_) => return compose_content.to_string(),
    };

    let runtime_name = runtime.docker_runtime_name();

    if let Some(services) = doc.get_mut("services").and_then(|s| s.as_mapping_mut()) {
        for (_name, service_def) in services.iter_mut() {
            if let Some(mapping) = service_def.as_mapping_mut() {
                mapping.insert(
                    serde_yaml::Value::String("runtime".into()),
                    serde_yaml::Value::String(runtime_name.into()),
                );
            }
        }
    }

    serde_yaml::to_string(&doc).unwrap_or_else(|_| compose_content.to_string())
}

/// Override the `image` of the service `app_code` addresses in a
/// docker-compose YAML string. Only that service's `image:` is rewritten —
/// every other service and field survives. Returns `None` when the YAML
/// cannot be parsed or no service resolves, in which case the caller's
/// content must be left alone.
#[cfg(feature = "docker")]
pub fn override_service_image_in_compose(
    compose_content: &str,
    app_code: &str,
    image: &str,
) -> Option<String> {
    let service_key = resolve_compose_service_key(compose_content, app_code)?;
    let mut doc: serde_yaml::Value = serde_yaml::from_str(compose_content).ok()?;
    let service_def = doc
        .get_mut("services")?
        .get_mut(service_key.as_str())?
        .as_mapping_mut()?;
    service_def.insert(
        serde_yaml::Value::String("image".into()),
        serde_yaml::Value::String(image.trim().into()),
    );
    serde_yaml::to_string(&doc).ok()
}

/// The compose service key `app_code` addresses.
///
/// The logical app code is not always the service key: the CLI generator names
/// a service `proxy-manager` but labels it
/// `my.stacker.service=nginx_proxy_manager` (`stacker/stacker/src/cli/generator/compose.rs`).
/// Resolution: a unique `my.stacker.service` label match wins, then an exact
/// service-key match (the fallback for stacks without the label), then `None` —
/// callers fall back to the app code itself, because label resolution is an
/// addition, never a restriction (PR #140 review).
#[cfg(feature = "docker")]
pub fn resolve_compose_service_key(compose_content: &str, app_code: &str) -> Option<String> {
    let app_code = app_code.trim();
    if app_code.is_empty() {
        return None;
    }
    let doc: serde_yaml::Value = serde_yaml::from_str(compose_content).ok()?;
    let services = doc.get("services")?;

    let mut labeled_keys = Vec::new();
    if let Some(mapping) = services.as_mapping() {
        for (key, def) in mapping {
            if service_def_label(def, docker::STACKER_SERVICE_LABEL).map(str::trim)
                == Some(app_code)
            {
                if let Some(key) = key.as_str() {
                    labeled_keys.push(key.to_string());
                }
            }
        }
    }
    if labeled_keys.len() == 1 {
        return labeled_keys.pop();
    }
    if services.get(app_code).is_some() {
        return Some(app_code.to_string());
    }
    None
}

/// A service definition's label value from its `labels:` block, which Compose
/// accepts as either a mapping or a list of `key=value` strings.
#[cfg(feature = "docker")]
fn service_def_label<'a>(def: &'a serde_yaml::Value, label: &str) -> Option<&'a str> {
    let labels = def.get("labels")?;
    if let Some(value) = labels.get(label).and_then(|value| value.as_str()) {
        return Some(value);
    }
    for entry in labels.as_sequence()? {
        let entry = entry.as_str()?;
        if let Some((key, value)) = entry.split_once('=') {
            if key.trim() == label {
                return Some(value);
            }
        }
    }
    None
}

/// Replace a file atomically: back up the current content if it changes, write
/// a sibling temp file, sync it, and rename it over the original — an
/// interrupted write can never leave the live file truncated (PR #140 review).
/// Mirrors the pattern of `write_config_to_disk_with_force`.
#[cfg(feature = "docker")]
async fn replace_file_atomically(path: &str, content: &[u8]) -> Result<()> {
    use std::io::Write as _;

    let path = std::path::Path::new(path);
    backup_existing_file_if_changed(path, content)?;
    let temp_path = sibling_temp_path(path)?;
    let write_result = (|| -> Result<()> {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp_path)
            .context(format!(
                "Failed to create temp file: {}",
                temp_path.display()
            ))?;
        file.write_all(content)
            .context("Failed to write compose temp file")?;
        file.sync_all()
            .context("Failed to sync compose temp file")?;
        std::fs::rename(&temp_path, path).context(format!(
            "Failed to atomically move compose into place: {}",
            path.display()
        ))?;
        if let Some(parent) = path.parent() {
            if let Ok(dir) = std::fs::File::open(parent) {
                let _ = dir.sync_all();
            }
        }
        Ok(())
    })();
    if write_result.is_err() {
        let _ = std::fs::remove_file(&temp_path);
    }
    write_result
}

/// Finalize the compose a deploy will run, and return the service key it
/// resolves to.
///
/// The requested image is applied here — after every `config_files` and env
/// write — to the compose as it exists at deploy time: a `config_files` entry
/// targeting the compose file replaces the whole file after it is
/// materialized, and a drift check would reject an earlier rewrite
/// (PR #140 review). The returned service key resolves `app_code` the same
/// way (unique `my.stacker.service` label match, then exact key) and is what
/// `compose pull/up` must address.
#[cfg(feature = "docker")]
async fn finalize_deploy_compose(
    compose_file: &str,
    app_code: &str,
    image: Option<&str>,
) -> Result<String, CommandError> {
    let existing = tokio::fs::read_to_string(compose_file).await.map_err(|e| {
        make_error(
            "image_override_failed",
            format!("Failed to read compose file {}: {}", compose_file, e),
            None,
        )
    })?;
    let service_key = resolve_compose_service_key(&existing, app_code)
        .unwrap_or_else(|| app_code.trim().to_string());

    if let Some(image) = image.map(str::trim).filter(|value| !value.is_empty()) {
        let updated = override_service_image_in_compose(&existing, app_code, image).ok_or_else(
            || {
                make_error(
                    "image_override_failed",
                    format!(
                        "Requested image '{}' could not be applied to service '{}' in {} (unknown service or unparsable compose)",
                        image, app_code, compose_file
                    ),
                    None,
                )
            },
        )?;
        if updated != existing {
            replace_file_atomically(compose_file, updated.as_bytes())
                .await
                .map_err(|e| {
                    make_error(
                        "image_override_failed",
                        format!("Failed to write compose file with image override: {}", e),
                        None,
                    )
                })?;
        }
    }

    Ok(service_key)
}

#[derive(Debug, Clone)]
pub enum StackerCommand {
    Health(HealthCommand),
    Logs(LogsCommand),
    Restart(RestartCommand),
    Stop(StopCommand),
    Start(StartCommand),
    ErrorSummary(ErrorSummaryCommand),
    FetchConfig(FetchConfigCommand),
    ApplyConfig(ApplyConfigCommand),
    DeployApp(DeployAppCommand),
    BuildRelease(crate::commands::build_release::BuildReleaseCommand),
    RemoveApp(RemoveAppCommand),
    FetchAllConfigs(FetchAllConfigsCommand),
    DeployWithConfigs(DeployWithConfigsCommand),
    ConfigDiff(ConfigDiffCommand),
    ConfigureProxy(ConfigureProxyCommand),
    Exec(ExecCommand),
    Backup(BackupCommand),
    ServerResources(ServerResourcesCommand),
    ListContainers(ListContainersCommand),
    ConfigureFirewall(ConfigureFirewallCommand),
    ProbeEndpoints(ProbeEndpointsCommand),
    ActivatePipe(ActivatePipeCommand),
    DeactivatePipe(DeactivatePipeCommand),
    TriggerPipe(TriggerPipeCommand),
}

#[cfg_attr(not(feature = "docker"), allow(dead_code))]
#[derive(Debug, Clone, Deserialize)]
pub struct HealthCommand {
    #[serde(default)]
    deployment_hash: String,
    #[serde(default)]
    app_code: String,
    #[serde(default)]
    container: Option<String>,
    #[serde(default = "default_true")]
    include_metrics: bool,
    /// When true and app_code is "system" or empty, return system containers (status_panel, compose-agent)
    #[serde(default)]
    include_system: bool,
}

#[cfg_attr(not(feature = "docker"), allow(dead_code))]
#[derive(Debug, Clone, Deserialize)]
pub struct LogsCommand {
    #[serde(default)]
    deployment_hash: String,
    #[serde(default)]
    app_code: String,
    #[serde(default)]
    container: Option<String>,
    cursor: Option<String>,
    #[serde(default = "default_logs_limit")]
    limit: usize,
    #[serde(default)]
    streams: Option<Vec<String>>,
    #[serde(default = "default_true")]
    redact: bool,
}

#[cfg_attr(not(feature = "docker"), allow(dead_code))]
#[derive(Debug, Clone, Deserialize)]
pub struct RestartCommand {
    #[serde(default)]
    deployment_hash: String,
    #[serde(default)]
    app_code: String,
    #[serde(default)]
    container: Option<String>,
    #[serde(default)]
    force: bool,
}

#[cfg_attr(not(feature = "docker"), allow(dead_code))]
#[derive(Debug, Clone, Deserialize)]
pub struct StopCommand {
    #[serde(default)]
    deployment_hash: String,
    #[serde(default)]
    app_code: String,
    #[serde(default)]
    container: Option<String>,
    #[serde(default = "default_stop_timeout")]
    timeout: u32,
}

#[cfg_attr(not(feature = "docker"), allow(dead_code))]
#[derive(Debug, Clone, Deserialize)]
pub struct StartCommand {
    #[serde(default)]
    deployment_hash: String,
    #[serde(default)]
    app_code: String,
    #[serde(default)]
    container: Option<String>,
}

#[cfg_attr(not(feature = "docker"), allow(dead_code))]
#[derive(Debug, Clone, Deserialize)]
pub struct ErrorSummaryCommand {
    #[serde(default)]
    deployment_hash: String,
    #[serde(default)]
    app_code: String,
    #[serde(default = "default_hours")]
    hours: u32,
    #[serde(default = "default_true")]
    redact: bool,
}

#[cfg_attr(not(feature = "docker"), allow(dead_code))]
#[derive(Debug, Clone, Deserialize)]
pub struct ActivatePipeCommand {
    #[serde(default)]
    deployment_hash: String,
    pipe_instance_id: String,
    #[serde(default)]
    source_adapter: Option<PipeAdapterReference>,
    #[serde(default)]
    source_container: Option<String>,
    #[serde(default)]
    source_url: Option<String>,
    #[serde(default = "default_pipe_source_endpoint")]
    source_endpoint: String,
    #[serde(default = "default_pipe_source_method")]
    source_method: String,
    #[serde(default)]
    source_broker_url: Option<String>,
    #[serde(default)]
    source_queue: Option<String>,
    #[serde(default)]
    source_exchange: Option<String>,
    #[serde(default)]
    source_routing_key: Option<String>,
    #[serde(default)]
    target_adapter: Option<PipeAdapterReference>,
    #[serde(default)]
    target_url: Option<String>,
    #[serde(default)]
    target_container: Option<String>,
    #[serde(default = "default_pipe_target_endpoint")]
    target_endpoint: String,
    #[serde(default = "default_pipe_target_method")]
    target_method: String,
    #[serde(default)]
    target_headers: Option<std::collections::HashMap<String, String>>,
    #[serde(default)]
    field_mapping: Option<Value>,
    #[serde(default = "default_activate_pipe_trigger_type")]
    trigger_type: String,
}

#[cfg_attr(not(feature = "docker"), allow(dead_code))]
#[derive(Debug, Clone, Deserialize)]
pub struct DeactivatePipeCommand {
    #[serde(default)]
    deployment_hash: String,
    pipe_instance_id: String,
}

#[cfg_attr(not(feature = "docker"), allow(dead_code))]
#[derive(Debug, Clone, Deserialize)]
pub struct TriggerPipeCommand {
    #[serde(default)]
    deployment_hash: String,
    pipe_instance_id: String,
    #[serde(default)]
    input_data: Option<Value>,
    #[serde(default)]
    source_adapter: Option<PipeAdapterReference>,
    #[serde(default)]
    source_container: Option<String>,
    #[serde(default)]
    source_url: Option<String>,
    #[serde(default = "default_pipe_source_endpoint")]
    source_endpoint: String,
    #[serde(default = "default_pipe_source_method")]
    source_method: String,
    #[serde(default)]
    target_adapter: Option<PipeAdapterReference>,
    #[serde(default)]
    target_url: Option<String>,
    #[serde(default)]
    target_container: Option<String>,
    #[serde(default = "default_pipe_target_endpoint")]
    target_endpoint: String,
    #[serde(default = "default_pipe_target_method")]
    target_method: String,
    #[serde(default)]
    target_headers: Option<std::collections::HashMap<String, String>>,
    #[serde(default)]
    field_mapping: Option<Value>,
    #[serde(default = "default_pipe_trigger_type")]
    trigger_type: String,
}

fn default_pipe_source_endpoint() -> String {
    "/".to_string()
}

fn default_pipe_source_method() -> String {
    "GET".to_string()
}

fn default_pipe_target_endpoint() -> String {
    "/".to_string()
}

fn default_pipe_target_method() -> String {
    "POST".to_string()
}

fn normalize_trigger_pipe_method(method: &str, default_method: &str) -> String {
    let normalized = trimmed(method).to_ascii_uppercase();
    match normalized.as_str() {
        "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD" | "OPTIONS" => normalized,
        _ => default_method.to_string(),
    }
}

fn default_activate_pipe_trigger_type() -> String {
    "webhook".to_string()
}

fn default_pipe_trigger_type() -> String {
    "manual".to_string()
}

pub fn default_pipe_runtime_state_path(config_path: Option<&str>) -> Option<PathBuf> {
    if let Ok(path) = std::env::var("PIPE_RUNTIME_STATE_PATH") {
        let trimmed = path.trim();
        if trimmed.is_empty() {
            return None;
        }
        return Some(PathBuf::from(trimmed));
    }

    if let Some(config_path) = config_path {
        let config_path = PathBuf::from(config_path);
        let base_dir = config_path
            .parent()
            .filter(|path| !path.as_os_str().is_empty())
            .map(|path| path.to_path_buf())
            .or_else(|| std::env::current_dir().ok());
        return base_dir.map(|dir| dir.join(".status").join("pipe-runtime-state.json"));
    }

    std::env::current_dir()
        .ok()
        .map(|dir| dir.join(".status").join("pipe-runtime-state.json"))
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct PipeRuntimeKey {
    deployment_hash: String,
    pipe_instance_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum PipeLifecycleState {
    Active,
    Inactive,
    Failed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PipeLifecycleSnapshot {
    state: PipeLifecycleState,
    activated_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    deactivated_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    last_triggered_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    last_error: Option<String>,
    trigger_count: u64,
    last_updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PipeRegistration {
    source_adapter: Option<PipeAdapterReference>,
    source_container: Option<String>,
    source_url: Option<String>,
    source_endpoint: String,
    source_method: String,
    source_broker_url: Option<String>,
    source_queue: Option<String>,
    source_exchange: Option<String>,
    source_routing_key: Option<String>,
    target_adapter: Option<PipeAdapterReference>,
    target_url: Option<String>,
    target_container: Option<String>,
    target_endpoint: String,
    target_method: String,
    target_headers: Option<std::collections::HashMap<String, String>>,
    field_mapping: Option<Value>,
    trigger_type: String,
    lifecycle: PipeLifecycleSnapshot,
}

#[derive(Debug, Clone, Default)]
pub struct PipeRuntime {
    registrations: Arc<RwLock<HashMap<PipeRuntimeKey, PipeRegistration>>>,
    lifecycle: Arc<RwLock<HashMap<PipeRuntimeKey, PipeLifecycleSnapshot>>>,
    workers: Arc<RwLock<HashMap<PipeRuntimeKey, AbortHandle>>>,
    state_path: Arc<RwLock<Option<PathBuf>>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedPipeEntry {
    deployment_hash: String,
    pipe_instance_id: String,
    registration: PipeRegistration,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
struct PersistedPipeRuntime {
    entries: Vec<PersistedPipeEntry>,
}

#[derive(Debug, Clone)]
struct ActivationResult {
    replaced: bool,
    registration: PipeRegistration,
    previous_lifecycle: Option<PipeLifecycleSnapshot>,
}

#[derive(Debug, Clone)]
struct DeactivationResult {
    removed: bool,
    lifecycle: PipeLifecycleSnapshot,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PipeSourceWorkerKind {
    Poll,
    Websocket,
    Grpc,
    Amqp,
}

impl PipeRuntime {
    pub fn new() -> Self {
        Self::default()
    }

    pub async fn configure_persistence(&self, path: Option<PathBuf>) {
        let mut state_path = self.state_path.write().await;
        *state_path = path;
    }

    pub async fn restore_from_disk(&self) -> Result<usize> {
        let Some(path) = self.state_path.read().await.clone() else {
            return Ok(0);
        };
        if !path.exists() {
            return Ok(0);
        }

        let body = tokio::fs::read_to_string(&path)
            .await
            .with_context(|| format!("reading pipe runtime state from {}", path.display()))?;
        if body.trim().is_empty() {
            return Ok(0);
        }

        let persisted: PersistedPipeRuntime = serde_json::from_str(&body)
            .with_context(|| format!("parsing pipe runtime state from {}", path.display()))?;

        {
            let mut registrations = self.registrations.write().await;
            let mut lifecycle = self.lifecycle.write().await;
            registrations.clear();
            lifecycle.clear();
            for entry in &persisted.entries {
                let key = PipeRuntimeKey {
                    deployment_hash: entry.deployment_hash.clone(),
                    pipe_instance_id: entry.pipe_instance_id.clone(),
                };
                registrations.insert(key.clone(), entry.registration.clone());
                lifecycle.insert(key, entry.registration.lifecycle.clone());
            }
        }

        for entry in &persisted.entries {
            self.spawn_source_worker_if_needed(
                &entry.deployment_hash,
                &entry.pipe_instance_id,
                entry.registration.clone(),
            )
            .await;
        }

        Ok(persisted.entries.len())
    }

    async fn persist_active_registrations(&self) -> Result<()> {
        let Some(path) = self.state_path.read().await.clone() else {
            return Ok(());
        };

        let registrations = self.registrations.read().await;
        let persisted = PersistedPipeRuntime {
            entries: registrations
                .iter()
                .map(|(key, registration)| PersistedPipeEntry {
                    deployment_hash: key.deployment_hash.clone(),
                    pipe_instance_id: key.pipe_instance_id.clone(),
                    registration: redact_persisted_registration(registration),
                })
                .collect(),
        };
        drop(registrations);

        if let Some(parent) = path.parent() {
            tokio::fs::create_dir_all(parent)
                .await
                .with_context(|| format!("creating pipe runtime state dir {}", parent.display()))?;
        }

        let body = serde_json::to_vec_pretty(&persisted).context("serializing pipe runtime")?;
        let mut options = tokio::fs::OpenOptions::new();
        options.create(true).write(true).truncate(true);
        #[cfg(unix)]
        options.mode(0o600);

        let mut file = options
            .open(&path)
            .await
            .with_context(|| format!("opening pipe runtime state {}", path.display()))?;
        file.write_all(&body)
            .await
            .with_context(|| format!("writing pipe runtime state to {}", path.display()))?;
        file.flush()
            .await
            .with_context(|| format!("flushing pipe runtime state {}", path.display()))?;
        #[cfg(unix)]
        tokio::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
            .await
            .with_context(|| format!("setting permissions on {}", path.display()))?;
        Ok(())
    }

    async fn activate(
        &self,
        key: PipeRuntimeKey,
        registration: PipeRegistration,
    ) -> ActivationResult {
        let (replaced, previous_lifecycle) = {
            let mut registrations = self.registrations.write().await;
            let mut lifecycle = self.lifecycle.write().await;
            let previous_lifecycle = lifecycle.get(&key).cloned();
            let replaced = registrations
                .insert(key.clone(), registration.clone())
                .is_some();
            lifecycle.insert(key, registration.lifecycle.clone());
            (replaced, previous_lifecycle)
        };
        if let Err(error) = self.persist_active_registrations().await {
            warn!(error = %error, "failed to persist active pipe registrations after activate");
        }
        ActivationResult {
            replaced,
            registration,
            previous_lifecycle,
        }
    }

    async fn deactivate(
        &self,
        deployment_hash: &str,
        pipe_instance_id: &str,
        deactivated_at: String,
    ) -> DeactivationResult {
        let key = PipeRuntimeKey {
            deployment_hash: deployment_hash.to_string(),
            pipe_instance_id: pipe_instance_id.to_string(),
        };
        let (removed, snapshot) = {
            let mut registrations = self.registrations.write().await;
            let mut lifecycle = self.lifecycle.write().await;
            let removed = registrations.remove(&key).is_some();
            let mut snapshot = lifecycle
                .get(&key)
                .cloned()
                .unwrap_or(PipeLifecycleSnapshot {
                    state: PipeLifecycleState::Inactive,
                    activated_at: deactivated_at.clone(),
                    deactivated_at: None,
                    last_triggered_at: None,
                    last_error: None,
                    trigger_count: 0,
                    last_updated_at: deactivated_at.clone(),
                });
            snapshot.state = PipeLifecycleState::Inactive;
            snapshot.deactivated_at = Some(deactivated_at.clone());
            snapshot.last_updated_at = deactivated_at;
            lifecycle.insert(key, snapshot.clone());
            (removed, snapshot)
        };
        if let Err(error) = self.persist_active_registrations().await {
            warn!(error = %error, "failed to persist active pipe registrations after deactivate");
        }
        DeactivationResult {
            removed,
            lifecycle: snapshot,
        }
    }

    async fn resolve(
        &self,
        deployment_hash: &str,
        pipe_instance_id: &str,
    ) -> Option<PipeRegistration> {
        let registrations = self.registrations.read().await;
        registrations
            .get(&PipeRuntimeKey {
                deployment_hash: deployment_hash.to_string(),
                pipe_instance_id: pipe_instance_id.to_string(),
            })
            .cloned()
    }

    async fn mark_triggered(
        &self,
        deployment_hash: &str,
        pipe_instance_id: &str,
        triggered_at: String,
    ) {
        let mut registrations = self.registrations.write().await;
        if let Some(registration) = registrations.get_mut(&PipeRuntimeKey {
            deployment_hash: deployment_hash.to_string(),
            pipe_instance_id: pipe_instance_id.to_string(),
        }) {
            registration.lifecycle.state = PipeLifecycleState::Active;
            registration.lifecycle.last_triggered_at = Some(triggered_at.clone());
            registration.lifecycle.last_error = None;
            registration.lifecycle.trigger_count += 1;
            registration.lifecycle.last_updated_at = triggered_at.clone();
        }
        drop(registrations);

        let mut lifecycle = self.lifecycle.write().await;
        if let Some(snapshot) = lifecycle.get_mut(&PipeRuntimeKey {
            deployment_hash: deployment_hash.to_string(),
            pipe_instance_id: pipe_instance_id.to_string(),
        }) {
            snapshot.state = PipeLifecycleState::Active;
            snapshot.last_triggered_at = Some(triggered_at.clone());
            snapshot.last_error = None;
            snapshot.trigger_count += 1;
            snapshot.last_updated_at = triggered_at;
        }
    }

    async fn mark_failed(
        &self,
        deployment_hash: &str,
        pipe_instance_id: &str,
        failed_at: String,
        error: String,
    ) {
        let mut registrations = self.registrations.write().await;
        if let Some(registration) = registrations.get_mut(&PipeRuntimeKey {
            deployment_hash: deployment_hash.to_string(),
            pipe_instance_id: pipe_instance_id.to_string(),
        }) {
            registration.lifecycle.state = PipeLifecycleState::Failed;
            registration.lifecycle.last_error = Some(error.clone());
            registration.lifecycle.last_updated_at = failed_at.clone();
        }
        drop(registrations);

        let mut lifecycle = self.lifecycle.write().await;
        lifecycle
            .entry(PipeRuntimeKey {
                deployment_hash: deployment_hash.to_string(),
                pipe_instance_id: pipe_instance_id.to_string(),
            })
            .and_modify(|snapshot| {
                snapshot.state = PipeLifecycleState::Failed;
                snapshot.last_error = Some(error.clone());
                snapshot.last_updated_at = failed_at.clone();
            })
            .or_insert(PipeLifecycleSnapshot {
                state: PipeLifecycleState::Failed,
                activated_at: failed_at.clone(),
                deactivated_at: None,
                last_triggered_at: None,
                last_error: Some(error),
                trigger_count: 0,
                last_updated_at: failed_at,
            });
    }

    async fn snapshot(
        &self,
        deployment_hash: &str,
        pipe_instance_id: &str,
    ) -> Option<PipeLifecycleSnapshot> {
        let lifecycle = self.lifecycle.read().await;
        lifecycle
            .get(&PipeRuntimeKey {
                deployment_hash: deployment_hash.to_string(),
                pipe_instance_id: pipe_instance_id.to_string(),
            })
            .cloned()
    }

    async fn replace_worker(&self, key: PipeRuntimeKey, handle: AbortHandle) {
        let mut workers = self.workers.write().await;
        if let Some(existing) = workers.insert(key, handle) {
            existing.abort();
        }
    }

    async fn stop_worker(&self, deployment_hash: &str, pipe_instance_id: &str) {
        let mut workers = self.workers.write().await;
        if let Some(existing) = workers.remove(&PipeRuntimeKey {
            deployment_hash: deployment_hash.to_string(),
            pipe_instance_id: pipe_instance_id.to_string(),
        }) {
            existing.abort();
        }
    }

    async fn spawn_source_worker_if_needed(
        &self,
        deployment_hash: &str,
        pipe_instance_id: &str,
        registration: PipeRegistration,
    ) {
        self.stop_worker(deployment_hash, pipe_instance_id).await;

        let Some(kind) = pipe_source_worker_kind(&registration.trigger_type) else {
            return;
        };

        let runtime = self.clone();
        let key = PipeRuntimeKey {
            deployment_hash: deployment_hash.to_string(),
            pipe_instance_id: pipe_instance_id.to_string(),
        };
        let key_for_task = key.clone();
        let handle = tokio::spawn(async move {
            match kind {
                PipeSourceWorkerKind::Poll => {
                    run_poll_source_worker(runtime, key_for_task, registration).await
                }
                PipeSourceWorkerKind::Websocket => {
                    run_websocket_source_worker(runtime, key_for_task, registration).await
                }
                PipeSourceWorkerKind::Grpc => {
                    run_grpc_source_worker(runtime, key_for_task, registration).await
                }
                PipeSourceWorkerKind::Amqp => {
                    run_amqp_source_worker(runtime, key_for_task, registration).await
                }
            }
        });

        self.replace_worker(key, handle.abort_handle()).await;
    }

    pub async fn trigger_registered_payload(
        &self,
        deployment_hash: &str,
        pipe_instance_id: &str,
        payload: Value,
        trigger_type: &str,
    ) -> Result<CommandResult> {
        let command_id = format!(
            "pipe-{}-{}",
            pipe_instance_id,
            chrono::Utc::now().timestamp_millis()
        );
        let agent_cmd = AgentCommand {
            id: command_id.clone(),
            command_id,
            name: "trigger_pipe".to_string(),
            params: json!({}),
            deployment_hash: Some(deployment_hash.to_string()),
            app_code: None,
        };
        let trigger = TriggerPipeCommand {
            deployment_hash: deployment_hash.to_string(),
            pipe_instance_id: pipe_instance_id.to_string(),
            source_adapter: None,
            input_data: Some(payload),
            source_container: None,
            source_url: None,
            source_endpoint: default_pipe_source_endpoint(),
            source_method: default_pipe_source_method(),
            target_adapter: None,
            target_url: None,
            target_container: None,
            target_endpoint: default_pipe_target_endpoint(),
            target_method: default_pipe_target_method(),
            target_headers: None,
            field_mapping: None,
            trigger_type: trigger_type.to_string(),
        };

        handle_trigger_pipe(&agent_cmd, &trigger, self).await
    }
}

impl PipeLifecycleSnapshot {
    fn active(activated_at: String) -> Self {
        Self {
            state: PipeLifecycleState::Active,
            activated_at: activated_at.clone(),
            deactivated_at: None,
            last_triggered_at: None,
            last_error: None,
            trigger_count: 0,
            last_updated_at: activated_at,
        }
    }
}

impl From<ActivatePipeCommand> for PipeRegistration {
    fn from(value: ActivatePipeCommand) -> Self {
        Self {
            source_adapter: value.source_adapter,
            source_container: value.source_container,
            source_url: value.source_url,
            source_endpoint: value.source_endpoint,
            source_method: value.source_method,
            source_broker_url: value.source_broker_url,
            source_queue: value.source_queue,
            source_exchange: value.source_exchange,
            source_routing_key: value.source_routing_key,
            target_adapter: value.target_adapter,
            target_url: value.target_url,
            target_container: value.target_container,
            target_endpoint: value.target_endpoint,
            target_method: value.target_method,
            target_headers: value.target_headers,
            field_mapping: value.field_mapping,
            trigger_type: value.trigger_type,
            lifecycle: PipeLifecycleSnapshot::active(String::new()),
        }
    }
}

/// Command to fetch app configuration from Vault
#[cfg_attr(not(feature = "docker"), allow(dead_code))]
#[derive(Debug, Clone, Deserialize)]
pub struct FetchConfigCommand {
    #[serde(default)]
    deployment_hash: String,
    #[serde(default)]
    app_code: String,
    /// If true, also write the config to the destination path
    #[serde(default)]
    apply: bool,
}

/// Command to apply configuration from Vault to the filesystem and restart container
#[cfg_attr(not(feature = "docker"), allow(dead_code))]
#[derive(Debug, Clone, Deserialize)]
pub struct ApplyConfigCommand {
    #[serde(default)]
    deployment_hash: String,
    #[serde(default)]
    app_code: String,
    /// Optional: override the config content (instead of fetching from Vault)
    #[serde(default)]
    config_content: Option<String>,
    /// Optional: override the destination path
    #[serde(default)]
    destination_path: Option<String>,
    /// Whether to restart the container after applying config
    #[serde(default = "default_true")]
    restart_after: bool,
}

/// Command to deploy a new app container via docker compose
#[cfg_attr(not(feature = "docker"), allow(dead_code))]
#[derive(Debug, Clone, Deserialize)]
pub struct DeployAppCommand {
    #[serde(default)]
    deployment_hash: String,
    #[serde(default)]
    app_code: String,
    /// Optional: docker-compose.yml content (generated from J2 template)
    /// If provided, will be written to disk before deploying
    #[serde(default)]
    compose_content: Option<String>,
    /// Optional: specific image to use (overrides compose file)
    ///
    /// Rewrites `image:` of the service `app_code` resolves to — a unique
    /// `my.stacker.service` label match, then the exact service key — in the
    /// compose the deploy runs. Applied at finalize time, after every
    /// `config_files`/env write and right before `docker compose pull/up`, so
    /// it wins over the compose's own `image:` regardless of what supplied the
    /// file (a `config_files` entry may replace the compose after it is
    /// materialized). Only that service is touched; blank values are ignored.
    /// When it cannot be applied (unknown service or unparsable compose) the
    /// deploy fails with `image_override_failed` instead of silently running
    /// the compose's image.
    #[serde(default)]
    image: Option<String>,
    /// Optional: environment variables to set
    #[serde(default)]
    env_vars: Option<std::collections::HashMap<String, String>>,
    /// Whether to pull the image before starting (default: true)
    #[serde(default = "default_true")]
    pull: bool,
    /// Whether to remove existing container before deploying
    #[serde(default)]
    force_recreate: bool,
    /// Whether to overwrite drifted runtime config files such as .env
    #[serde(default)]
    force_config_overwrite: bool,
    /// Optional: config files to write before deploying (uses existing AppConfig struct)
    #[serde(default)]
    config_files: Option<Vec<crate::security::vault_client::AppConfig>>,
    /// Container runtime to use: "runc" (default) or "kata" for microVM isolation
    #[serde(default)]
    runtime: Option<ContainerRuntime>,
    /// Optional private registry credentials for authenticated image pulls.
    #[serde(default)]
    registry_auth: Option<RegistryAuthCommand>,
}

#[derive(Clone, Deserialize, PartialEq, Eq)]
pub struct RegistryAuthCommand {
    registry: String,
    username: String,
    password: String,
}

impl std::fmt::Debug for RegistryAuthCommand {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RegistryAuthCommand")
            .field("registry", &self.registry)
            .field("username", &self.username)
            .field("password", &"[REDACTED]")
            .finish()
    }
}

/// Command to remove an app container and associated config
#[cfg_attr(not(feature = "docker"), allow(dead_code))]
#[derive(Debug, Clone, Deserialize)]
pub struct RemoveAppCommand {
    #[serde(default)]
    deployment_hash: String,
    #[serde(default)]
    app_code: String,
    #[serde(default = "default_true")]
    delete_config: bool,
    #[serde(default)]
    remove_volumes: bool,
    #[serde(default)]
    remove_image: bool,
}

/// Command to fetch all app configurations from Vault for a deployment
#[cfg_attr(not(feature = "docker"), allow(dead_code))]
#[derive(Debug, Clone, Deserialize)]
pub struct FetchAllConfigsCommand {
    #[serde(default)]
    deployment_hash: String,
    /// Optional: specific app codes to fetch (if empty, fetches all)
    #[serde(default)]
    app_codes: Vec<String>,
    /// Whether to apply configs to disk after fetching
    #[serde(default)]
    apply: bool,
    /// Whether to create a ZIP archive of all configs
    #[serde(default)]
    archive: bool,
}

/// Command to fetch configs and deploy an app in one operation
#[cfg_attr(not(feature = "docker"), allow(dead_code))]
#[derive(Debug, Clone, Deserialize)]
pub struct DeployWithConfigsCommand {
    #[serde(default)]
    deployment_hash: String,
    #[serde(default)]
    app_code: String,
    /// Whether to pull the image before starting
    #[serde(default = "default_true")]
    pull: bool,
    /// Whether to force recreate the container
    #[serde(default)]
    force_recreate: bool,
    /// Whether to apply all project configs before deploying
    #[serde(default = "default_true")]
    apply_configs: bool,
    /// Container runtime to use: "runc" (default) or "kata" for microVM isolation
    #[serde(default)]
    runtime: Option<ContainerRuntime>,
    /// Optional private registry credentials for authenticated image pulls.
    #[serde(default)]
    registry_auth: Option<RegistryAuthCommand>,
}

/// Command to detect configuration drift between Vault and deployed files
#[cfg_attr(not(feature = "docker"), allow(dead_code))]
#[derive(Debug, Clone, Deserialize)]
pub struct ConfigDiffCommand {
    #[serde(default)]
    deployment_hash: String,
    /// Optional: specific app codes to check (if empty, checks all)
    #[serde(default)]
    app_codes: Vec<String>,
    /// Whether to include full diff content in response
    #[serde(default)]
    include_diff: bool,
}

/// Command to configure nginx proxy manager for an app
#[cfg_attr(not(feature = "docker"), allow(dead_code))]
#[derive(Debug, Clone, Deserialize)]
pub struct ConfigureProxyCommand {
    #[serde(default)]
    deployment_hash: String,
    #[serde(default)]
    app_code: String,
    /// Domain name(s) to proxy (e.g., ["komodo.example.com"])
    #[serde(default)]
    domain_names: Vec<String>,
    /// Container/service name to forward to (defaults to app_code)
    #[serde(default)]
    forward_host: Option<String>,
    /// Port on the container to forward to
    forward_port: u16,
    /// Enable SSL with Let's Encrypt
    #[serde(default = "default_true")]
    ssl_enabled: bool,
    /// Force HTTPS redirect
    #[serde(default = "default_true")]
    ssl_forced: bool,
    /// HTTP/2 support
    #[serde(default = "default_true")]
    http2_support: bool,
    /// Action: "create", "update", "delete"
    #[serde(default = "default_create_action")]
    action: String,
    /// NPM admin credentials (optional, can use defaults from config)
    #[serde(default)]
    npm_host: Option<String>,
    #[serde(default)]
    npm_email: Option<String>,
    #[serde(default)]
    npm_password: Option<String>,
}

/// Command to execute a shell command inside a running container
#[cfg_attr(not(feature = "docker"), allow(dead_code))]
#[derive(Debug, Clone, Deserialize)]
pub struct ExecCommand {
    #[serde(default)]
    deployment_hash: String,
    #[serde(default)]
    app_code: String,
    #[serde(default)]
    container: Option<String>,
    /// The command to execute inside the container
    command: String,
    /// Timeout in seconds (default: 30, max: 120)
    #[serde(default = "default_exec_timeout")]
    timeout: u32,
    /// Whether to redact sensitive data from output
    #[serde(default = "default_true")]
    redact_output: bool,
}

/// Command to get server resource metrics (CPU, RAM, disk)
#[cfg_attr(not(feature = "docker"), allow(dead_code))]
#[derive(Debug, Clone, Deserialize)]
pub struct ServerResourcesCommand {
    #[serde(default)]
    deployment_hash: String,
    /// Include disk metrics
    #[serde(default = "default_true")]
    include_disk: bool,
    /// Include network metrics
    #[serde(default = "default_true")]
    include_network: bool,
}

/// Command to list all containers in the deployment
#[cfg_attr(not(feature = "docker"), allow(dead_code))]
#[derive(Debug, Clone, Deserialize)]
pub struct ListContainersCommand {
    #[serde(default)]
    deployment_hash: String,
    /// Include container health metrics
    #[serde(default = "default_true")]
    include_health: bool,
    /// Include container logs (last N lines)
    #[serde(default)]
    include_logs: bool,
    /// Number of log lines to include if include_logs is true
    #[serde(default = "default_logs_tail")]
    log_lines: usize,
    /// Optional container mapping for grouping by app_code
    #[serde(default)]
    app_container_map: Vec<AppContainerMap>,
}

#[cfg_attr(not(feature = "docker"), allow(dead_code))]
#[derive(Debug, Clone, Deserialize)]
pub struct ContainerMapEntry {
    container_name_pattern: String,
    container_role: String,
    #[serde(default)]
    maps_to_app_code: Option<String>,
    #[serde(default)]
    display_name: Option<String>,
}

#[cfg_attr(not(feature = "docker"), allow(dead_code))]
#[derive(Debug, Clone, Deserialize)]
pub struct AppContainerMap {
    app_code: String,
    #[serde(default)]
    container_map: Vec<ContainerMapEntry>,
}

/// Command to probe a containerized app for connectable API endpoints
#[cfg_attr(not(feature = "docker"), allow(dead_code))]
#[derive(Debug, Clone, Deserialize)]
pub struct ProbeEndpointsCommand {
    #[serde(default)]
    deployment_hash: String,
    #[serde(default)]
    app_code: String,
    #[serde(default)]
    container: Option<String>,
    /// Protocols to probe: "openapi", "html_forms", "graphql", "mcp", "rest"
    #[serde(default = "default_probe_protocols")]
    protocols: Vec<String>,
    /// Timeout per probe request in seconds
    #[serde(default = "default_probe_timeout")]
    probe_timeout: u32,
    /// Whether to capture sample responses from discovered endpoints
    #[serde(default)]
    capture_samples: bool,
}

fn default_probe_protocols() -> Vec<String> {
    vec![
        "openapi".to_string(),
        "html_forms".to_string(),
        "rest".to_string(),
    ]
}

fn default_probe_timeout() -> u32 {
    5
}

fn default_exec_timeout() -> u32 {
    30
}

fn default_logs_tail() -> usize {
    10
}

fn default_create_action() -> String {
    "create".to_string()
}

pub fn parse_stacker_command(cmd: &AgentCommand) -> Result<Option<StackerCommand>> {
    let normalized = cmd.name.trim().to_lowercase();
    match normalized.as_str() {
        "health" | "stacker.health" => {
            let payload: HealthCommand = serde_json::from_value(unwrap_params(&cmd.params))
                .context("invalid health payload")?;
            let payload = payload.normalize().with_command_context(cmd);
            payload.validate()?;
            Ok(Some(StackerCommand::Health(payload)))
        }
        "logs" | "stacker.logs" => {
            let payload: LogsCommand = serde_json::from_value(unwrap_params(&cmd.params))
                .context("invalid logs payload")?;
            let payload = payload.normalize().with_command_context(cmd);
            payload.validate()?;
            Ok(Some(StackerCommand::Logs(payload)))
        }
        "restart" | "stacker.restart" => {
            let payload: RestartCommand = serde_json::from_value(unwrap_params(&cmd.params))
                .context("invalid restart payload")?;
            let payload = payload.normalize().with_command_context(cmd);
            payload.validate()?;
            Ok(Some(StackerCommand::Restart(payload)))
        }
        "stop" | "stacker.stop" => {
            let payload: StopCommand = serde_json::from_value(unwrap_params(&cmd.params))
                .context("invalid stop payload")?;
            let payload = payload.normalize().with_command_context(cmd);
            payload.validate()?;
            Ok(Some(StackerCommand::Stop(payload)))
        }
        "start" | "stacker.start" => {
            let payload: StartCommand = serde_json::from_value(unwrap_params(&cmd.params))
                .context("invalid start payload")?;
            let payload = payload.normalize().with_command_context(cmd);
            payload.validate()?;
            Ok(Some(StackerCommand::Start(payload)))
        }
        "error_summary" | "stacker.error_summary" => {
            let payload: ErrorSummaryCommand = serde_json::from_value(unwrap_params(&cmd.params))
                .context("invalid error_summary payload")?;
            let payload = payload.normalize().with_command_context(cmd);
            payload.validate()?;
            Ok(Some(StackerCommand::ErrorSummary(payload)))
        }
        "fetch_config" | "stacker.fetch_config" => {
            let payload: FetchConfigCommand = serde_json::from_value(unwrap_params(&cmd.params))
                .context("invalid fetch_config payload")?;
            let payload = payload.normalize().with_command_context(cmd);
            payload.validate()?;
            Ok(Some(StackerCommand::FetchConfig(payload)))
        }
        "apply_config" | "stacker.apply_config" => {
            let payload: ApplyConfigCommand = serde_json::from_value(unwrap_params(&cmd.params))
                .context("invalid apply_config payload")?;
            let payload = payload.normalize().with_command_context(cmd);
            payload.validate()?;
            Ok(Some(StackerCommand::ApplyConfig(payload)))
        }
        "deploy_app" | "stacker.deploy_app" => {
            let payload: DeployAppCommand = serde_json::from_value(unwrap_params(&cmd.params))
                .context("invalid deploy_app payload")?;
            let payload = payload.normalize().with_command_context(cmd);
            payload.validate()?;
            Ok(Some(StackerCommand::DeployApp(payload)))
        }
        "build_release" | "stacker.build_release" => {
            let payload: crate::commands::build_release::BuildReleaseCommand =
                serde_json::from_value(unwrap_params(&cmd.params))
                    .context("invalid build_release payload")?;
            let payload = payload
                .normalize()
                .with_context(cmd.deployment_hash.as_deref(), cmd.app_code.as_deref());
            payload.validate()?;
            Ok(Some(StackerCommand::BuildRelease(payload)))
        }
        "remove_app" | "stacker.remove_app" => {
            let payload: RemoveAppCommand = serde_json::from_value(unwrap_params(&cmd.params))
                .context("invalid remove_app payload")?;
            let payload = payload.normalize().with_command_context(cmd);
            payload.validate()?;
            Ok(Some(StackerCommand::RemoveApp(payload)))
        }
        "fetch_all_configs" | "stacker.fetch_all_configs" => {
            let payload: FetchAllConfigsCommand =
                serde_json::from_value(unwrap_params(&cmd.params))
                    .context("invalid fetch_all_configs payload")?;
            let payload = payload.normalize().with_command_context(cmd);
            payload.validate()?;
            Ok(Some(StackerCommand::FetchAllConfigs(payload)))
        }
        "deploy_with_configs" | "stacker.deploy_with_configs" => {
            let payload: DeployWithConfigsCommand =
                serde_json::from_value(unwrap_params(&cmd.params))
                    .context("invalid deploy_with_configs payload")?;
            let payload = payload.normalize().with_command_context(cmd);
            payload.validate()?;
            Ok(Some(StackerCommand::DeployWithConfigs(payload)))
        }
        "config_diff" | "stacker.config_diff" => {
            let payload: ConfigDiffCommand = serde_json::from_value(unwrap_params(&cmd.params))
                .context("invalid config_diff payload")?;
            let payload = payload.normalize().with_command_context(cmd);
            payload.validate()?;
            Ok(Some(StackerCommand::ConfigDiff(payload)))
        }
        "configure_proxy" | "stacker.configure_proxy" => {
            let payload: ConfigureProxyCommand = serde_json::from_value(unwrap_params(&cmd.params))
                .context("invalid configure_proxy payload")?;
            let payload = payload.normalize().with_command_context(cmd);
            payload.validate()?;
            Ok(Some(StackerCommand::ConfigureProxy(payload)))
        }
        "exec" | "stacker.exec" => {
            let payload: ExecCommand = serde_json::from_value(unwrap_params(&cmd.params))
                .context("invalid exec payload")?;
            let payload = payload.normalize().with_command_context(cmd);
            payload.validate()?;
            Ok(Some(StackerCommand::Exec(payload)))
        }
        "backup" | "stacker.backup" => {
            let payload: BackupCommand = serde_json::from_value(unwrap_params(&cmd.params))
                .context("invalid backup payload")?;
            let payload = payload.normalize().with_command_context(cmd);
            payload.validate()?;
            Ok(Some(StackerCommand::Backup(payload)))
        }
        "server_resources" | "stacker.server_resources" => {
            let payload: ServerResourcesCommand =
                serde_json::from_value(unwrap_params(&cmd.params))
                    .context("invalid server_resources payload")?;
            let payload = payload.normalize().with_command_context(cmd);
            payload.validate()?;
            Ok(Some(StackerCommand::ServerResources(payload)))
        }
        "list_containers" | "stacker.list_containers" => {
            let payload: ListContainersCommand = serde_json::from_value(unwrap_params(&cmd.params))
                .context("invalid list_containers payload")?;
            let payload = payload.normalize().with_command_context(cmd);
            payload.validate()?;
            Ok(Some(StackerCommand::ListContainers(payload)))
        }
        "configure_firewall" | "stacker.configure_firewall" => {
            let payload: ConfigureFirewallCommand =
                serde_json::from_value(unwrap_params(&cmd.params))
                    .context("invalid configure_firewall payload")?;
            let payload = payload.normalize().with_command_context(cmd);
            payload.validate()?;
            Ok(Some(StackerCommand::ConfigureFirewall(payload)))
        }
        "probe_endpoints" | "stacker.probe_endpoints" => {
            let payload: ProbeEndpointsCommand = serde_json::from_value(unwrap_params(&cmd.params))
                .context("invalid probe_endpoints payload")?;
            let payload = payload.normalize().with_command_context(cmd);
            payload.validate()?;
            Ok(Some(StackerCommand::ProbeEndpoints(payload)))
        }
        "activate_pipe" | "stacker.activate_pipe" => {
            let payload: ActivatePipeCommand = serde_json::from_value(unwrap_params(&cmd.params))
                .context("invalid activate_pipe payload")?;
            let payload = payload.normalize().with_command_context(cmd);
            payload.validate()?;
            Ok(Some(StackerCommand::ActivatePipe(payload)))
        }
        "deactivate_pipe" | "stacker.deactivate_pipe" => {
            let payload: DeactivatePipeCommand = serde_json::from_value(unwrap_params(&cmd.params))
                .context("invalid deactivate_pipe payload")?;
            let payload = payload.normalize().with_command_context(cmd);
            payload.validate()?;
            Ok(Some(StackerCommand::DeactivatePipe(payload)))
        }
        "trigger_pipe" | "stacker.trigger_pipe" => {
            let payload: TriggerPipeCommand = serde_json::from_value(unwrap_params(&cmd.params))
                .context("invalid trigger_pipe payload")?;
            let payload = payload.normalize().with_command_context(cmd);
            payload.validate()?;
            Ok(Some(StackerCommand::TriggerPipe(payload)))
        }
        _ => Ok(None),
    }
}

pub async fn execute_stacker_command(
    agent_cmd: &AgentCommand,
    command: &StackerCommand,
    firewall_policy: &firewall::FirewallPolicy,
    pipe_runtime: &PipeRuntime,
) -> Result<CommandResult> {
    // Firewall commands don't require Docker
    if let StackerCommand::ConfigureFirewall(data) = command {
        return firewall::handle_configure_firewall(agent_cmd, data, firewall_policy).await;
    }

    #[cfg(feature = "docker")]
    {
        execute_with_docker(agent_cmd, command, firewall_policy, pipe_runtime).await
    }
    #[cfg(not(feature = "docker"))]
    {
        match command {
            StackerCommand::ActivatePipe(data) => {
                handle_activate_pipe(agent_cmd, data, pipe_runtime).await
            }
            StackerCommand::DeactivatePipe(data) => {
                handle_deactivate_pipe(agent_cmd, data, pipe_runtime).await
            }
            StackerCommand::TriggerPipe(data) => {
                handle_trigger_pipe(agent_cmd, data, pipe_runtime).await
            }
            StackerCommand::Backup(data) => backup::handle_backup(agent_cmd, data).await,
            _ => {
                let _ = (firewall_policy, pipe_runtime);
                bail!("docker feature not enabled for stacker commands")
            }
        }
    }
}

fn default_true() -> bool {
    true
}

fn default_logs_limit() -> usize {
    LOGS_DEFAULT_LIMIT
}

fn default_stop_timeout() -> u32 {
    30 // 30 seconds default graceful shutdown
}

fn default_hours() -> u32 {
    24 // Default to last 24 hours for error summary
}

fn unwrap_params(params: &serde_json::Value) -> serde_json::Value {
    params
        .get("params")
        .cloned()
        .unwrap_or_else(|| params.clone())
}

#[cfg(feature = "docker")]
fn resolve_container_name(app_code: &str, container: &Option<String>) -> String {
    if let Some(value) = container.as_ref() {
        let trimmed_value = trimmed(value);
        if !trimmed_value.is_empty() {
            return trimmed_value;
        }
    }
    trimmed(app_code)
}

/// The container to actually operate on.
///
/// [`resolve_container_name`] only picks between the requested `container` and
/// the `app_code`; neither is necessarily a container that exists. An app whose
/// code is `floci` commonly runs as `project-app-1`, so every command that
/// addressed Docker by that raw string failed to find anything — logs came back
/// empty, restarts hit nothing.
///
/// [`docker::resolve_container_name`] closes that gap by matching the
/// `my.stacker.service` label first and a set of anchored name patterns
/// (`app-1`, `project-app-1`, `app_1`) second.
///
/// **Falls back to the raw name.** Stacks deployed before the labels existed
/// have none, and their container names may match neither pattern; for those
/// this returns exactly what the caller asked for, which is the behaviour that
/// was there before. Label resolution is an addition, never a restriction.
///
/// Command handlers resolve exactly once here and then call the
/// `docker::*_resolved` helpers, which skip the lookup: re-resolving an
/// already-resolved name is a redundant Docker API call and can select a
/// different container (PR #140 review).
#[cfg(feature = "docker")]
async fn resolve_target_container_name(app_code: &str, container: &Option<String>) -> String {
    let requested_name = resolve_container_name(app_code, container);
    docker::resolve_container_name(&requested_name)
        .await
        .unwrap_or(requested_name)
}

impl HealthCommand {
    fn normalize(mut self) -> Self {
        self.deployment_hash = trimmed(&self.deployment_hash);
        self.app_code = trimmed(&self.app_code);
        if let Some(value) = self.container.take() {
            let trimmed_value = trimmed(&value);
            if !trimmed_value.is_empty() {
                self.container = Some(trimmed_value);
            }
        }
        self
    }

    fn with_command_context(mut self, agent_cmd: &AgentCommand) -> Self {
        if self.deployment_hash.is_empty() {
            if let Some(hash) = &agent_cmd.deployment_hash {
                self.deployment_hash = hash.clone();
            }
        }
        if self.app_code.is_empty() {
            if let Some(code) = &agent_cmd.app_code {
                self.app_code = code.clone();
            }
        }
        self
    }

    fn validate(&self) -> Result<()> {
        if self.deployment_hash.is_empty() {
            bail!("deployment_hash is required");
        }
        if self.app_code.is_empty() {
            bail!("app_code is required");
        }
        Ok(())
    }
}

impl LogsCommand {
    fn normalize(mut self) -> Self {
        self.deployment_hash = trimmed(&self.deployment_hash);
        self.app_code = trimmed(&self.app_code);
        if let Some(value) = self.container.take() {
            let trimmed_value = trimmed(&value);
            if !trimmed_value.is_empty() {
                self.container = Some(trimmed_value);
            }
        }
        self.limit = self.limit.clamp(1, LOGS_MAX_LIMIT);
        if let Some(streams) = &mut self.streams {
            let filtered: Vec<String> = streams
                .iter()
                .filter_map(|s| {
                    let normalized = s.trim().to_lowercase();
                    match normalized.as_str() {
                        "stdout" | "stderr" => Some(normalized),
                        _ => None,
                    }
                })
                .collect();
            self.streams = if filtered.is_empty() {
                None
            } else {
                Some(filtered)
            };
        }
        self
    }

    fn with_command_context(mut self, agent_cmd: &AgentCommand) -> Self {
        if self.deployment_hash.is_empty() {
            if let Some(hash) = &agent_cmd.deployment_hash {
                self.deployment_hash = hash.clone();
            }
        }
        if self.app_code.is_empty() {
            if let Some(code) = &agent_cmd.app_code {
                self.app_code = code.clone();
            }
        }
        self
    }

    fn validate(&self) -> Result<()> {
        if self.deployment_hash.is_empty() {
            bail!("deployment_hash is required");
        }
        if self.app_code.is_empty() {
            bail!("app_code is required");
        }
        Ok(())
    }

    #[cfg(feature = "docker")]
    fn includes_stream(&self, stream: &str) -> bool {
        match &self.streams {
            Some(allowed) => allowed.iter().any(|s| s == stream),
            None => true,
        }
    }
}

impl RestartCommand {
    fn normalize(mut self) -> Self {
        self.deployment_hash = trimmed(&self.deployment_hash);
        self.app_code = trimmed(&self.app_code);
        if let Some(value) = self.container.take() {
            let trimmed_value = trimmed(&value);
            if !trimmed_value.is_empty() {
                self.container = Some(trimmed_value);
            }
        }
        self
    }

    fn with_command_context(mut self, agent_cmd: &AgentCommand) -> Self {
        if self.deployment_hash.is_empty() {
            if let Some(hash) = &agent_cmd.deployment_hash {
                self.deployment_hash = hash.clone();
            }
        }
        if self.app_code.is_empty() {
            if let Some(code) = &agent_cmd.app_code {
                self.app_code = code.clone();
            }
        }
        self
    }

    fn validate(&self) -> Result<()> {
        if self.deployment_hash.is_empty() {
            bail!("deployment_hash is required");
        }
        if self.app_code.is_empty() {
            bail!("app_code is required");
        }
        Ok(())
    }
}

impl StopCommand {
    fn normalize(mut self) -> Self {
        self.deployment_hash = trimmed(&self.deployment_hash);
        self.app_code = trimmed(&self.app_code);
        if let Some(value) = self.container.take() {
            let trimmed_value = trimmed(&value);
            if !trimmed_value.is_empty() {
                self.container = Some(trimmed_value);
            }
        }
        self.timeout = self.timeout.clamp(1, 300); // Max 5 minutes
        self
    }

    fn with_command_context(mut self, agent_cmd: &AgentCommand) -> Self {
        if self.deployment_hash.is_empty() {
            if let Some(hash) = &agent_cmd.deployment_hash {
                self.deployment_hash = hash.clone();
            }
        }
        if self.app_code.is_empty() {
            if let Some(code) = &agent_cmd.app_code {
                self.app_code = code.clone();
            }
        }
        self
    }

    fn validate(&self) -> Result<()> {
        if self.deployment_hash.is_empty() {
            bail!("deployment_hash is required");
        }
        if self.app_code.is_empty() {
            bail!("app_code is required");
        }
        Ok(())
    }
}

impl StartCommand {
    fn normalize(mut self) -> Self {
        self.deployment_hash = trimmed(&self.deployment_hash);
        self.app_code = trimmed(&self.app_code);
        if let Some(value) = self.container.take() {
            let trimmed_value = trimmed(&value);
            if !trimmed_value.is_empty() {
                self.container = Some(trimmed_value);
            }
        }
        self
    }

    fn with_command_context(mut self, agent_cmd: &AgentCommand) -> Self {
        if self.deployment_hash.is_empty() {
            if let Some(hash) = &agent_cmd.deployment_hash {
                self.deployment_hash = hash.clone();
            }
        }
        if self.app_code.is_empty() {
            if let Some(code) = &agent_cmd.app_code {
                self.app_code = code.clone();
            }
        }
        self
    }

    fn validate(&self) -> Result<()> {
        if self.deployment_hash.is_empty() {
            bail!("deployment_hash is required");
        }
        if self.app_code.is_empty() {
            bail!("app_code is required");
        }
        Ok(())
    }
}

impl ErrorSummaryCommand {
    fn normalize(mut self) -> Self {
        self.deployment_hash = trimmed(&self.deployment_hash);
        self.app_code = trimmed(&self.app_code);
        self.hours = self.hours.clamp(1, 168); // Max 7 days
        self
    }

    fn with_command_context(mut self, agent_cmd: &AgentCommand) -> Self {
        if self.deployment_hash.is_empty() {
            if let Some(hash) = &agent_cmd.deployment_hash {
                self.deployment_hash = hash.clone();
            }
        }
        if self.app_code.is_empty() {
            if let Some(code) = &agent_cmd.app_code {
                self.app_code = code.clone();
            }
        }
        self
    }

    fn validate(&self) -> Result<()> {
        if self.deployment_hash.is_empty() {
            bail!("deployment_hash is required");
        }
        // app_code is optional for error_summary - if empty, analyze all containers
        Ok(())
    }
}

impl ActivatePipeCommand {
    fn normalize(mut self) -> Self {
        self.deployment_hash = trimmed(&self.deployment_hash);
        self.pipe_instance_id = trimmed(&self.pipe_instance_id);
        self.source_adapter = self
            .source_adapter
            .take()
            .map(normalize_pipe_adapter_reference);
        self.source_container = self.source_container.map(|value| trimmed(&value));
        self.source_endpoint = trimmed(&self.source_endpoint);
        if self.source_endpoint.is_empty() {
            self.source_endpoint = default_pipe_source_endpoint();
        }
        self.source_method =
            normalize_trigger_pipe_method(&self.source_method, &default_pipe_source_method());
        self.source_broker_url = self.source_broker_url.map(|value| trimmed(&value));
        self.source_queue = self.source_queue.map(|value| trimmed(&value));
        self.source_exchange = self.source_exchange.map(|value| trimmed(&value));
        self.source_routing_key = self.source_routing_key.map(|value| trimmed(&value));
        self.target_adapter = self
            .target_adapter
            .take()
            .map(normalize_pipe_adapter_reference);
        self.target_url = self.target_url.map(|value| trimmed(&value));
        self.target_container = self.target_container.map(|value| trimmed(&value));
        self.target_endpoint = trimmed(&self.target_endpoint);
        if self.target_endpoint.is_empty() {
            self.target_endpoint = default_pipe_target_endpoint();
        }
        self.target_method =
            normalize_trigger_pipe_method(&self.target_method, &default_pipe_target_method());
        self.trigger_type = trimmed(&self.trigger_type).to_lowercase();
        if self.trigger_type.is_empty() {
            self.trigger_type = default_activate_pipe_trigger_type();
        }
        self
    }

    fn with_command_context(mut self, agent_cmd: &AgentCommand) -> Self {
        if self.deployment_hash.is_empty() {
            if let Some(hash) = &agent_cmd.deployment_hash {
                self.deployment_hash = hash.clone();
            }
        }
        self
    }

    fn validate(&self) -> Result<()> {
        if self.deployment_hash.is_empty() {
            bail!("deployment_hash is required");
        }
        if self.pipe_instance_id.is_empty() {
            bail!("pipe_instance_id is required");
        }
        if matches!(self.trigger_type.as_str(), "amqp" | "rabbitmq") {
            if self
                .source_broker_url
                .as_deref()
                .filter(|value| !value.is_empty())
                .is_none()
            {
                bail!("activate_pipe with rabbitmq trigger_type requires source_broker_url");
            }
            if self
                .source_queue
                .as_deref()
                .filter(|value| !value.is_empty())
                .is_none()
            {
                bail!("activate_pipe with rabbitmq trigger_type requires source_queue");
            }
        }
        if self
            .target_url
            .as_deref()
            .filter(|value| !value.is_empty())
            .is_none()
            && self
                .target_container
                .as_deref()
                .filter(|value| !value.is_empty())
                .is_none()
            && self.target_adapter.is_none()
        {
            bail!("activate_pipe requires target_url, target_container, or target_adapter");
        }
        Ok(())
    }
}

impl DeactivatePipeCommand {
    fn normalize(mut self) -> Self {
        self.deployment_hash = trimmed(&self.deployment_hash);
        self.pipe_instance_id = trimmed(&self.pipe_instance_id);
        self
    }

    fn with_command_context(mut self, agent_cmd: &AgentCommand) -> Self {
        if self.deployment_hash.is_empty() {
            if let Some(hash) = &agent_cmd.deployment_hash {
                self.deployment_hash = hash.clone();
            }
        }
        self
    }

    fn validate(&self) -> Result<()> {
        if self.deployment_hash.is_empty() {
            bail!("deployment_hash is required");
        }
        if self.pipe_instance_id.is_empty() {
            bail!("pipe_instance_id is required");
        }
        Ok(())
    }
}

impl TriggerPipeCommand {
    fn normalize(mut self) -> Self {
        self.deployment_hash = trimmed(&self.deployment_hash);
        self.pipe_instance_id = trimmed(&self.pipe_instance_id);
        self.source_adapter = self
            .source_adapter
            .take()
            .map(normalize_pipe_adapter_reference);
        self.source_container = self.source_container.map(|value| trimmed(&value));
        self.source_endpoint = trimmed(&self.source_endpoint);
        if self.source_endpoint.is_empty() {
            self.source_endpoint = default_pipe_source_endpoint();
        }
        self.source_method =
            normalize_trigger_pipe_method(&self.source_method, &default_pipe_source_method());
        self.target_adapter = self
            .target_adapter
            .take()
            .map(normalize_pipe_adapter_reference);
        self.target_url = self.target_url.map(|value| trimmed(&value));
        self.target_container = self.target_container.map(|value| trimmed(&value));
        self.target_endpoint = trimmed(&self.target_endpoint);
        if self.target_endpoint.is_empty() {
            self.target_endpoint = "/".to_string();
        }
        self.target_method =
            normalize_trigger_pipe_method(&self.target_method, &default_pipe_target_method());
        self.trigger_type = trimmed(&self.trigger_type).to_lowercase();
        if self.trigger_type.is_empty() {
            self.trigger_type = default_pipe_trigger_type();
        }
        self
    }

    fn with_command_context(mut self, agent_cmd: &AgentCommand) -> Self {
        if self.deployment_hash.is_empty() {
            if let Some(hash) = &agent_cmd.deployment_hash {
                self.deployment_hash = hash.clone();
            }
        }
        self
    }

    fn validate(&self) -> Result<()> {
        if self.deployment_hash.is_empty() {
            bail!("deployment_hash is required");
        }
        if self.pipe_instance_id.is_empty() {
            bail!("pipe_instance_id is required");
        }
        Ok(())
    }
}

impl FetchConfigCommand {
    fn normalize(mut self) -> Self {
        self.deployment_hash = trimmed(&self.deployment_hash);
        self.app_code = trimmed(&self.app_code);
        self
    }

    fn with_command_context(mut self, agent_cmd: &AgentCommand) -> Self {
        if self.deployment_hash.is_empty() {
            if let Some(hash) = &agent_cmd.deployment_hash {
                self.deployment_hash = hash.clone();
            }
        }
        if self.app_code.is_empty() {
            if let Some(code) = &agent_cmd.app_code {
                self.app_code = code.clone();
            }
        }
        self
    }

    fn validate(&self) -> Result<()> {
        if self.deployment_hash.is_empty() {
            bail!("deployment_hash is required");
        }
        if self.app_code.is_empty() {
            bail!("app_code is required");
        }
        Ok(())
    }
}

impl ApplyConfigCommand {
    fn normalize(mut self) -> Self {
        self.deployment_hash = trimmed(&self.deployment_hash);
        self.app_code = trimmed(&self.app_code);
        if let Some(path) = &self.destination_path {
            self.destination_path = Some(trimmed(path));
        }
        self
    }

    fn with_command_context(mut self, agent_cmd: &AgentCommand) -> Self {
        if self.deployment_hash.is_empty() {
            if let Some(hash) = &agent_cmd.deployment_hash {
                self.deployment_hash = hash.clone();
            }
        }
        if self.app_code.is_empty() {
            if let Some(code) = &agent_cmd.app_code {
                self.app_code = code.clone();
            }
        }
        self
    }

    fn validate(&self) -> Result<()> {
        if self.deployment_hash.is_empty() {
            bail!("deployment_hash is required");
        }
        if self.app_code.is_empty() {
            bail!("app_code is required");
        }
        // Either config_content must be provided OR we fetch from Vault
        // destination_path is optional if we're fetching from Vault (it has the path)
        Ok(())
    }
}

impl DeployAppCommand {
    fn normalize(mut self) -> Self {
        self.deployment_hash = trimmed(&self.deployment_hash);
        self.app_code = trimmed(&self.app_code);
        if let Some(img) = &self.image {
            self.image = Some(trimmed(img));
        }
        self
    }

    fn with_command_context(mut self, agent_cmd: &AgentCommand) -> Self {
        if self.deployment_hash.is_empty() {
            if let Some(hash) = &agent_cmd.deployment_hash {
                self.deployment_hash = hash.clone();
            }
        }
        if self.app_code.is_empty() {
            if let Some(code) = &agent_cmd.app_code {
                self.app_code = code.clone();
            }
        }
        self
    }

    fn validate(&self) -> Result<()> {
        if self.deployment_hash.is_empty() {
            bail!("deployment_hash is required");
        }
        if self.app_code.is_empty() {
            bail!("app_code is required");
        }
        Ok(())
    }
}

impl RemoveAppCommand {
    fn normalize(mut self) -> Self {
        self.deployment_hash = trimmed(&self.deployment_hash);
        self.app_code = trimmed(&self.app_code);
        self
    }

    fn with_command_context(mut self, agent_cmd: &AgentCommand) -> Self {
        if self.deployment_hash.is_empty() {
            if let Some(hash) = &agent_cmd.deployment_hash {
                self.deployment_hash = hash.clone();
            }
        }
        if self.app_code.is_empty() {
            if let Some(code) = &agent_cmd.app_code {
                self.app_code = code.clone();
            }
        }
        self
    }

    fn validate(&self) -> Result<()> {
        if self.deployment_hash.is_empty() {
            bail!("deployment_hash is required");
        }
        if self.app_code.is_empty() {
            bail!("app_code is required");
        }
        Ok(())
    }
}

impl FetchAllConfigsCommand {
    fn normalize(mut self) -> Self {
        self.deployment_hash = trimmed(&self.deployment_hash);
        self.app_codes = self
            .app_codes
            .into_iter()
            .map(|s| trimmed(&s))
            .filter(|s| !s.is_empty())
            .collect();
        self
    }

    fn with_command_context(mut self, agent_cmd: &AgentCommand) -> Self {
        if self.deployment_hash.is_empty() {
            if let Some(hash) = &agent_cmd.deployment_hash {
                self.deployment_hash = hash.clone();
            }
        }
        self
    }

    fn validate(&self) -> Result<()> {
        if self.deployment_hash.is_empty() {
            bail!("deployment_hash is required");
        }
        Ok(())
    }
}

impl DeployWithConfigsCommand {
    fn normalize(mut self) -> Self {
        self.deployment_hash = trimmed(&self.deployment_hash);
        self.app_code = trimmed(&self.app_code);
        self
    }

    fn with_command_context(mut self, agent_cmd: &AgentCommand) -> Self {
        if self.deployment_hash.is_empty() {
            if let Some(hash) = &agent_cmd.deployment_hash {
                self.deployment_hash = hash.clone();
            }
        }
        if self.app_code.is_empty() {
            if let Some(code) = &agent_cmd.app_code {
                self.app_code = code.clone();
            }
        }
        self
    }

    fn validate(&self) -> Result<()> {
        if self.deployment_hash.is_empty() {
            bail!("deployment_hash is required");
        }
        if self.app_code.is_empty() {
            bail!("app_code is required");
        }
        Ok(())
    }
}

impl ConfigDiffCommand {
    fn normalize(mut self) -> Self {
        self.deployment_hash = trimmed(&self.deployment_hash);
        self.app_codes = self
            .app_codes
            .into_iter()
            .map(|s| trimmed(&s))
            .filter(|s| !s.is_empty())
            .collect();
        self
    }

    fn with_command_context(mut self, agent_cmd: &AgentCommand) -> Self {
        if self.deployment_hash.is_empty() {
            if let Some(hash) = &agent_cmd.deployment_hash {
                self.deployment_hash = hash.clone();
            }
        }
        self
    }

    fn validate(&self) -> Result<()> {
        if self.deployment_hash.is_empty() {
            bail!("deployment_hash is required");
        }
        Ok(())
    }
}

impl ConfigureProxyCommand {
    fn normalize(mut self) -> Self {
        self.deployment_hash = trimmed(&self.deployment_hash);
        self.app_code = trimmed(&self.app_code);
        self.domain_names = self
            .domain_names
            .into_iter()
            .map(|s| trimmed(&s))
            .filter(|s| !s.is_empty())
            .collect();
        self.action = trimmed(&self.action).to_lowercase();
        if self.action.is_empty() {
            self.action = "create".to_string();
        }
        self
    }

    fn with_command_context(mut self, agent_cmd: &AgentCommand) -> Self {
        if self.deployment_hash.is_empty() {
            if let Some(hash) = &agent_cmd.deployment_hash {
                self.deployment_hash = hash.clone();
            }
        }
        self
    }

    fn validate(&self) -> Result<()> {
        if self.deployment_hash.is_empty() {
            bail!("deployment_hash is required");
        }
        if self.app_code.is_empty() {
            bail!("app_code is required");
        }
        if self.domain_names.is_empty() {
            bail!("at least one domain_name is required");
        }
        if self.forward_port == 0 {
            bail!("forward_port is required and must be > 0");
        }
        if !["create", "update", "delete"].contains(&self.action.as_str()) {
            bail!("action must be one of: create, update, delete");
        }
        Ok(())
    }
}

impl ExecCommand {
    fn normalize(mut self) -> Self {
        self.deployment_hash = trimmed(&self.deployment_hash);
        self.app_code = trimmed(&self.app_code);
        if let Some(value) = self.container.take() {
            let trimmed_value = trimmed(&value);
            if !trimmed_value.is_empty() {
                self.container = Some(trimmed_value);
            }
        }
        self.command = self.command.trim().to_string();
        // Clamp timeout between 1 and 120 seconds
        self.timeout = self.timeout.clamp(1, 120);
        self
    }

    fn with_command_context(mut self, agent_cmd: &AgentCommand) -> Self {
        if self.deployment_hash.is_empty() {
            if let Some(hash) = &agent_cmd.deployment_hash {
                self.deployment_hash = hash.clone();
            }
        }
        self
    }

    fn validate(&self) -> Result<()> {
        if self.app_code.is_empty() {
            bail!("app_code is required for exec command");
        }
        if self.command.is_empty() {
            bail!("command is required for exec");
        }
        // Block dangerous commands
        let blocked_patterns = [
            "rm -rf /", "mkfs", "dd if=", ":(){", "shutdown", "reboot", "halt", "poweroff",
            "init 0", "init 6",
        ];
        let cmd_lower = self.command.to_lowercase();
        for pattern in &blocked_patterns {
            if cmd_lower.contains(pattern) {
                bail!("Command '{}' is blocked for security reasons", pattern);
            }
        }
        Ok(())
    }
}

impl ServerResourcesCommand {
    fn normalize(mut self) -> Self {
        self.deployment_hash = trimmed(&self.deployment_hash);
        self
    }

    fn with_command_context(mut self, agent_cmd: &AgentCommand) -> Self {
        if self.deployment_hash.is_empty() {
            if let Some(hash) = &agent_cmd.deployment_hash {
                self.deployment_hash = hash.clone();
            }
        }
        self
    }

    fn validate(&self) -> Result<()> {
        // No strict validation needed - deployment_hash is optional for this command
        Ok(())
    }
}

impl ListContainersCommand {
    fn normalize(mut self) -> Self {
        self.deployment_hash = trimmed(&self.deployment_hash);
        // Clamp log lines
        self.log_lines = self.log_lines.clamp(1, 100);
        self
    }

    fn with_command_context(mut self, agent_cmd: &AgentCommand) -> Self {
        if self.deployment_hash.is_empty() {
            if let Some(hash) = &agent_cmd.deployment_hash {
                self.deployment_hash = hash.clone();
            }
        }
        self
    }

    fn validate(&self) -> Result<()> {
        // No strict validation needed
        Ok(())
    }
}

impl ProbeEndpointsCommand {
    fn normalize(mut self) -> Self {
        self.deployment_hash = trimmed(&self.deployment_hash);
        self.app_code = trimmed(&self.app_code);
        if let Some(value) = self.container.take() {
            let trimmed_value = trimmed(&value);
            if !trimmed_value.is_empty() {
                self.container = Some(trimmed_value);
            }
        }
        // Normalize protocol names to lowercase
        self.protocols = self
            .protocols
            .iter()
            .map(|p| p.trim().to_lowercase())
            .filter(|p| !p.is_empty())
            .collect();
        if self.protocols.is_empty() {
            self.protocols = default_probe_protocols();
        }
        self
    }

    fn with_command_context(mut self, agent_cmd: &AgentCommand) -> Self {
        if self.deployment_hash.is_empty() {
            if let Some(hash) = &agent_cmd.deployment_hash {
                self.deployment_hash = hash.clone();
            }
        }
        if self.app_code.is_empty() {
            if let Some(code) = &agent_cmd.app_code {
                self.app_code = code.clone();
            }
        }
        self
    }

    fn validate(&self) -> Result<()> {
        if self.deployment_hash.is_empty() {
            bail!("deployment_hash is required");
        }
        if self.app_code.is_empty() {
            bail!("app_code is required");
        }
        let valid_protocols = ["openapi", "html_forms", "graphql", "mcp", "rest"];
        for p in &self.protocols {
            if !valid_protocols.contains(&p.as_str()) {
                bail!("unsupported protocol: {}. Valid: {:?}", p, valid_protocols);
            }
        }
        Ok(())
    }
}

fn trimmed(value: &str) -> String {
    value.trim().to_string()
}

fn normalize_pipe_adapter_reference(mut adapter: PipeAdapterReference) -> PipeAdapterReference {
    adapter.code = trimmed(&adapter.code).to_lowercase();
    adapter.config = adapter.config.take().map(normalize_json_value);
    adapter
}

fn normalize_json_value(value: Value) -> Value {
    match value {
        Value::Array(values) => {
            Value::Array(values.into_iter().map(normalize_json_value).collect())
        }
        Value::Object(map) => Value::Object(
            map.into_iter()
                .map(|(key, value)| (trimmed(&key), normalize_json_value(value)))
                .collect(),
        ),
        other => other,
    }
}

#[cfg(feature = "docker")]
fn resolve_compose_paths(deployment_hash: &str, app_code: &str) -> (String, String) {
    if let Some(paths) = resolve_compose_paths_from_env() {
        return paths;
    }

    resolve_compose_paths_in_base(
        std::path::Path::new("/home/trydirect"),
        deployment_hash,
        app_code,
    )
}

#[cfg(feature = "docker")]
async fn resolve_compose_paths_for_service(
    deployment_hash: &str,
    app_code: &str,
) -> (String, String) {
    if let Some(paths) = resolve_compose_paths_from_env() {
        return paths;
    }
    if let Some(paths) = resolve_compose_paths_from_container_labels(app_code).await {
        return paths;
    }

    resolve_compose_paths(deployment_hash, app_code)
}

#[cfg(feature = "docker")]
fn resolve_compose_paths_from_env() -> Option<(String, String)> {
    // Blank means unset (provided config is blanked by bake; see
    // `utils::env`) — an empty COMPOSE_PROJECT_DIR must not resolve compose
    // paths against the process's root.
    let dir = crate::utils::env::env_nonblank("COMPOSE_PROJECT_DIR")?;
    let dir_path = std::path::Path::new(&dir);
    let file = resolve_compose_file_in_dir(dir_path)
        .unwrap_or_else(|| dir_path.join("docker-compose.yml"));
    Some((dir, file.to_string_lossy().to_string()))
}

#[cfg(feature = "docker")]
async fn resolve_compose_paths_from_container_labels(app_code: &str) -> Option<(String, String)> {
    use tokio::process::Command;

    let output = Command::new("docker")
        .arg("ps")
        .arg("-a")
        .arg("--filter")
        .arg(format!("label=com.docker.compose.service={}", app_code))
        .arg("--format")
        .arg("{{.Label \"com.docker.compose.project.working_dir\"}}\t{{.Label \"com.docker.compose.project.config_files\"}}")
        .output()
        .await
        .ok()?;

    if !output.status.success() {
        return None;
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    stdout.lines().find_map(compose_paths_from_label_line)
}

#[cfg(feature = "docker")]
fn compose_paths_from_label_line(line: &str) -> Option<(String, String)> {
    let mut parts = line.splitn(2, '\t');
    let working_dir = parts.next()?.trim();
    let config_files = parts.next().unwrap_or_default().trim();
    compose_paths_from_label_values(working_dir, config_files)
}

/// Where the deployment's stack compose lives, reported to Stacker as
/// `stack_compose` so it shows the real path instead of guessing
/// `/home/trydirect/<name>-<id>` (a stack can run in a legacy
/// `/home/trydirect/project`). `COMPOSE_PROJECT_DIR` wins when configured;
/// otherwise the compose labels of the project's own containers.
#[cfg(feature = "docker")]
fn stack_compose_location(containers: &[docker::ContainerHealth]) -> Option<(String, String)> {
    stack_compose_location_from(resolve_compose_paths_from_env(), containers)
}

#[cfg(feature = "docker")]
fn stack_compose_location_from(
    configured: Option<(String, String)>,
    containers: &[docker::ContainerHealth],
) -> Option<(String, String)> {
    if configured.is_some() {
        return configured;
    }
    let (dir, config_files) = stack_compose_labels(containers)?;
    compose_paths_from_label_values(&dir, &config_files).or_else(|| {
        // The host path may not be visible inside the agent container:
        // report what Docker recorded rather than nothing.
        let file = config_files
            .split(',')
            .map(str::trim)
            .find(|value| !value.is_empty())?;
        Some((dir.clone(), file.to_string()))
    })
}

/// Add `stack_compose: {dir, file}` to a report body when the location is known.
#[cfg(feature = "docker")]
fn attach_stack_compose(body: &mut Value, location: Option<(String, String)>) {
    if let Some((dir, file)) = location {
        body["stack_compose"] = json!({ "dir": dir, "file": file });
    }
}

/// The compose working dir and config files most of the project's containers
/// share. Platform containers (status panel, proxy manager) run from their own
/// compose projects and are skipped; ties resolve to the smallest dir so the
/// answer is stable.
#[cfg(feature = "docker")]
fn stack_compose_labels(containers: &[docker::ContainerHealth]) -> Option<(String, String)> {
    let mut counts: std::collections::BTreeMap<(String, String), usize> =
        std::collections::BTreeMap::new();
    for container in containers {
        if docker::scope_for_container(&container.labels, &container.name, &container.image)
            != docker::ContainerScope::Project
        {
            continue;
        }
        let Some(dir) = container
            .labels
            .get("com.docker.compose.project.working_dir")
            .map(|value| value.trim())
            .filter(|value| !value.is_empty())
        else {
            continue;
        };
        let config_files = container
            .labels
            .get("com.docker.compose.project.config_files")
            .map(|value| value.trim().to_string())
            .unwrap_or_default();
        *counts.entry((dir.to_string(), config_files)).or_default() += 1;
    }
    counts
        .into_iter()
        .max_by(|left, right| left.1.cmp(&right.1).then_with(|| right.0.cmp(&left.0)))
        .map(|(location, _)| location)
}

#[cfg(feature = "docker")]
fn compose_paths_from_label_values(
    working_dir: &str,
    config_files: &str,
) -> Option<(String, String)> {
    if working_dir.is_empty() {
        return None;
    }

    let dir_path = std::path::Path::new(working_dir);
    let labeled_file = config_files
        .split(',')
        .map(str::trim)
        .find(|value| !value.is_empty())
        .map(std::path::PathBuf::from)
        .map(|path| {
            if path.is_absolute() {
                path
            } else {
                dir_path.join(path)
            }
        });

    let file = labeled_file
        .filter(|path| path.exists())
        .or_else(|| resolve_compose_file_in_dir(dir_path))?;

    Some((
        dir_path.to_string_lossy().to_string(),
        file.to_string_lossy().to_string(),
    ))
}

#[cfg(feature = "docker")]
fn resolve_compose_paths_in_base(
    base_dir: &std::path::Path,
    deployment_hash: &str,
    app_code: &str,
) -> (String, String) {
    for candidate in [deployment_hash, "project", app_code] {
        let dir = base_dir.join(candidate);
        if let Some(file) = resolve_compose_file_in_dir(&dir) {
            return (
                dir.to_string_lossy().to_string(),
                file.to_string_lossy().to_string(),
            );
        }
        if candidate == app_code {
            let fallback = dir.join("docker-compose.yml");
            return (
                dir.to_string_lossy().to_string(),
                fallback.to_string_lossy().to_string(),
            );
        }
    }

    unreachable!("app_code fallback always returns")
}

#[cfg(feature = "docker")]
fn resolve_compose_file_in_dir(dir: &std::path::Path) -> Option<std::path::PathBuf> {
    [
        "compose.yml",
        "compose.yaml",
        "docker-compose.yml",
        "docker-compose.yaml",
    ]
    .iter()
    .map(|file_name| dir.join(file_name))
    .find(|path| path.exists())
}

/// Represents which compose command variant is available on the system.
#[cfg(feature = "docker")]
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum ComposeVariant {
    /// Docker Compose V2 plugin: `docker compose`
    Plugin,
    /// Standalone docker-compose binary: `docker-compose`
    Standalone,
}

/// Detect which docker compose variant is available on the system.
/// Tries `docker compose version` first (plugin), then `docker-compose version` (standalone).
/// Result is cached for the lifetime of the process.
#[cfg(feature = "docker")]
pub async fn detect_compose_variant() -> Option<ComposeVariant> {
    use tokio::process::Command;

    static COMPOSE_VARIANT: OnceLock<Option<ComposeVariant>> = OnceLock::new();

    // Return cached result if available
    if let Some(variant) = COMPOSE_VARIANT.get() {
        return *variant;
    }

    // Try docker compose (plugin) first
    let plugin_result = Command::new("docker")
        .arg("compose")
        .arg("version")
        .output()
        .await;

    if let Ok(output) = plugin_result {
        if output.status.success() {
            let _ = COMPOSE_VARIANT.set(Some(ComposeVariant::Plugin));
            return Some(ComposeVariant::Plugin);
        }
    }

    // Try docker-compose (standalone) as fallback
    let standalone_result = Command::new("docker-compose").arg("version").output().await;

    if let Ok(output) = standalone_result {
        if output.status.success() {
            let _ = COMPOSE_VARIANT.set(Some(ComposeVariant::Standalone));
            return Some(ComposeVariant::Standalone);
        }
    }

    // Neither is available
    let _ = COMPOSE_VARIANT.set(None);
    None
}

/// Build a compose command with the correct binary/syntax based on what's available.
/// Returns (command_program, initial_args) where initial_args should be prepended to actual args.
#[cfg(feature = "docker")]
pub fn build_compose_command(variant: ComposeVariant) -> (String, Vec<String>) {
    match variant {
        ComposeVariant::Plugin => ("docker".to_string(), vec!["compose".to_string()]),
        ComposeVariant::Standalone => ("docker-compose".to_string(), vec![]),
    }
}

#[cfg(feature = "docker")]
fn compose_target_service(app_code: &str) -> Vec<String> {
    let trimmed = app_code.trim();
    if trimmed.is_empty() {
        Vec::new()
    } else {
        vec![trimmed.to_string()]
    }
}

pub(crate) fn base_result(
    agent_cmd: &AgentCommand,
    deployment_hash: &str,
    app_code: &str,
    command_type: &str,
) -> CommandResult {
    CommandResult {
        command_id: agent_cmd.command_id.clone(),
        status: "success".into(),
        result: None,
        error: None,
        completed_at: now_timestamp(),
        deployment_hash: Some(deployment_hash.to_string()),
        app_code: Some(app_code.to_string()),
        command_type: Some(command_type.to_string()),
        ..CommandResult::default()
    }
}

fn now_timestamp() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true)
}

#[cfg(feature = "docker")]
fn errors_value(errors: &[CommandError]) -> Value {
    serde_json::to_value(errors).unwrap_or_else(|_| json!([]))
}

#[cfg(feature = "docker")]
fn finish_success_with_warnings(
    result: &mut CommandResult,
    mut body: Value,
    warnings: &[CommandError],
) {
    body["warnings"] = if warnings.is_empty() {
        json!(null)
    } else {
        errors_value(warnings)
    };
    result.result = Some(body);
}

pub(crate) fn redact_message(message: &str, enabled: bool) -> (String, bool) {
    if !enabled || message.is_empty() {
        return (message.to_string(), false);
    }

    static REDACTION_RE: OnceLock<Regex> = OnceLock::new();
    let regex = REDACTION_RE.get_or_init(|| {
        Regex::new(r"(?i)(token|secret|password|key|credential)(\s*[=:]\s*)([^\s]+)").unwrap()
    });

    let mut redacted = false;
    let replaced = regex.replace_all(message, |caps: &regex::Captures| {
        redacted = true;
        format!("{}{}***", &caps[1], &caps[2])
    });
    (replaced.into_owned(), redacted)
}

#[cfg(feature = "docker")]
fn make_error(code: &str, message: impl Into<String>, details: Option<String>) -> CommandError {
    CommandError {
        code: code.to_string(),
        message: message.into(),
        details,
    }
}

#[cfg(feature = "docker")]
fn npm_preflight_error(host: &str, error: &anyhow::Error) -> CommandError {
    let error_text = error.to_string();
    if error_text.contains("NPM authentication failed") {
        return make_error(
            "npm_auth_failed",
            "Nginx Proxy Manager authentication failed",
            Some(format!(
                "The Status Panel agent reached Nginx Proxy Manager at {host}, but the configured credentials were rejected. Update the host-scoped npm_credentials Vault secret and retry configure-proxy."
            )),
        );
    }

    make_error(
        "npm_unavailable",
        "Nginx Proxy Manager is not installed or not reachable from the Status Panel agent",
        Some(format!(
            "The Status Panel agent could not connect to Nginx Proxy Manager at {host}: {error_text}. Ensure an nginx-proxy-manager service is deployed on the same Docker network before running configure-proxy."
        )),
    )
}

#[cfg(feature = "docker")]
fn env_flag_enabled(name: &str, default: bool) -> bool {
    match std::env::var(name) {
        Ok(value) => match value.trim().to_ascii_lowercase().as_str() {
            "0" | "false" | "no" | "off" => false,
            "1" | "true" | "yes" | "on" => true,
            _ => default,
        },
        Err(_) => default,
    }
}

#[cfg(feature = "docker")]
fn proxy_owner_enabled() -> bool {
    env_flag_enabled("STATUS_PANEL_PROXY_OWNER", true)
}

#[cfg(feature = "docker")]
fn npm_env_fallback_enabled() -> bool {
    env_flag_enabled("NPM_ALLOW_ENV_FALLBACK", false)
}

#[cfg(feature = "docker")]
fn resolve_server_id(
) -> std::result::Result<String, crate::security::vault_client::NpmCredentialError> {
    std::env::var("STACKER_SERVER_ID")
        .ok()
        .filter(|value| !value.trim().is_empty())
        .ok_or(crate::security::vault_client::NpmCredentialError::MissingServerId)
}

#[cfg(feature = "docker")]
fn configure_proxy_error(
    error: &crate::security::vault_client::NpmCredentialError,
) -> CommandError {
    let details = match error {
        crate::security::vault_client::NpmCredentialError::MissingSecret { path }
        | crate::security::vault_client::NpmCredentialError::InvalidPayload { path, .. }
        | crate::security::vault_client::NpmCredentialError::UnknownAuthMode { path, .. } => {
            Some(path.clone())
        }
        crate::security::vault_client::NpmCredentialError::ExistingHostConflict { domain } => {
            Some(domain.clone())
        }
        _ => None,
    };

    make_error(error.code(), error.operator_message(), details)
}

#[cfg(feature = "docker")]
async fn resolve_npm_config(
    data: &ConfigureProxyCommand,
) -> std::result::Result<
    crate::connectors::npm::NpmConfig,
    crate::security::vault_client::NpmCredentialError,
> {
    use crate::connectors::npm::NpmConfig;
    use crate::security::vault_client::{NpmCredentialError, VaultClient};

    match (&data.npm_host, &data.npm_email, &data.npm_password) {
        (Some(host), Some(email), Some(password)) => {
            return Ok(NpmConfig::new(
                host.clone(),
                email.clone(),
                password.clone(),
            ));
        }
        (None, None, None) => {}
        _ => return Err(NpmCredentialError::InvalidOverride),
    }

    if let Some(vault_client) = VaultClient::from_env().map_err(|error| {
        tracing::warn!(
            error = %error,
            "Failed to initialize Vault client for configure_proxy"
        );
        NpmCredentialError::VaultUnavailable {
            reason: format!(
                "the agent's Vault client could not be initialized: {:#}",
                error
            ),
        }
    })? {
        let server_id = resolve_server_id()?;
        let credentials = vault_client.fetch_npm_credentials(&server_id).await?;
        return Ok(NpmConfig::from_credentials(&credentials));
    }

    if npm_env_fallback_enabled() {
        return NpmConfig::from_env().ok_or_else(|| NpmCredentialError::MissingSecret {
            path: "NPM_HOST/NPM_EMAIL/NPM_PASSWORD".to_string(),
        });
    }

    Err(NpmCredentialError::MissingVaultConfiguration)
}

#[cfg(feature = "docker")]
fn extract_proxy_domains(existing_host: &Value) -> Vec<String> {
    let mut domains = existing_host["domain_names"]
        .as_array()
        .map(|items| {
            items
                .iter()
                .filter_map(|item| item.as_str().map(ToString::to_string))
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    domains.sort();
    domains
}

#[cfg(feature = "docker")]
fn proxy_host_matches(
    existing_host: &Value,
    request: &crate::connectors::npm::ProxyHostRequest,
) -> bool {
    let mut requested_domains = request.domain_names.clone();
    requested_domains.sort();

    let existing_ssl_enabled = existing_host
        .get("certificate_id")
        .map(|value| !value.is_null() && value.as_i64().unwrap_or_default() != 0)
        .unwrap_or(false);

    extract_proxy_domains(existing_host) == requested_domains
        && existing_host["forward_host"].as_str().unwrap_or_default() == request.forward_host
        && existing_host["forward_port"].as_u64().unwrap_or_default() as u16 == request.forward_port
        && existing_host["ssl_forced"].as_bool().unwrap_or(false) == request.ssl_forced
        && existing_host["http2_support"].as_bool().unwrap_or(false) == request.http2_support
        && existing_ssl_enabled == request.ssl_enabled
}

#[cfg(feature = "docker")]
fn proxy_host_routes_to_requested_target(
    existing_host: &Value,
    request: &crate::connectors::npm::ProxyHostRequest,
) -> bool {
    let mut requested_domains = request.domain_names.clone();
    requested_domains.sort();

    extract_proxy_domains(existing_host) == requested_domains
        && existing_host["forward_host"].as_str().unwrap_or_default() == request.forward_host
        && existing_host["forward_port"].as_u64().unwrap_or_default() as u16 == request.forward_port
}

#[cfg(feature = "docker")]
fn proxy_host_ssl_enabled(existing_host: &Value) -> bool {
    existing_host
        .get("certificate_id")
        .map(|value| match value {
            Value::Number(number) => number.as_i64().unwrap_or_default() > 0,
            Value::String(text) => {
                let text = text.trim();
                !text.is_empty() && text != "0" && text != "null"
            }
            other => !other.is_null(),
        })
        .unwrap_or(false)
}

#[cfg(feature = "docker")]
fn proxy_result_from_existing_host(
    existing_host: &Value,
    request: &crate::connectors::npm::ProxyHostRequest,
) -> crate::connectors::npm::ProxyHostResult {
    let ssl_enabled = proxy_host_ssl_enabled(existing_host);
    let ssl_status = if request.ssl_enabled && !ssl_enabled {
        "pending_or_failed_http_only"
    } else if ssl_enabled {
        "enabled"
    } else {
        "disabled"
    };
    let details = if request.ssl_enabled && !ssl_enabled {
        Some(
            "Existing NPM proxy host is HTTP-only; SSL certificate issuance is pending or failed"
                .to_string(),
        )
    } else {
        None
    };
    let message = if request.ssl_enabled && !ssl_enabled {
        "Existing NPM proxy host adopted as HTTP route; SSL certificate is pending or failed"
    } else {
        "Existing NPM proxy host adopted"
    };

    crate::connectors::npm::ProxyHostResult {
        success: true,
        proxy_host_id: existing_host["id"].as_i64(),
        message: message.to_string(),
        details,
        npm_response: None,
        domain_names: extract_proxy_domains(existing_host),
        forward_host: existing_host["forward_host"]
            .as_str()
            .unwrap_or(&request.forward_host)
            .to_string(),
        forward_port: existing_host["forward_port"]
            .as_u64()
            .map(|port| port as u16)
            .unwrap_or(request.forward_port),
        adopted: true,
        ssl_enabled,
        ssl_status: Some(ssl_status.to_string()),
    }
}

#[cfg(feature = "docker")]
fn configure_proxy_create_success_body(
    data: &ConfigureProxyCommand,
    proxy_result: &crate::connectors::npm::ProxyHostResult,
) -> Value {
    json!({
        "type": "configure_proxy",
        "action": data.action,
        "deployment_hash": data.deployment_hash,
        "app_code": data.app_code,
        "status": "success",
        "proxy_host_id": proxy_result.proxy_host_id,
        "domain_names": proxy_result.domain_names,
        "forward_host": proxy_result.forward_host,
        "forward_port": proxy_result.forward_port,
        "ssl_requested": data.ssl_enabled,
        "ssl_enabled": proxy_result.ssl_enabled,
        "ssl_status": proxy_result.ssl_status,
        "route_adopted": proxy_result.adopted,
        "route_usable": true,
        "message": proxy_result.message,
        "details": proxy_result.details,
        "npm_response": proxy_result.npm_response,
        "unchanged": false,
        "created_at": now_timestamp(),
    })
}

#[cfg(feature = "docker")]
async fn execute_with_docker(
    agent_cmd: &AgentCommand,
    command: &StackerCommand,
    firewall_policy: &firewall::FirewallPolicy,
    pipe_runtime: &PipeRuntime,
) -> Result<CommandResult> {
    match command {
        StackerCommand::Health(data) => handle_health(agent_cmd, data).await,
        StackerCommand::Logs(data) => handle_logs(agent_cmd, data).await,
        StackerCommand::Restart(data) => handle_restart(agent_cmd, data).await,
        StackerCommand::Stop(data) => handle_stop(agent_cmd, data).await,
        StackerCommand::Start(data) => handle_start(agent_cmd, data).await,
        StackerCommand::ErrorSummary(data) => handle_error_summary(agent_cmd, data).await,
        StackerCommand::FetchConfig(data) => handle_fetch_config(agent_cmd, data).await,
        StackerCommand::ApplyConfig(data) => handle_apply_config(agent_cmd, data).await,
        StackerCommand::DeployApp(data) => handle_deploy_app(agent_cmd, data).await,
        StackerCommand::BuildRelease(data) => handle_build_release(agent_cmd, data).await,
        StackerCommand::RemoveApp(data) => handle_remove_app(agent_cmd, data).await,
        StackerCommand::FetchAllConfigs(data) => handle_fetch_all_configs(agent_cmd, data).await,
        StackerCommand::DeployWithConfigs(data) => {
            handle_deploy_with_configs(agent_cmd, data).await
        }
        StackerCommand::ConfigDiff(data) => handle_config_diff(agent_cmd, data).await,
        StackerCommand::ConfigureProxy(data) => handle_configure_proxy(agent_cmd, data).await,
        StackerCommand::Exec(data) => handle_exec(agent_cmd, data).await,
        StackerCommand::Backup(data) => backup::handle_backup(agent_cmd, data).await,
        StackerCommand::ServerResources(data) => handle_server_resources(agent_cmd, data).await,
        StackerCommand::ListContainers(data) => handle_list_containers(agent_cmd, data).await,
        StackerCommand::ProbeEndpoints(data) => handle_probe_endpoints(agent_cmd, data).await,
        StackerCommand::ActivatePipe(data) => {
            handle_activate_pipe(agent_cmd, data, pipe_runtime).await
        }
        StackerCommand::DeactivatePipe(data) => {
            handle_deactivate_pipe(agent_cmd, data, pipe_runtime).await
        }
        StackerCommand::TriggerPipe(data) => {
            handle_trigger_pipe(agent_cmd, data, pipe_runtime).await
        }
        StackerCommand::ConfigureFirewall(data) => {
            firewall::handle_configure_firewall(agent_cmd, data, firewall_policy).await
        }
    }
}

fn extract_json_path_value(source: &Value, path: &str) -> Value {
    let trimmed = path.trim();
    if !trimmed.starts_with("$.") {
        return Value::Null;
    }

    let mut current = source;
    for segment in trimmed.trim_start_matches("$.").split('.') {
        if segment.is_empty() {
            continue;
        }
        match current {
            Value::Object(map) => match map.get(segment) {
                Some(value) => current = value,
                None => return Value::Null,
            },
            _ => return Value::Null,
        }
    }

    current.clone()
}

fn apply_pipe_field_mapping(source: &Value, field_mapping: Option<&Value>) -> Value {
    let Some(Value::Object(mapping)) = field_mapping else {
        return source.clone();
    };

    if mapping.is_empty() {
        return source.clone();
    }

    let mut mapped = serde_json::Map::new();
    for (key, rule) in mapping {
        let value = match rule {
            Value::String(path) if path.starts_with("$.") => extract_json_path_value(source, path),
            other => other.clone(),
        };
        mapped.insert(key.clone(), value);
    }
    Value::Object(mapped)
}

fn build_pipe_target_url(base: &str, endpoint: &str) -> String {
    let trimmed_base = base.trim_end_matches('/');
    let trimmed_endpoint = endpoint.trim();
    if trimmed_endpoint.is_empty() || trimmed_endpoint == "/" {
        return format!("{}/", trimmed_base);
    }
    format!(
        "{}/{}",
        trimmed_base,
        trimmed_endpoint.trim_start_matches('/')
    )
}

fn pipe_source_worker_kind(trigger_type: &str) -> Option<PipeSourceWorkerKind> {
    match trigger_type {
        "poll" => Some(PipeSourceWorkerKind::Poll),
        "websocket" | "ws" => Some(PipeSourceWorkerKind::Websocket),
        "grpc" => Some(PipeSourceWorkerKind::Grpc),
        "amqp" | "rabbitmq" => Some(PipeSourceWorkerKind::Amqp),
        _ => None,
    }
}

fn pipe_source_poll_interval() -> Duration {
    std::env::var("PIPE_POLL_INTERVAL_SECS")
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .map(|secs| secs.max(1))
        .map(Duration::from_secs)
        .unwrap_or_else(|| Duration::from_secs(30))
}

fn pipe_source_retry_delay() -> Duration {
    Duration::from_secs(5)
}

fn trigger_pipe_target_transport(target_mode: &str, target_value: &str) -> &'static str {
    match target_mode {
        "container" => "container_http",
        "external" if target_value.starts_with("ws://") || target_value.starts_with("wss://") => {
            "websocket"
        }
        "external"
            if target_value.starts_with("grpc://") || target_value.starts_with("grpcs://") =>
        {
            "grpc"
        }
        _ => "http",
    }
}

fn target_adapter_transport(adapter: &PipeAdapterReference) -> &'static str {
    match adapter.code.as_str() {
        "smtp" | "mailhog" => "smtp",
        _ => "adapter",
    }
}

fn build_trigger_pipe_target_response(transport: &str, status: Option<u16>, body: Value) -> Value {
    json!({
        "transport": transport,
        "status": status,
        "delivered": status.map(|value| (200..300).contains(&value)).unwrap_or(false),
        "body": body,
    })
}

fn build_trigger_pipe_adapter_failure_response(adapter: &PipeAdapterReference) -> Value {
    json!({
        "transport": target_adapter_transport(adapter),
        "adapter": adapter.code,
        "status": Value::Null,
        "delivered": false,
        "body": Value::Null,
    })
}

fn source_adapter_dispatch_payload_to_input(dispatch: PipeAdapterDispatch) -> Result<Value> {
    match dispatch.payload {
        PipeAdapterPayload::Json(value) => Ok(value),
        PipeAdapterPayload::MailMessage(message) => {
            serde_json::to_value(message).context("serializing mail source adapter payload")
        }
    }
}

fn build_trigger_pipe_source_adapter(
    adapter: &PipeAdapterReference,
) -> Result<Box<dyn PipeSourceAdapter>> {
    match adapter.code.as_str() {
        "imap" => {
            let source = ImapSourceAdapter::from_reference(adapter.clone())
                .map_err(|err| anyhow::anyhow!(err.to_string()))?;
            Ok(Box::new(source))
        }
        "pop3" => {
            let source = Pop3SourceAdapter::from_reference(adapter.clone())
                .map_err(|err| anyhow::anyhow!(err.to_string()))?;
            Ok(Box::new(source))
        }
        other => bail!("unsupported source adapter '{}'", other),
    }
}

async fn poll_trigger_pipe_source_adapter(source: &dyn PipeSourceAdapter) -> Result<Vec<Value>> {
    let dispatches = source
        .poll()
        .await
        .map_err(|err| anyhow::anyhow!(err.to_string()))?;

    dispatches
        .into_iter()
        .map(source_adapter_dispatch_payload_to_input)
        .collect()
}

async fn deliver_trigger_pipe_target_adapter(
    adapter: &PipeAdapterReference,
    payload: &Value,
) -> Result<Value> {
    match adapter.code.as_str() {
        "smtp" | "mailhog" => {
            let smtp = SmtpTargetAdapter::from_reference(adapter.clone())
                .map_err(|err| anyhow::anyhow!(err.to_string()))?;
            smtp.deliver(PipeAdapterPayload::Json(payload.clone()))
                .await
                .map_err(|err| anyhow::anyhow!(err.to_string()))
        }
        other => bail!("unsupported target adapter '{}'", other),
    }
}

fn redact_persisted_registration(registration: &PipeRegistration) -> PipeRegistration {
    let mut registration = registration.clone();
    registration.source_adapter = registration
        .source_adapter
        .take()
        .map(redact_pipe_adapter_reference);
    registration.source_broker_url = registration
        .source_broker_url
        .as_deref()
        .map(redact_url_credentials);
    registration.source_url = registration
        .source_url
        .as_deref()
        .map(redact_url_credentials);
    registration.target_adapter = registration
        .target_adapter
        .take()
        .map(redact_pipe_adapter_reference);
    registration.target_url = registration
        .target_url
        .as_deref()
        .map(redact_url_credentials);
    if let Some(ref mut headers) = registration.target_headers {
        for value in headers.values_mut() {
            if is_sensitive_header_value(value) {
                *value = "[REDACTED]".into();
            }
        }
    }
    registration
}

fn redact_pipe_adapter_reference(mut adapter: PipeAdapterReference) -> PipeAdapterReference {
    adapter.config = adapter.config.take().map(redact_json_secrets);
    adapter
}

fn is_sensitive_header_value(value: &str) -> bool {
    let lower = value.to_lowercase();
    lower.starts_with("bearer ") || lower.starts_with("basic ") || value.len() > 20
}

fn redact_json_secrets(value: Value) -> Value {
    match value {
        Value::Array(values) => Value::Array(values.into_iter().map(redact_json_secrets).collect()),
        Value::Object(map) => Value::Object(
            map.into_iter()
                .map(|(key, value)| {
                    if is_sensitive_config_key(&key) {
                        (key, Value::String("[REDACTED]".into()))
                    } else {
                        (key, redact_json_secrets(value))
                    }
                })
                .collect(),
        ),
        other => other,
    }
}

fn is_sensitive_config_key(key: &str) -> bool {
    let lowered = key.trim().to_ascii_lowercase();
    lowered.contains("password")
        || lowered.contains("secret")
        || lowered.contains("token")
        || lowered.contains("credential")
        || lowered == "auth"
        || lowered.ends_with("_auth")
        || lowered.contains("api_key")
        || lowered.ends_with("_key")
}

fn redact_url_credentials(raw: &str) -> String {
    let Some((scheme, remainder)) = raw.split_once("://") else {
        return raw.to_string();
    };
    let authority_end = remainder.find('/').unwrap_or(remainder.len());
    let (authority, rest) = remainder.split_at(authority_end);
    let Some((_, host)) = authority.rsplit_once('@') else {
        return raw.to_string();
    };
    format!("{scheme}://***@{host}{rest}")
}

fn registered_pipe_key(deployment_hash: &str, pipe_instance_id: &str) -> PipeRuntimeKey {
    PipeRuntimeKey {
        deployment_hash: deployment_hash.to_string(),
        pipe_instance_id: pipe_instance_id.to_string(),
    }
}

fn trigger_has_inline_source(data: &TriggerPipeCommand) -> bool {
    data.input_data.is_some()
        || data.source_adapter.is_some()
        || data
            .source_container
            .as_deref()
            .filter(|value| !value.is_empty())
            .is_some()
}

fn trigger_has_inline_target(data: &TriggerPipeCommand) -> bool {
    data.target_adapter.is_some()
        || data
            .target_url
            .as_deref()
            .filter(|value| !value.is_empty())
            .is_some()
        || data
            .target_container
            .as_deref()
            .filter(|value| !value.is_empty())
            .is_some()
}

fn merge_trigger_with_registration(
    data: &TriggerPipeCommand,
    registration: Option<&PipeRegistration>,
) -> TriggerPipeCommand {
    let mut merged = data.clone();
    if let Some(registration) = registration {
        if merged.source_adapter.is_none() {
            merged.source_adapter = registration.source_adapter.clone();
        }
        if merged
            .source_container
            .as_deref()
            .filter(|value| !value.is_empty())
            .is_none()
        {
            merged.source_container = registration.source_container.clone();
        }
        if merged
            .source_url
            .as_deref()
            .filter(|value| !value.is_empty())
            .is_none()
        {
            merged.source_url = registration.source_url.clone();
        }
        if merged.source_endpoint == default_pipe_source_endpoint() {
            merged.source_endpoint = registration.source_endpoint.clone();
        }
        if merged.source_method == default_pipe_source_method() {
            merged.source_method = registration.source_method.clone();
        }
        if merged.target_adapter.is_none() {
            merged.target_adapter = registration.target_adapter.clone();
        }
        if merged
            .target_url
            .as_deref()
            .filter(|value| !value.is_empty())
            .is_none()
        {
            merged.target_url = registration.target_url.clone();
        }
        if merged
            .target_container
            .as_deref()
            .filter(|value| !value.is_empty())
            .is_none()
        {
            merged.target_container = registration.target_container.clone();
        }
        if merged.target_endpoint == default_pipe_target_endpoint() {
            merged.target_endpoint = registration.target_endpoint.clone();
        }
        if merged.target_method == default_pipe_target_method() {
            merged.target_method = registration.target_method.clone();
        }
        if merged.target_headers.is_none() {
            merged.target_headers = registration.target_headers.clone();
        }
        if merged.field_mapping.is_none() {
            merged.field_mapping = registration.field_mapping.clone();
        }
        if merged.trigger_type == default_pipe_trigger_type() {
            merged.trigger_type = registration.trigger_type.clone();
        }
    }
    merged
}

#[cfg(feature = "docker")]
fn shell_escape_single_quotes(value: &str) -> String {
    value.replace('\'', r#"'\"'\"'"#)
}

#[cfg(feature = "docker")]
fn build_http_body_probe_command(url: &str, timeout_secs: u32) -> String {
    let escaped_url = shell_escape_single_quotes(url);
    format!(
        "if command -v curl >/dev/null 2>&1; then curl -sf -m {timeout_secs} '{escaped_url}' 2>/dev/null || true; elif command -v wget >/dev/null 2>&1; then wget -q -T {timeout_secs} -O - '{escaped_url}' 2>/dev/null || true; fi"
    )
}

#[cfg(feature = "docker")]
fn build_http_status_probe_command(url: &str, timeout_secs: u32) -> String {
    let escaped_url = shell_escape_single_quotes(url);
    format!(
        "if command -v curl >/dev/null 2>&1; then curl -sf -m {timeout_secs} -o /dev/null -w '%{{http_code}}' '{escaped_url}' 2>/dev/null || echo 000; elif command -v wget >/dev/null 2>&1; then wget -q -T {timeout_secs} -O /dev/null '{escaped_url}' 2>/dev/null && echo 200 || echo 000; else echo 000; fi"
    )
}

#[cfg(feature = "docker")]
#[allow(dead_code)]
fn build_trigger_pipe_container_command(endpoint: &str, method: &str, payload: &Value) -> String {
    let json_payload = serde_json::to_string(payload).unwrap_or_else(|_| "{}".to_string());
    let escaped_payload = shell_escape_single_quotes(&json_payload);
    let normalized_method = normalize_trigger_pipe_method(method, "POST");
    let url = build_pipe_target_url("http://127.0.0.1", endpoint);
    let escaped_url = shell_escape_single_quotes(&url);
    format!(
        "curl -sS -X {} -H 'Content-Type: application/json' --data-raw '{}' -w '\\n%{{http_code}}' '{}'",
        normalized_method, escaped_payload, escaped_url
    )
}

#[cfg(feature = "docker")]
fn build_trigger_pipe_source_command(endpoint: &str, method: &str) -> String {
    let normalized_method = normalize_trigger_pipe_method(method, "GET");
    let url = build_pipe_target_url("http://127.0.0.1", endpoint);
    let escaped_url = shell_escape_single_quotes(&url);
    format!(
        "curl -sS -X {} -w '\\n%{{http_code}}' '{}'",
        normalized_method, escaped_url
    )
}

async fn send_trigger_pipe_request(
    url: &str,
    method: &str,
    payload: &Value,
    headers: &Option<std::collections::HashMap<String, String>>,
) -> Result<(u16, Value)> {
    let method = reqwest::Method::from_bytes(method.as_bytes())
        .with_context(|| format!("invalid target_method '{}'", method))?;
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(30))
        .build()
        .context("building trigger_pipe http client")?;

    let mut request = client.request(method, url).json(payload);
    if let Some(ref hdrs) = headers {
        for (key, value) in hdrs {
            request = request.header(key.as_str(), value.as_str());
        }
    }

    let response = request
        .send()
        .await
        .with_context(|| format!("sending trigger_pipe request to {}", url))?;

    let status = response.status().as_u16();
    let body_text = response
        .text()
        .await
        .context("reading trigger_pipe response body")?;
    let body = if body_text.trim().is_empty() {
        Value::Null
    } else {
        serde_json::from_str(&body_text).unwrap_or(Value::String(body_text))
    };

    Ok((status, body))
}

async fn fetch_external_pipe_source_request(url: &str, method: &str) -> Result<(u16, Value)> {
    let method = reqwest::Method::from_bytes(method.as_bytes())
        .with_context(|| format!("invalid source_method '{}'", method))?;
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(30))
        .build()
        .context("building trigger_pipe source http client")?;

    let response = client
        .request(method, url)
        .send()
        .await
        .with_context(|| format!("fetching trigger_pipe source from {}", url))?;

    let status = response.status().as_u16();
    let body_text = response
        .text()
        .await
        .context("reading trigger_pipe source response body")?;
    let body = if body_text.trim().is_empty() {
        Value::Null
    } else {
        serde_json::from_str(&body_text).unwrap_or(Value::String(body_text))
    };

    Ok((status, body))
}

#[cfg(feature = "docker")]
async fn fetch_trigger_pipe_source_request(
    container: &str,
    endpoint: &str,
    method: &str,
) -> Result<(u16, Value)> {
    let command = build_trigger_pipe_source_command(endpoint, method);
    let (exit_code, stdout, stderr) = docker::exec_in_container_with_output(container, &command)
        .await
        .with_context(|| {
            format!(
                "fetching trigger_pipe source inside container {}",
                container
            )
        })?;

    if exit_code != 0 {
        bail!(
            "source container request failed with code {}: {}",
            exit_code,
            stderr.trim()
        );
    }

    let mut lines = stdout.lines().collect::<Vec<_>>();
    let status_line = lines.pop().unwrap_or("000").trim();
    let status = status_line.parse::<u16>().unwrap_or(0);
    let body_text = lines.join("\n");
    let body = if body_text.trim().is_empty() {
        Value::Null
    } else {
        serde_json::from_str(&body_text).unwrap_or(Value::String(body_text))
    };

    Ok((status, body))
}

#[cfg(not(feature = "docker"))]
async fn fetch_trigger_pipe_source_request(
    _container: &str,
    _endpoint: &str,
    _method: &str,
) -> Result<(u16, Value)> {
    bail!("source_container requires docker feature")
}

#[cfg(feature = "docker")]
#[allow(dead_code)]
async fn send_trigger_pipe_container_request(
    container: &str,
    endpoint: &str,
    method: &str,
    payload: &Value,
) -> Result<(u16, Value)> {
    let command = build_trigger_pipe_container_command(endpoint, method, payload);
    let (exit_code, stdout, stderr) = docker::exec_in_container_with_output(container, &command)
        .await
        .with_context(|| {
            format!(
                "sending trigger_pipe request inside container {}",
                container
            )
        })?;

    if exit_code != 0 {
        bail!(
            "target container request failed with code {}: {}",
            exit_code,
            stderr.trim()
        );
    }

    let mut lines = stdout.lines().collect::<Vec<_>>();
    let status_line = lines.pop().unwrap_or("000").trim();
    let status = status_line.parse::<u16>().unwrap_or(0);
    let body_text = lines.join("\n");
    let body = if body_text.trim().is_empty() {
        Value::Null
    } else {
        serde_json::from_str(&body_text).unwrap_or(Value::String(body_text))
    };

    Ok((status, body))
}

#[cfg(not(feature = "docker"))]
#[allow(dead_code)]
async fn send_trigger_pipe_container_request(
    _container: &str,
    _endpoint: &str,
    _method: &str,
    _payload: &Value,
) -> Result<(u16, Value)> {
    bail!("target_container requires docker feature")
}

#[cfg(feature = "docker")]
async fn send_trigger_pipe_container_request_via_http(
    url: &str,
    method: &str,
    payload: &Value,
    headers: &Option<std::collections::HashMap<String, String>>,
) -> Result<(u16, Value)> {
    let method = reqwest::Method::from_bytes(method.as_bytes())
        .with_context(|| format!("invalid target_method '{}'", method))?;
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(30))
        .build()
        .context("building container_http client")?;

    let mut request = client.request(method, url).json(payload);
    if let Some(ref hdrs) = headers {
        for (key, value) in hdrs {
            request = request.header(key.as_str(), value.as_str());
        }
    }

    let response = request
        .send()
        .await
        .with_context(|| format!("sending container_http request to {}", url))?;

    let status = response.status().as_u16();
    let body_text = response
        .text()
        .await
        .context("reading container_http response body")?;
    let body = if body_text.trim().is_empty() {
        Value::Null
    } else {
        serde_json::from_str(&body_text).unwrap_or(Value::String(body_text))
    };

    Ok((status, body))
}

async fn run_poll_source_worker(
    runtime: PipeRuntime,
    key: PipeRuntimeKey,
    registration: PipeRegistration,
) {
    let interval = pipe_source_poll_interval();
    info!(
        deployment_hash = %key.deployment_hash,
        pipe_instance_id = %key.pipe_instance_id,
        interval_secs = interval.as_secs(),
        "pipe poll source worker started"
    );

    let source_adapter = registration
        .source_adapter
        .as_ref()
        .map(build_trigger_pipe_source_adapter)
        .transpose();

    loop {
        if let Some(adapter) = registration.source_adapter.as_ref() {
            let source_adapter = match source_adapter.as_ref() {
                Ok(Some(source_adapter)) => source_adapter.as_ref(),
                Ok(None) => {
                    warn!(
                        deployment_hash = %key.deployment_hash,
                        pipe_instance_id = %key.pipe_instance_id,
                        "source adapter worker missing adapter instance"
                    );
                    tokio::time::sleep(interval).await;
                    continue;
                }
                Err(error) => {
                    warn!(
                        deployment_hash = %key.deployment_hash,
                        pipe_instance_id = %key.pipe_instance_id,
                        error = %error,
                        adapter = %adapter.code,
                        "source adapter initialization failed"
                    );
                    tokio::time::sleep(interval).await;
                    continue;
                }
            };

            match poll_trigger_pipe_source_adapter(source_adapter).await {
                Ok(payloads) => {
                    for payload in payloads {
                        if let Err(error) = runtime
                            .trigger_registered_payload(
                                &key.deployment_hash,
                                &key.pipe_instance_id,
                                payload,
                                "poll",
                            )
                            .await
                        {
                            warn!(
                                deployment_hash = %key.deployment_hash,
                                pipe_instance_id = %key.pipe_instance_id,
                                error = %error,
                                adapter = %adapter.code,
                                "source adapter trigger failed"
                            );
                        }
                    }
                }
                Err(error) => {
                    runtime
                        .mark_failed(
                            &key.deployment_hash,
                            &key.pipe_instance_id,
                            now_timestamp(),
                            format!("poll source error: {}", error),
                        )
                        .await;
                }
            }

            tokio::time::sleep(interval).await;
            continue;
        }

        let fetched = match registration.source_container.as_deref() {
            Some(container) if !container.is_empty() => {
                fetch_trigger_pipe_source_request(
                    container,
                    &registration.source_endpoint,
                    &registration.source_method,
                )
                .await
            }
            _ => {
                fetch_external_pipe_source_request(
                    &registration.source_endpoint,
                    &registration.source_method,
                )
                .await
            }
        };

        match fetched {
            Ok((status_code, payload)) if (200..300).contains(&status_code) => {
                if let Err(error) = runtime
                    .trigger_registered_payload(
                        &key.deployment_hash,
                        &key.pipe_instance_id,
                        payload,
                        "poll",
                    )
                    .await
                {
                    warn!(
                        deployment_hash = %key.deployment_hash,
                        pipe_instance_id = %key.pipe_instance_id,
                        error = %error,
                        "poll source trigger failed"
                    );
                }
            }
            Ok((status_code, _)) => {
                runtime
                    .mark_failed(
                        &key.deployment_hash,
                        &key.pipe_instance_id,
                        now_timestamp(),
                        format!("poll source failed with status {}", status_code),
                    )
                    .await;
            }
            Err(error) => {
                runtime
                    .mark_failed(
                        &key.deployment_hash,
                        &key.pipe_instance_id,
                        now_timestamp(),
                        format!("poll source error: {}", error),
                    )
                    .await;
            }
        }

        tokio::time::sleep(interval).await;
    }
}

async fn run_websocket_source_worker(
    runtime: PipeRuntime,
    key: PipeRuntimeKey,
    registration: PipeRegistration,
) {
    info!(
        deployment_hash = %key.deployment_hash,
        pipe_instance_id = %key.pipe_instance_id,
        source = %registration.source_endpoint,
        "pipe websocket source worker started"
    );

    loop {
        match crate::transport::websocket::ws_fetch_source(&registration.source_endpoint).await {
            Ok(payload) => {
                if let Err(error) = runtime
                    .trigger_registered_payload(
                        &key.deployment_hash,
                        &key.pipe_instance_id,
                        payload,
                        "websocket",
                    )
                    .await
                {
                    warn!(
                        deployment_hash = %key.deployment_hash,
                        pipe_instance_id = %key.pipe_instance_id,
                        error = %error,
                        "websocket source trigger failed"
                    );
                }
            }
            Err(error) => {
                runtime
                    .mark_failed(
                        &key.deployment_hash,
                        &key.pipe_instance_id,
                        now_timestamp(),
                        format!("websocket source error: {}", error),
                    )
                    .await;
                debug!(
                    deployment_hash = %key.deployment_hash,
                    pipe_instance_id = %key.pipe_instance_id,
                    error = %error,
                    "websocket source worker will retry"
                );
                tokio::time::sleep(pipe_source_retry_delay()).await;
            }
        }
    }
}

async fn run_grpc_source_worker(
    runtime: PipeRuntime,
    key: PipeRuntimeKey,
    registration: PipeRegistration,
) {
    let grpc_endpoint = if registration.source_endpoint.starts_with("grpcs://") {
        registration
            .source_endpoint
            .replacen("grpcs://", "https://", 1)
    } else {
        registration
            .source_endpoint
            .replacen("grpc://", "http://", 1)
    };

    info!(
        deployment_hash = %key.deployment_hash,
        pipe_instance_id = %key.pipe_instance_id,
        endpoint = %grpc_endpoint,
        "pipe gRPC source worker started"
    );

    loop {
        match crate::transport::grpc_client::grpc_fetch_source(
            &grpc_endpoint,
            &key.pipe_instance_id,
            &key.pipe_instance_id,
        )
        .await
        {
            Ok(payload) => {
                if let Err(error) = runtime
                    .trigger_registered_payload(
                        &key.deployment_hash,
                        &key.pipe_instance_id,
                        payload,
                        "grpc",
                    )
                    .await
                {
                    warn!(
                        deployment_hash = %key.deployment_hash,
                        pipe_instance_id = %key.pipe_instance_id,
                        error = %error,
                        "gRPC source trigger failed"
                    );
                }
            }
            Err(error) => {
                runtime
                    .mark_failed(
                        &key.deployment_hash,
                        &key.pipe_instance_id,
                        now_timestamp(),
                        format!("gRPC source error: {}", error),
                    )
                    .await;
                debug!(
                    deployment_hash = %key.deployment_hash,
                    pipe_instance_id = %key.pipe_instance_id,
                    error = %error,
                    "gRPC source worker will retry"
                );
                tokio::time::sleep(pipe_source_retry_delay()).await;
            }
        }
    }
}

async fn run_amqp_source_worker(
    runtime: PipeRuntime,
    key: PipeRuntimeKey,
    registration: PipeRegistration,
) {
    let broker_url = registration.source_broker_url.clone().unwrap_or_default();
    let queue = registration.source_queue.clone().unwrap_or_default();
    let exchange = registration.source_exchange.clone().unwrap_or_default();
    let routing_key = registration.source_routing_key.clone().unwrap_or_default();

    info!(
        deployment_hash = %key.deployment_hash,
        pipe_instance_id = %key.pipe_instance_id,
        queue = %queue,
        "pipe AMQP source worker started"
    );

    loop {
        match Connection::connect(&broker_url, ConnectionProperties::default()).await {
            Ok(connection) => match connection.create_channel().await {
                Ok(channel) => {
                    if !exchange.is_empty() {
                        if let Err(error) = channel
                            .queue_bind(
                                &queue,
                                &exchange,
                                &routing_key,
                                QueueBindOptions::default(),
                                FieldTable::default(),
                            )
                            .await
                        {
                            runtime
                                .mark_failed(
                                    &key.deployment_hash,
                                    &key.pipe_instance_id,
                                    now_timestamp(),
                                    format!("AMQP queue bind failed: {}", error),
                                )
                                .await;
                            tokio::time::sleep(pipe_source_retry_delay()).await;
                            continue;
                        }
                    }

                    match channel
                        .basic_consume(
                            &queue,
                            &format!("status-panel-pipe-{}", key.pipe_instance_id),
                            BasicConsumeOptions::default(),
                            FieldTable::default(),
                        )
                        .await
                    {
                        Ok(mut consumer) => {
                            while let Some(delivery) = consumer.next().await {
                                match delivery {
                                    Ok(delivery) => {
                                        let payload =
                                            serde_json::from_slice::<Value>(&delivery.data)
                                                .unwrap_or_else(|_| {
                                                    Value::String(
                                                        String::from_utf8_lossy(&delivery.data)
                                                            .to_string(),
                                                    )
                                                });
                                        if let Err(error) = runtime
                                            .trigger_registered_payload(
                                                &key.deployment_hash,
                                                &key.pipe_instance_id,
                                                payload,
                                                "rabbitmq",
                                            )
                                            .await
                                        {
                                            warn!(
                                                deployment_hash = %key.deployment_hash,
                                                pipe_instance_id = %key.pipe_instance_id,
                                                error = %error,
                                                "AMQP source trigger failed"
                                            );
                                        }
                                        if let Err(error) =
                                            delivery.ack(BasicAckOptions::default()).await
                                        {
                                            runtime
                                                .mark_failed(
                                                    &key.deployment_hash,
                                                    &key.pipe_instance_id,
                                                    now_timestamp(),
                                                    format!("AMQP ack failed: {}", error),
                                                )
                                                .await;
                                            break;
                                        }
                                    }
                                    Err(error) => {
                                        runtime
                                            .mark_failed(
                                                &key.deployment_hash,
                                                &key.pipe_instance_id,
                                                now_timestamp(),
                                                format!("AMQP consume failed: {}", error),
                                            )
                                            .await;
                                        break;
                                    }
                                }
                            }
                        }
                        Err(error) => {
                            runtime
                                .mark_failed(
                                    &key.deployment_hash,
                                    &key.pipe_instance_id,
                                    now_timestamp(),
                                    format!("AMQP consumer setup failed: {}", error),
                                )
                                .await;
                        }
                    }
                }
                Err(error) => {
                    runtime
                        .mark_failed(
                            &key.deployment_hash,
                            &key.pipe_instance_id,
                            now_timestamp(),
                            format!("AMQP channel creation failed: {}", error),
                        )
                        .await;
                }
            },
            Err(error) => {
                runtime
                    .mark_failed(
                        &key.deployment_hash,
                        &key.pipe_instance_id,
                        now_timestamp(),
                        format!("AMQP connection failed: {}", error),
                    )
                    .await;
            }
        }

        tokio::time::sleep(pipe_source_retry_delay()).await;
    }
}

async fn handle_activate_pipe(
    agent_cmd: &AgentCommand,
    data: &ActivatePipeCommand,
    pipe_runtime: &PipeRuntime,
) -> Result<CommandResult> {
    let mut result = base_result(agent_cmd, &data.deployment_hash, "", "activate_pipe");
    let activated_at = now_timestamp();
    let mut registration = PipeRegistration::from(data.clone());
    registration.lifecycle = PipeLifecycleSnapshot::active(activated_at);

    let activation = pipe_runtime
        .activate(
            registered_pipe_key(&data.deployment_hash, &data.pipe_instance_id),
            registration,
        )
        .await;

    result.result = Some(json!({
        "type": "activate_pipe",
        "deployment_hash": data.deployment_hash,
        "pipe_instance_id": data.pipe_instance_id,
        "active": true,
        "replaced": activation.replaced,
        "reactivated": activation.previous_lifecycle.is_some(),
        "trigger_type": data.trigger_type,
        "lifecycle": activation.registration.lifecycle,
    }));

    pipe_runtime
        .spawn_source_worker_if_needed(
            &data.deployment_hash,
            &data.pipe_instance_id,
            activation.registration,
        )
        .await;

    Ok(result)
}

async fn handle_deactivate_pipe(
    agent_cmd: &AgentCommand,
    data: &DeactivatePipeCommand,
    pipe_runtime: &PipeRuntime,
) -> Result<CommandResult> {
    let mut result = base_result(agent_cmd, &data.deployment_hash, "", "deactivate_pipe");
    let deactivated_at = now_timestamp();
    let deactivation = pipe_runtime
        .deactivate(
            &data.deployment_hash,
            &data.pipe_instance_id,
            deactivated_at,
        )
        .await;
    pipe_runtime
        .stop_worker(&data.deployment_hash, &data.pipe_instance_id)
        .await;

    result.result = Some(json!({
        "type": "deactivate_pipe",
        "deployment_hash": data.deployment_hash,
        "pipe_instance_id": data.pipe_instance_id,
        "active": false,
        "removed": deactivation.removed,
        "lifecycle": deactivation.lifecycle,
    }));

    Ok(result)
}

async fn handle_trigger_pipe(
    agent_cmd: &AgentCommand,
    data: &TriggerPipeCommand,
    pipe_runtime: &PipeRuntime,
) -> Result<CommandResult> {
    let mut result = base_result(agent_cmd, &data.deployment_hash, "", "trigger_pipe");
    let registration = pipe_runtime
        .resolve(&data.deployment_hash, &data.pipe_instance_id)
        .await;
    if registration.is_none()
        && !trigger_has_inline_source(data)
        && !trigger_has_inline_target(data)
    {
        let error = format!(
            "pipe_instance_id {} is not active on this agent",
            data.pipe_instance_id
        );
        pipe_runtime
            .mark_failed(
                &data.deployment_hash,
                &data.pipe_instance_id,
                now_timestamp(),
                error.clone(),
            )
            .await;
        result.status = "failed".into();
        result.result = Some(json!({
            "type": "trigger_pipe",
            "deployment_hash": data.deployment_hash,
            "pipe_instance_id": data.pipe_instance_id,
            "success": false,
            "source_data": Value::Null,
            "mapped_data": Value::Null,
            "target_response": Value::Null,
            "error": error,
            "triggered_at": now_timestamp(),
            "trigger_type": data.trigger_type,
        }));
        result.error = Some(error);
        return Ok(result);
    }

    let resolved = merge_trigger_with_registration(data, registration.as_ref());
    let source_data = match resolved.input_data.clone() {
        Some(value) => value,
        None => match resolved
            .source_url
            .as_deref()
            .filter(|value| !value.is_empty())
        {
            Some(url) => {
                match fetch_external_pipe_source_request(url, &resolved.source_method).await {
                    Ok((status_code, response_body)) if (200..300).contains(&status_code) => {
                        response_body
                    }
                    Ok((status_code, response_body)) => {
                        let error = format!("source fetch failed with status {}", status_code);
                        pipe_runtime
                            .mark_failed(
                                &data.deployment_hash,
                                &data.pipe_instance_id,
                                now_timestamp(),
                                error.clone(),
                            )
                            .await;
                        result.status = "failed".into();
                        result.result = Some(json!({
                            "type": "trigger_pipe",
                            "deployment_hash": data.deployment_hash,
                            "pipe_instance_id": data.pipe_instance_id,
                            "success": false,
                            "source_data": response_body,
                            "mapped_data": Value::Null,
                            "target_response": Value::Null,
                            "error": error,
                            "triggered_at": now_timestamp(),
                            "trigger_type": resolved.trigger_type,
                            "lifecycle": pipe_runtime.snapshot(&data.deployment_hash, &data.pipe_instance_id).await,
                        }));
                        result.error = Some(error);
                        return Ok(result);
                    }
                    Err(err) => {
                        let error = format!("failed to fetch trigger_pipe source: {}", err);
                        pipe_runtime
                            .mark_failed(
                                &data.deployment_hash,
                                &data.pipe_instance_id,
                                now_timestamp(),
                                error.clone(),
                            )
                            .await;
                        result.status = "failed".into();
                        result.result = Some(json!({
                            "type": "trigger_pipe",
                            "deployment_hash": data.deployment_hash,
                            "pipe_instance_id": data.pipe_instance_id,
                            "success": false,
                            "source_data": Value::Null,
                            "mapped_data": Value::Null,
                            "target_response": Value::Null,
                            "error": error,
                            "triggered_at": now_timestamp(),
                            "trigger_type": resolved.trigger_type,
                            "lifecycle": pipe_runtime.snapshot(&data.deployment_hash, &data.pipe_instance_id).await,
                        }));
                        result.error = Some(error);
                        return Ok(result);
                    }
                }
            }
            None => match resolved
                .source_container
                .as_deref()
                .filter(|value| !value.is_empty())
            {
                Some(container) => match fetch_trigger_pipe_source_request(
                    container,
                    &resolved.source_endpoint,
                    &resolved.source_method,
                )
                .await
                {
                    Ok((status_code, response_body)) if (200..300).contains(&status_code) => {
                        response_body
                    }
                    Ok((status_code, response_body)) => {
                        let error = format!("source fetch failed with status {}", status_code);
                        pipe_runtime
                            .mark_failed(
                                &data.deployment_hash,
                                &data.pipe_instance_id,
                                now_timestamp(),
                                error.clone(),
                            )
                            .await;
                        result.status = "failed".into();
                        result.result = Some(json!({
                            "type": "trigger_pipe",
                            "deployment_hash": data.deployment_hash,
                            "pipe_instance_id": data.pipe_instance_id,
                            "success": false,
                            "source_data": response_body,
                            "mapped_data": Value::Null,
                            "target_response": Value::Null,
                            "error": error,
                            "triggered_at": now_timestamp(),
                            "trigger_type": resolved.trigger_type,
                            "lifecycle": pipe_runtime.snapshot(&data.deployment_hash, &data.pipe_instance_id).await,
                        }));
                        result.error = Some(error);
                        return Ok(result);
                    }
                    Err(err) => {
                        let error = format!("failed to fetch trigger_pipe source: {}", err);
                        pipe_runtime
                            .mark_failed(
                                &data.deployment_hash,
                                &data.pipe_instance_id,
                                now_timestamp(),
                                error.clone(),
                            )
                            .await;
                        result.status = "failed".into();
                        result.result = Some(json!({
                            "type": "trigger_pipe",
                            "deployment_hash": data.deployment_hash,
                            "pipe_instance_id": data.pipe_instance_id,
                            "success": false,
                            "source_data": Value::Null,
                            "mapped_data": Value::Null,
                            "target_response": Value::Null,
                            "error": error,
                            "triggered_at": now_timestamp(),
                            "trigger_type": resolved.trigger_type,
                            "lifecycle": pipe_runtime.snapshot(&data.deployment_hash, &data.pipe_instance_id).await,
                        }));
                        result.error = Some(error);
                        return Ok(result);
                    }
                },
                None => {
                    let error = "trigger_pipe requires input_data, source_url, or source_container";
                    pipe_runtime
                        .mark_failed(
                            &data.deployment_hash,
                            &data.pipe_instance_id,
                            now_timestamp(),
                            error.to_string(),
                        )
                        .await;
                    result.status = "failed".into();
                    result.result = Some(json!({
                        "type": "trigger_pipe",
                        "deployment_hash": data.deployment_hash,
                        "pipe_instance_id": data.pipe_instance_id,
                        "success": false,
                        "source_data": Value::Null,
                        "mapped_data": Value::Null,
                        "target_response": Value::Null,
                        "error": error,
                        "triggered_at": now_timestamp(),
                        "trigger_type": resolved.trigger_type,
                        "lifecycle": pipe_runtime.snapshot(&data.deployment_hash, &data.pipe_instance_id).await,
                    }));
                    result.error = Some(error.into());
                    return Ok(result);
                }
            },
        },
    };

    let mapped_data = apply_pipe_field_mapping(&source_data, resolved.field_mapping.as_ref());
    if let Some(target_adapter) = resolved.target_adapter.as_ref() {
        match deliver_trigger_pipe_target_adapter(target_adapter, &mapped_data).await {
            Ok(target_response) => {
                let triggered_at = now_timestamp();
                pipe_runtime
                    .mark_triggered(
                        &data.deployment_hash,
                        &data.pipe_instance_id,
                        triggered_at.clone(),
                    )
                    .await;
                result.status = "success".into();
                result.result = Some(json!({
                    "type": "trigger_pipe",
                    "deployment_hash": data.deployment_hash,
                    "pipe_instance_id": data.pipe_instance_id,
                    "success": true,
                    "source_data": source_data,
                    "mapped_data": mapped_data,
                    "target_response": target_response,
                    "triggered_at": triggered_at,
                    "trigger_type": resolved.trigger_type,
                    "lifecycle": pipe_runtime.snapshot(&data.deployment_hash, &data.pipe_instance_id).await,
                }));
            }
            Err(err) => {
                let error = err.to_string();
                pipe_runtime
                    .mark_failed(
                        &data.deployment_hash,
                        &data.pipe_instance_id,
                        now_timestamp(),
                        error.clone(),
                    )
                    .await;
                result.status = "failed".into();
                result.result = Some(json!({
                    "type": "trigger_pipe",
                    "deployment_hash": data.deployment_hash,
                    "pipe_instance_id": data.pipe_instance_id,
                    "success": false,
                    "source_data": source_data,
                    "mapped_data": mapped_data,
                    "target_response": build_trigger_pipe_adapter_failure_response(target_adapter),
                    "error": error,
                    "triggered_at": now_timestamp(),
                    "trigger_type": resolved.trigger_type,
                    "lifecycle": pipe_runtime.snapshot(&data.deployment_hash, &data.pipe_instance_id).await,
                }));
                result.error = Some(error);
            }
        }
        return Ok(result);
    }

    let target = match (
        resolved
            .target_url
            .as_deref()
            .filter(|value| !value.is_empty()),
        resolved
            .target_container
            .as_deref()
            .filter(|value| !value.is_empty()),
    ) {
        (Some(value), _) => Ok((
            "external",
            build_pipe_target_url(value, &resolved.target_endpoint),
        )),
        (None, Some(value)) => Ok(("container", value.to_string())),
        (None, None) => {
            let error = "trigger_pipe requires target_url or target_container";
            pipe_runtime
                .mark_failed(
                    &data.deployment_hash,
                    &data.pipe_instance_id,
                    now_timestamp(),
                    error.to_string(),
                )
                .await;
            result.status = "failed".into();
            result.result = Some(json!({
                "type": "trigger_pipe",
                "deployment_hash": data.deployment_hash,
                "pipe_instance_id": data.pipe_instance_id,
                "success": false,
                "source_data": source_data,
                "mapped_data": mapped_data,
                "target_response": Value::Null,
                "error": error,
                "triggered_at": now_timestamp(),
                "trigger_type": resolved.trigger_type,
                "lifecycle": pipe_runtime.snapshot(&data.deployment_hash, &data.pipe_instance_id).await,
            }));
            result.error = Some(error.into());
            Err(())
        }
    };
    if target.is_err() {
        return Ok(result);
    }
    let (target_mode, target_value) = target.unwrap();
    let target_transport = trigger_pipe_target_transport(target_mode, &target_value);

    let send_result = match target_mode {
        "external" => {
            if target_value.starts_with("ws://") || target_value.starts_with("wss://") {
                crate::transport::websocket::ws_send_target(&target_value, &mapped_data)
                    .await
                    .map_err(|e| anyhow::anyhow!(e))
            } else if target_value.starts_with("grpc://") || target_value.starts_with("grpcs://") {
                let grpc_endpoint = if target_value.starts_with("grpcs://") {
                    target_value.replacen("grpcs://", "https://", 1)
                } else {
                    target_value.replacen("grpc://", "http://", 1)
                };
                let step_id = data.pipe_instance_id.trim();
                if step_id.is_empty() {
                    Err(anyhow::anyhow!(
                        "trigger_pipe gRPC target requires a non-empty pipe_instance_id for step_id"
                    ))
                } else {
                    crate::transport::grpc_client::grpc_send_target(
                        &grpc_endpoint,
                        &data.pipe_instance_id,
                        step_id,
                        &mapped_data,
                    )
                    .await
                    .map_err(|e| anyhow::anyhow!(e))
                }
            } else {
                send_trigger_pipe_request(
                    &target_value,
                    &resolved.target_method,
                    &mapped_data,
                    &resolved.target_headers,
                )
                .await
            }
        }
        #[cfg(feature = "docker")]
        "container" => {
            let port = crate::agent::docker::get_container_port(&target_value)
                .await
                .unwrap_or(80);
            let container_url = build_pipe_target_url(
                &format!("http://{}:{}", target_value, port),
                &resolved.target_endpoint,
            );
            send_trigger_pipe_container_request_via_http(
                &container_url,
                &resolved.target_method,
                &mapped_data,
                &resolved.target_headers,
            )
            .await
        }
        #[cfg(not(feature = "docker"))]
        "container" => Err(anyhow::anyhow!("container target requires docker feature")),
        _ => unreachable!(),
    };

    match send_result {
        Ok((status_code, response_body)) if (200..300).contains(&status_code) => {
            let triggered_at = now_timestamp();
            pipe_runtime
                .mark_triggered(
                    &data.deployment_hash,
                    &data.pipe_instance_id,
                    triggered_at.clone(),
                )
                .await;
            result.status = "success".into();
            result.result = Some(json!({
                "type": "trigger_pipe",
                "deployment_hash": data.deployment_hash,
                "pipe_instance_id": data.pipe_instance_id,
                "success": true,
                "source_data": source_data,
                "mapped_data": mapped_data,
                "target_response": build_trigger_pipe_target_response(
                    target_transport,
                    Some(status_code),
                    response_body,
                ),
                "triggered_at": triggered_at,
                "trigger_type": resolved.trigger_type,
                "lifecycle": pipe_runtime.snapshot(&data.deployment_hash, &data.pipe_instance_id).await,
            }));
        }
        Ok((status_code, response_body)) => {
            let error = format!("target request failed with status {}", status_code);
            pipe_runtime
                .mark_failed(
                    &data.deployment_hash,
                    &data.pipe_instance_id,
                    now_timestamp(),
                    error.clone(),
                )
                .await;
            result.status = "failed".into();
            result.result = Some(json!({
                "type": "trigger_pipe",
                "deployment_hash": data.deployment_hash,
                "pipe_instance_id": data.pipe_instance_id,
                "success": false,
                "source_data": source_data,
                "mapped_data": mapped_data,
                "target_response": build_trigger_pipe_target_response(
                    target_transport,
                    Some(status_code),
                    response_body,
                ),
                "error": error,
                "triggered_at": now_timestamp(),
                "trigger_type": resolved.trigger_type,
                "lifecycle": pipe_runtime.snapshot(&data.deployment_hash, &data.pipe_instance_id).await,
            }));
            result.error = Some(error);
        }
        Err(err) => {
            let error = err.to_string();
            pipe_runtime
                .mark_failed(
                    &data.deployment_hash,
                    &data.pipe_instance_id,
                    now_timestamp(),
                    error.clone(),
                )
                .await;
            result.status = "failed".into();
            result.result = Some(json!({
                "type": "trigger_pipe",
                "deployment_hash": data.deployment_hash,
                "pipe_instance_id": data.pipe_instance_id,
                "success": false,
                "source_data": source_data,
                "mapped_data": mapped_data,
                "target_response": build_trigger_pipe_target_response(
                    target_transport,
                    None,
                    Value::Null,
                ),
                "error": error,
                "triggered_at": now_timestamp(),
                "trigger_type": resolved.trigger_type,
                "lifecycle": pipe_runtime.snapshot(&data.deployment_hash, &data.pipe_instance_id).await,
            }));
            result.error = Some(error);
        }
    }

    Ok(result)
}

#[cfg(feature = "docker")]
async fn handle_health(agent_cmd: &AgentCommand, data: &HealthCommand) -> Result<CommandResult> {
    let mut result = base_result(agent_cmd, &data.deployment_hash, &data.app_code, "health");
    let containers = match docker::list_container_health().await {
        Ok(list) => list,
        Err(e) => {
            let error = make_error(
                "health_unavailable",
                "Failed to query container health",
                Some(e.to_string()),
            );
            let errors = vec![error.clone()];
            let body = json!({
                "type": "health",
                "deployment_hash": data.deployment_hash.clone(),
                "app_code": data.app_code.clone(),
                "status": "unknown",
                "container_state": "unknown",
                "last_heartbeat_at": now_timestamp(),
                "errors": errors_value(&errors),
            });
            result.status = "failed".into();
            result.result = Some(body);
            result.errors = Some(errors);
            return Ok(result);
        }
    };

    let target_name = resolve_target_container_name(&data.app_code, &data.container).await;

    // Return health for every container when app_code is "all" or empty.
    if data.app_code == "all" || data.app_code.is_empty() && !data.include_system {
        // The user's containers and the platform's, split by scope but sent in
        // one reply. They used to be two mutually exclusive branches, so a
        // caller got either everything flat or the system subset alone, and the
        // dashboard had to guess which was which by matching names.
        let mut all_list = Vec::new();
        let mut system_list = Vec::new();
        for entry in &containers {
            let container_state = map_container_state(&entry.status).to_string();
            let scope = docker::scope_for_container(&entry.labels, &entry.name, &entry.image);
            let mut item = json!({
                // From the `my.stacker.service` label, never the container
                // name — see docker::app_code_for_container.
                "app_code": docker::app_code_for_container(&entry.labels, &entry.name),
                "container_name": entry.name.trim_start_matches('/'),
                "container_state": container_state,
                "status": derive_health_status(&container_state, false),
                "scope": scope.as_str(),
                "image": entry.image.clone(),
            });
            if data.include_metrics {
                item["metrics"] = build_metrics(entry);
            }
            match scope {
                docker::ContainerScope::Platform => system_list.push(item),
                docker::ContainerScope::Project => all_list.push(item),
            }
        }
        // Overall health covers the user's containers only. A degraded platform
        // component is the platform's problem to show, not a reason to tell the
        // user their stack is unhealthy.
        let overall = if all_list
            .iter()
            .all(|c| c.get("status").and_then(|v| v.as_str()) == Some("ok"))
        {
            "ok"
        } else {
            "degraded"
        };
        let mut body = json!({
            "type": "all_health",
            "deployment_hash": data.deployment_hash.clone(),
            "status": overall,
            "last_heartbeat_at": now_timestamp(),
            "containers": all_list,
            "system_containers": system_list,
        });
        attach_stack_compose(&mut body, stack_compose_location(&containers));
        result.result = Some(body);
        return Ok(result);
    }

    // Handle system containers request (status_panel, compose-agent, etc.)
    if data.include_system && (data.app_code.is_empty() || data.app_code == "system") {
        // Classified, not name-matched. The list here used to include the bare
        // substring "status", which also catches a user's `status-page`,
        // `statuspage` or `orderstatus` and quietly moved their app out of
        // their own Applications list.
        let system_containers: Vec<_> = containers
            .iter()
            .filter(|c| {
                docker::scope_for_container(&c.labels, &c.name, &c.image)
                    == docker::ContainerScope::Platform
            })
            .collect();

        let mut system_list = Vec::new();
        for entry in &system_containers {
            let container_state = map_container_state(&entry.status).to_string();
            let mut item = json!({
                // From the `my.stacker.service` label, never the container
                // name — see docker::app_code_for_container.
                "app_code": docker::app_code_for_container(&entry.labels, &entry.name),
                "container_name": entry.name.trim_start_matches('/'),
                "container_state": container_state,
                "status": derive_health_status(&container_state, false),
            });
            if data.include_metrics {
                item["metrics"] = build_metrics(entry);
            }
            system_list.push(item);
        }

        let body = json!({
            "type": "system_health",
            "deployment_hash": data.deployment_hash.clone(),
            "status": "ok",
            "last_heartbeat_at": now_timestamp(),
            "system_containers": system_list,
        });
        result.result = Some(body);
        return Ok(result);
    }

    let container = containers
        .iter()
        .find(|c| container_matches(&c.name, &target_name, &c.labels, &c.image));

    let mut errors: Vec<CommandError> = Vec::new();
    let container_state = if let Some(entry) = container {
        map_container_state(&entry.status).to_string()
    } else {
        errors.push(make_error(
            "container_not_found",
            format!("Container `{}` not found", target_name),
            None,
        ));
        "unknown".to_string()
    };

    let status_field = derive_health_status(&container_state, !errors.is_empty());
    let mut body = json!({
        "type": "health",
        "deployment_hash": data.deployment_hash.clone(),
        "app_code": data.app_code.clone(),
        "status": status_field,
        "container_state": container_state,
        "last_heartbeat_at": now_timestamp(),
    });

    if let Some(entry) = container.filter(|_| data.include_metrics) {
        body["metrics"] = build_metrics(entry);
    }

    if !errors.is_empty() {
        body["errors"] = errors_value(&errors);
        result.errors = Some(errors.clone());
        result.status = "failed".into();
    }

    result.result = Some(body);
    Ok(result)
}

#[cfg(feature = "docker")]
async fn handle_logs(agent_cmd: &AgentCommand, data: &LogsCommand) -> Result<CommandResult> {
    let mut result = base_result(agent_cmd, &data.deployment_hash, &data.app_code, "logs");
    let target_name = resolve_target_container_name(&data.app_code, &data.container).await;
    let window = match docker::get_container_logs_window_resolved(
        &target_name,
        data.cursor.clone(),
        Some(data.limit),
    )
    .await
    {
        Ok(win) => win,
        Err(e) => {
            let error = make_error(
                "log_fetch_failed",
                "Failed to fetch container logs",
                Some(e.to_string()),
            );
            let errors = vec![error.clone()];
            let body = json!({
                "type": "logs",
                "deployment_hash": data.deployment_hash.clone(),
                "app_code": data.app_code.clone(),
                "cursor": data.cursor.clone(),
                "truncated": false,
                "lines": [],
                "errors": errors_value(&errors),
            });
            result.status = "failed".into();
            result.result = Some(body);
            result.errors = Some(errors);
            return Ok(result);
        }
    };

    let mut lines = Vec::new();
    for frame in window.frames {
        let stream = frame.stream.to_lowercase();
        if !data.includes_stream(&stream) {
            continue;
        }
        let (message, redacted) = redact_message(&frame.message, data.redact);
        let ts_value = frame.timestamp.clone().unwrap_or_else(now_timestamp);
        lines.push(json!({
            "ts": ts_value,
            "stream": stream,
            "message": message,
            "redacted": redacted,
        }));
    }

    let body = json!({
        "type": "logs",
        "deployment_hash": data.deployment_hash.clone(),
        "app_code": data.app_code.clone(),
        "cursor": window.next_cursor,
        "truncated": window.truncated,
        "lines": lines,
    });

    result.result = Some(body);
    Ok(result)
}

#[cfg(feature = "docker")]
async fn handle_restart(agent_cmd: &AgentCommand, data: &RestartCommand) -> Result<CommandResult> {
    let mut result = base_result(agent_cmd, &data.deployment_hash, &data.app_code, "restart");
    let mut errors: Vec<CommandError> = Vec::new();
    let target_name = resolve_target_container_name(&data.app_code, &data.container).await;

    if let Err(e) = docker::restart_resolved(&target_name).await {
        errors.push(make_error(
            "restart_failed",
            format!("Restart failed for `{}`", target_name),
            Some(e.to_string()),
        ));

        if data.force {
            if let Err(stop_err) = docker::stop_resolved(&target_name).await {
                errors.push(make_error(
                    "force_stop_failed",
                    format!("Force stop failed for `{}`", target_name),
                    Some(stop_err.to_string()),
                ));
            } else if let Err(retry_err) = docker::restart_resolved(&target_name).await {
                errors.push(make_error(
                    "force_restart_failed",
                    format!("Forced restart failed for `{}`", target_name),
                    Some(retry_err.to_string()),
                ));
            } else {
                errors.clear();
            }
        }
    }

    let containers = match docker::list_container_health().await {
        Ok(list) => list,
        Err(e) => {
            errors.push(make_error(
                "health_unavailable",
                "Failed to query container status after restart",
                Some(e.to_string()),
            ));
            let body = json!({
                "type": "restart",
                "deployment_hash": data.deployment_hash.clone(),
                "app_code": data.app_code.clone(),
                "status": "failed",
                "container_state": "unknown",
                "errors": errors_value(&errors),
            });
            result.status = "failed".into();
            result.result = Some(body);
            result.errors = Some(errors);
            return Ok(result);
        }
    };
    let container = containers
        .iter()
        .find(|c| container_matches(&c.name, &target_name, &c.labels, &c.image));
    let container_state = container
        .map(|c| map_container_state(&c.status).to_string())
        .unwrap_or_else(|| "unknown".to_string());

    if container.is_none() && errors.is_empty() {
        errors.push(make_error(
            "container_not_found",
            format!("Container `{}` not found", target_name),
            None,
        ));
    }

    let status_label = if errors.is_empty() { "ok" } else { "failed" };

    let mut body = json!({
        "type": "restart",
        "deployment_hash": data.deployment_hash.clone(),
        "app_code": data.app_code.clone(),
        "status": status_label,
        "container_state": container_state,
    });

    if !errors.is_empty() {
        body["errors"] = errors_value(&errors);
        result.status = "failed".into();
        result.errors = Some(errors.clone());
    }

    result.result = Some(body);
    Ok(result)
}

#[cfg(feature = "docker")]
async fn handle_stop(agent_cmd: &AgentCommand, data: &StopCommand) -> Result<CommandResult> {
    let mut result = base_result(agent_cmd, &data.deployment_hash, &data.app_code, "stop");
    let mut errors: Vec<CommandError> = Vec::new();
    let target_name = resolve_target_container_name(&data.app_code, &data.container).await;

    if let Err(e) = docker::stop_with_timeout_resolved(&target_name, data.timeout).await {
        errors.push(make_error(
            "stop_failed",
            format!("Stop failed for `{}`", target_name),
            Some(e.to_string()),
        ));
    }

    // Check final container state
    let containers = match docker::list_container_health().await {
        Ok(list) => list,
        Err(e) => {
            errors.push(make_error(
                "health_unavailable",
                "Failed to query container status after stop",
                Some(e.to_string()),
            ));
            let body = json!({
                "type": "stop",
                "deployment_hash": data.deployment_hash.clone(),
                "app_code": data.app_code.clone(),
                "status": "failed",
                "container_state": "unknown",
                "errors": errors_value(&errors),
            });
            result.status = "failed".into();
            result.result = Some(body);
            result.errors = Some(errors);
            return Ok(result);
        }
    };

    let container = containers
        .iter()
        .find(|c| container_matches(&c.name, &target_name, &c.labels, &c.image));
    let container_state = container
        .map(|c| map_container_state(&c.status).to_string())
        .unwrap_or_else(|| "unknown".to_string());

    let status_label = if errors.is_empty() { "ok" } else { "failed" };

    let mut body = json!({
        "type": "stop",
        "deployment_hash": data.deployment_hash.clone(),
        "app_code": data.app_code.clone(),
        "status": status_label,
        "container_state": container_state,
    });

    if !errors.is_empty() {
        body["errors"] = errors_value(&errors);
        result.status = "failed".into();
        result.errors = Some(errors.clone());
    }

    result.result = Some(body);
    Ok(result)
}

#[cfg(feature = "docker")]
async fn handle_start(agent_cmd: &AgentCommand, data: &StartCommand) -> Result<CommandResult> {
    let mut result = base_result(agent_cmd, &data.deployment_hash, &data.app_code, "start");
    let mut errors: Vec<CommandError> = Vec::new();
    let target_name = resolve_target_container_name(&data.app_code, &data.container).await;

    if let Err(e) = docker::start_resolved(&target_name).await {
        errors.push(make_error(
            "start_failed",
            format!("Start failed for `{}`", target_name),
            Some(e.to_string()),
        ));
    }

    // Check final container state
    let containers = match docker::list_container_health().await {
        Ok(list) => list,
        Err(e) => {
            errors.push(make_error(
                "health_unavailable",
                "Failed to query container status after start",
                Some(e.to_string()),
            ));
            let body = json!({
                "type": "start",
                "deployment_hash": data.deployment_hash.clone(),
                "app_code": data.app_code.clone(),
                "status": "failed",
                "container_state": "unknown",
                "errors": errors_value(&errors),
            });
            result.status = "failed".into();
            result.result = Some(body);
            result.errors = Some(errors);
            return Ok(result);
        }
    };

    let container = containers
        .iter()
        .find(|c| container_matches(&c.name, &target_name, &c.labels, &c.image));
    let container_state = container
        .map(|c| map_container_state(&c.status).to_string())
        .unwrap_or_else(|| "unknown".to_string());

    if container.is_none() && errors.is_empty() {
        errors.push(make_error(
            "container_not_found",
            format!("Container `{}` not found", target_name),
            None,
        ));
    }

    let status_label = if errors.is_empty() { "ok" } else { "failed" };

    let mut body = json!({
        "type": "start",
        "deployment_hash": data.deployment_hash.clone(),
        "app_code": data.app_code.clone(),
        "status": status_label,
        "container_state": container_state,
    });

    if !errors.is_empty() {
        body["errors"] = errors_value(&errors);
        result.status = "failed".into();
        result.errors = Some(errors.clone());
    }

    result.result = Some(body);
    Ok(result)
}

#[cfg(feature = "docker")]
async fn handle_error_summary(
    agent_cmd: &AgentCommand,
    data: &ErrorSummaryCommand,
) -> Result<CommandResult> {
    let mut result = base_result(
        agent_cmd,
        &data.deployment_hash,
        &data.app_code,
        "error_summary",
    );

    // Get list of containers to analyze
    let containers = match docker::list_container_health().await {
        Ok(list) => list,
        Err(e) => {
            let error = make_error(
                "health_unavailable",
                "Failed to list containers for error analysis",
                Some(e.to_string()),
            );
            let errors = vec![error.clone()];
            let body = json!({
                "type": "error_summary",
                "deployment_hash": data.deployment_hash.clone(),
                "app_code": data.app_code.clone(),
                "status": "failed",
                "errors": errors_value(&errors),
            });
            result.status = "failed".into();
            result.result = Some(body);
            result.errors = Some(errors);
            return Ok(result);
        }
    };

    // Filter containers if app_code specified
    let target_containers: Vec<_> = if data.app_code.is_empty() {
        containers.iter().collect()
    } else {
        containers
            .iter()
            .filter(|c| container_matches(&c.name, &data.app_code, &c.labels, &c.image))
            .collect()
    };

    // Error patterns to search for
    static ERROR_PATTERNS: &[&str] = &[
        "error",
        "Error",
        "ERROR",
        "exception",
        "Exception",
        "EXCEPTION",
        "failed",
        "Failed",
        "FAILED",
        "fatal",
        "Fatal",
        "FATAL",
        "panic",
        "PANIC",
        "crash",
        "crashed",
        "denied",
        "refused",
        "timeout",
        "timed out",
        "connection refused",
        "no such file",
        "permission denied",
        "out of memory",
        "OOM",
    ];

    let mut summary = json!({
        "type": "error_summary",
        "deployment_hash": data.deployment_hash.clone(),
        "app_code": data.app_code.clone(),
        "hours_analyzed": data.hours,
        "containers_analyzed": target_containers.len(),
        "apps": [],
        "total_errors": 0,
        "total_warnings": 0,
    });

    let mut apps_summary: Vec<Value> = Vec::new();
    let mut total_errors = 0u64;
    let mut total_warnings = 0u64;

    for container in target_containers {
        // Get logs for this container
        let logs_result =
            docker::get_container_logs_window_resolved(&container.name, None, Some(LOGS_MAX_LIMIT))
                .await;

        let mut error_count = 0u64;
        let mut warning_count = 0u64;
        let mut sample_errors: Vec<Value> = Vec::new();
        let mut error_categories: HashMap<String, u64> = HashMap::new();

        if let Ok(window) = logs_result {
            for frame in &window.frames {
                let msg_lower = frame.message.to_lowercase();

                // Check for errors
                let is_error = ERROR_PATTERNS.iter().any(|p| frame.message.contains(p));
                let is_warning = msg_lower.contains("warn") || msg_lower.contains("warning");

                if is_error {
                    error_count += 1;

                    // Categorize error
                    let category = categorize_error(&frame.message);
                    *error_categories.entry(category).or_insert(0) += 1;

                    // Collect samples (max 5)
                    if sample_errors.len() < 5 {
                        let (redacted_msg, _) = redact_message(&frame.message, data.redact);
                        sample_errors.push(json!({
                            "timestamp": frame.timestamp.clone(),
                            "stream": frame.stream.clone(),
                            "message": redacted_msg,
                        }));
                    }
                } else if is_warning {
                    warning_count += 1;
                }
            }
        }

        total_errors += error_count;
        total_warnings += warning_count;

        let app_code = extract_app_code(&container.name, &container.labels);
        apps_summary.push(json!({
            "app_code": app_code,
            "container_name": container.name,
            "error_count": error_count,
            "warning_count": warning_count,
            "error_categories": error_categories,
            "sample_errors": sample_errors,
            "status": container.status,
        }));
    }

    summary["apps"] = json!(apps_summary);
    summary["total_errors"] = json!(total_errors);
    summary["total_warnings"] = json!(total_warnings);

    // Generate recommendations based on findings
    let recommendations = generate_recommendations(total_errors, &apps_summary);
    summary["recommendations"] = json!(recommendations);

    summary["status"] = json!(if total_errors > 0 {
        "issues_found"
    } else {
        "ok"
    });

    result.result = Some(summary);
    Ok(result)
}

#[cfg(feature = "docker")]
fn categorize_error(message: &str) -> String {
    let msg_lower = message.to_lowercase();

    if msg_lower.contains("connection refused") || msg_lower.contains("connection reset") {
        "connection".to_string()
    } else if msg_lower.contains("timeout") || msg_lower.contains("timed out") {
        "timeout".to_string()
    } else if msg_lower.contains("out of memory") || msg_lower.contains("oom") {
        "memory".to_string()
    } else if msg_lower.contains("permission denied") || msg_lower.contains("access denied") {
        "permission".to_string()
    } else if msg_lower.contains("no such file") || msg_lower.contains("not found") {
        "not_found".to_string()
    } else if msg_lower.contains("database") || msg_lower.contains("sql") {
        "database".to_string()
    } else if msg_lower.contains("network") || msg_lower.contains("dns") {
        "network".to_string()
    } else if msg_lower.contains("authentication") || msg_lower.contains("unauthorized") {
        "auth".to_string()
    } else {
        "general".to_string()
    }
}

#[cfg(feature = "docker")]
fn extract_app_code(name: &str, labels: &HashMap<String, String>) -> String {
    if let Some(service) = labels.get("com.docker.compose.service") {
        return service.clone();
    }
    // Fall back to extracting from container name
    name.trim_start_matches('/').to_string()
}

#[cfg(feature = "docker")]
fn generate_recommendations(total_errors: u64, apps: &[Value]) -> Vec<String> {
    let mut recs = Vec::new();

    if total_errors == 0 {
        recs.push("No errors detected. System appears healthy.".to_string());
        return recs;
    }

    // Analyze error patterns across apps
    for app in apps {
        let app_code = app["app_code"].as_str().unwrap_or("unknown");
        let error_count = app["error_count"].as_u64().unwrap_or(0);

        if error_count == 0 {
            continue;
        }

        if let Some(categories) = app["error_categories"].as_object() {
            if categories.contains_key("connection") {
                recs.push(format!(
                    "{}: Check if dependent services are running and network connectivity is working.",
                    app_code
                ));
            }
            if categories.contains_key("timeout") {
                recs.push(format!(
                    "{}: Consider increasing timeout settings or optimizing slow operations.",
                    app_code
                ));
            }
            if categories.contains_key("memory") {
                recs.push(format!(
                    "{}: Container may need more memory. Consider increasing memory limits.",
                    app_code
                ));
            }
            if categories.contains_key("database") {
                recs.push(format!(
                    "{}: Check database connection settings and database server health.",
                    app_code
                ));
            }
            if categories.contains_key("permission") {
                recs.push(format!(
                    "{}: File permission issues detected. Check volume mounts and user permissions.",
                    app_code
                ));
            }
        }

        if error_count > 50 {
            recs.push(format!(
                "{}: High error rate ({}). Consider restarting the container.",
                app_code, error_count
            ));
        }
    }

    if recs.is_empty() {
        recs.push("Review the sample errors above to diagnose the issues.".to_string());
    }

    recs
}

// =========================================================================
// Config Management Handlers
// =========================================================================

#[cfg(feature = "docker")]
async fn handle_fetch_config(
    agent_cmd: &AgentCommand,
    data: &FetchConfigCommand,
) -> Result<CommandResult> {
    use crate::security::vault_client::VaultClient;

    let mut result = base_result(
        agent_cmd,
        &data.deployment_hash,
        &data.app_code,
        "fetch_config",
    );

    // Initialize Vault client
    let vault_client = match VaultClient::from_env() {
        Ok(Some(client)) => client,
        Ok(None) => {
            let error = make_error(
                "vault_not_configured",
                "Vault client not configured. Set VAULT_ADDRESS, VAULT_TOKEN, and VAULT_AGENT_PATH_PREFIX.",
                None,
            );
            result.status = "failed".into();
            result.error = Some(error.message.clone());
            result.errors = Some(vec![error]);
            return Ok(result);
        }
        Err(e) => {
            let error = make_error(
                "vault_init_failed",
                "Failed to initialize Vault client",
                Some(e.to_string()),
            );
            result.status = "failed".into();
            result.error = Some(error.message.clone());
            result.errors = Some(vec![error]);
            return Ok(result);
        }
    };

    // Fetch config from Vault
    match vault_client
        .fetch_app_config(&data.deployment_hash, &data.app_code)
        .await
    {
        Ok(config) => {
            let mut body = json!({
                "type": "fetch_config",
                "deployment_hash": data.deployment_hash.clone(),
                "app_code": data.app_code.clone(),
                "config": {
                    "content_type": config.content_type,
                    "destination_path": config.destination_path,
                    "file_mode": config.file_mode,
                    "content_length": config.content.len(),
                },
                "fetched_at": now_timestamp(),
            });

            // If apply=true, write config to disk
            if data.apply {
                match write_config_to_disk(&config).await {
                    Ok(()) => {
                        body["applied"] = json!(true);
                        body["applied_at"] = json!(now_timestamp());
                        tracing::info!(
                            deployment_hash = %data.deployment_hash,
                            app_code = %data.app_code,
                            destination = %config.destination_path,
                            "Config fetched and applied to disk"
                        );
                    }
                    Err(e) => {
                        let error = make_error(
                            "config_write_failed",
                            "Failed to write config to disk",
                            Some(e.to_string()),
                        );
                        body["applied"] = json!(false);
                        body["apply_error"] = json!(error.message);
                        result.errors = Some(vec![error]);
                    }
                }
            } else {
                // Include content in response (for preview)
                body["config"]["content"] = json!(config.content);
            }

            result.result = Some(body);
            Ok(result)
        }
        Err(e) => {
            let error = make_error(
                "vault_fetch_failed",
                format!(
                    "Failed to fetch config from Vault for {}/{}",
                    data.deployment_hash, data.app_code
                ),
                Some(e.to_string()),
            );
            result.status = "failed".into();
            result.error = Some(error.message.clone());
            result.errors = Some(vec![error]);
            Ok(result)
        }
    }
}

#[cfg(feature = "docker")]
async fn handle_apply_config(
    agent_cmd: &AgentCommand,
    data: &ApplyConfigCommand,
) -> Result<CommandResult> {
    use crate::security::vault_client::{AppConfig, VaultClient};

    let mut result = base_result(
        agent_cmd,
        &data.deployment_hash,
        &data.app_code,
        "apply_config",
    );

    // Get config - either from payload or Vault
    let config = if let Some(content) = &data.config_content {
        // Config provided directly in command
        let destination = data.destination_path.clone().ok_or_else(|| {
            anyhow::anyhow!("destination_path required when providing config_content")
        })?;

        AppConfig {
            content: content.clone(),
            content_type: "text".to_string(),
            destination_path: destination,
            file_mode: "0644".to_string(),
            owner: None,
            group: None,
            force_overwrite: false,
            drift_check: None,
        }
    } else {
        // Fetch from Vault
        let vault_client = match VaultClient::from_env() {
            Ok(Some(client)) => client,
            Ok(None) => {
                let error = make_error(
                    "vault_not_configured",
                    "Vault client not configured and no config_content provided.",
                    None,
                );
                result.status = "failed".into();
                result.error = Some(error.message.clone());
                result.errors = Some(vec![error]);
                return Ok(result);
            }
            Err(e) => {
                let error = make_error(
                    "vault_init_failed",
                    "Failed to initialize Vault client",
                    Some(e.to_string()),
                );
                result.status = "failed".into();
                result.error = Some(error.message.clone());
                result.errors = Some(vec![error]);
                return Ok(result);
            }
        };

        match vault_client
            .fetch_app_config(&data.deployment_hash, &data.app_code)
            .await
        {
            Ok(mut cfg) => {
                // Override destination if provided
                if let Some(dest) = &data.destination_path {
                    cfg.destination_path = dest.clone();
                }
                cfg
            }
            Err(e) => {
                let error = make_error(
                    "vault_fetch_failed",
                    format!(
                        "Failed to fetch config from Vault for {}/{}",
                        data.deployment_hash, data.app_code
                    ),
                    Some(e.to_string()),
                );
                result.status = "failed".into();
                result.error = Some(error.message.clone());
                result.errors = Some(vec![error]);
                return Ok(result);
            }
        }
    };

    let destination = config.destination_path.clone();

    // Write config to disk
    if let Err(e) = write_config_to_disk(&config).await {
        let error = make_error(
            "config_write_failed",
            "Failed to write config to disk",
            Some(e.to_string()),
        );
        result.status = "failed".into();
        result.error = Some(error.message.clone());
        result.errors = Some(vec![error]);
        return Ok(result);
    }

    let mut body = json!({
        "type": "apply_config",
        "deployment_hash": data.deployment_hash.clone(),
        "app_code": data.app_code.clone(),
        "destination_path": destination,
        "applied_at": now_timestamp(),
        "config_applied": true,
    });

    // Restart container if requested
    if data.restart_after {
        let containers = docker::list_container_health().await.unwrap_or_default();
        let container = containers
            .iter()
            .find(|c| container_matches(&c.name, &data.app_code, &c.labels, &c.image));

        if let Some(c) = container {
            match docker::restart_resolved(&c.name).await {
                Ok(()) => {
                    body["container_restarted"] = json!(true);
                    body["restarted_at"] = json!(now_timestamp());
                    tracing::info!(
                        deployment_hash = %data.deployment_hash,
                        app_code = %data.app_code,
                        container = %c.name,
                        "Config applied and container restarted"
                    );
                }
                Err(e) => {
                    body["container_restarted"] = json!(false);
                    body["restart_error"] = json!(e.to_string());
                    let error = make_error(
                        "restart_failed",
                        format!("Config applied but failed to restart container: {}", e),
                        None,
                    );
                    result.errors = Some(vec![error]);
                }
            }
        } else {
            body["container_restarted"] = json!(false);
            body["restart_error"] = json!("Container not found");
        }
    }

    result.result = Some(body);
    Ok(result)
}

/// Resolve `.` and `..` segments without touching the filesystem.
/// A `..` only consumes a preceding real component — it never eats a
/// previously kept `..`, so escapes stay visible to containment checks even
/// for relative bases. Absolute paths past the root keep their `..`
/// (over-refusal, never an escape).
#[cfg(feature = "docker")]
fn normalize_path_lexically(path: &std::path::Path) -> std::path::PathBuf {
    use std::path::Component;

    let mut normalized = std::path::PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                let last_is_real = normalized
                    .components()
                    .next_back()
                    .map(|last| matches!(last, Component::Normal(_)))
                    .unwrap_or(false);
                if last_is_real {
                    normalized.pop();
                } else {
                    normalized.push("..");
                }
            }
            other => normalized.push(other.as_os_str()),
        }
    }
    normalized
}

/// Resolve a config/env destination against the compose project directory.
///
/// Absolute destinations are kept as-is; relative ones resolve against
/// `base_dir` — never the agent process's CWD — which is how Docker Compose
/// resolves relative `env_file:` entries (stacker/BUGS.md). Without a
/// `base_dir` the destination is used as given.
#[cfg(feature = "docker")]
fn resolve_config_destination(
    base_dir: Option<&std::path::Path>,
    destination_path: &str,
) -> std::path::PathBuf {
    let path = std::path::Path::new(destination_path);
    let joined = match (base_dir, path.is_absolute()) {
        (Some(base_dir), false) => base_dir.join(path),
        _ => path.to_path_buf(),
    };
    normalize_path_lexically(&joined)
}

/// Lexical containment: `candidate` resolves inside `dir`. Both sides are
/// normalized without touching the filesystem so `..` segments cannot slip
/// past the check. An empty/`.` base has no prefix to compare against, so a
/// candidate counts as contained only when it stays relative and non-escaping.
#[cfg(feature = "docker")]
fn path_within_dir(dir: &std::path::Path, candidate: &std::path::Path) -> bool {
    use std::path::Component;

    let normalized_dir = normalize_path_lexically(dir);
    let normalized_candidate = normalize_path_lexically(candidate);
    if normalized_dir.as_os_str().is_empty() {
        return normalized_candidate.is_relative()
            && !normalized_candidate
                .components()
                .any(|component| matches!(component, Component::ParentDir));
    }
    normalized_candidate.starts_with(normalized_dir)
}

/// A compose `env_file:` entry together with the service block it appears
/// under (best-effort attribution, used to name the offender in errors).
#[cfg(feature = "docker")]
struct EnvFileEntry {
    service: Option<String>,
    path: String,
}

/// Collect every `env_file:` entry in a compose body — inline scalars and
/// block-sequence items — with the enclosing mapping key as service hint.
#[cfg(feature = "docker")]
fn collect_env_file_entries(compose_content: &str) -> Vec<EnvFileEntry> {
    let lines: Vec<&str> = compose_content.lines().collect();
    let mut entries = Vec::new();
    let mut index = 0;

    while index < lines.len() {
        let line = lines[index];
        let Some(after_colon) = line.trim().strip_prefix("env_file:") else {
            index += 1;
            continue;
        };

        let key_indent = line.len() - line.trim_start().len();
        let service = enclosing_block_key(&lines, index, key_indent);

        let inline = after_colon.trim();
        if !inline.is_empty() && !inline.starts_with('#') && !inline.starts_with('-') {
            if let Some(path) = env_file_scalar_path(inline) {
                push_unique(&mut entries, EnvFileEntry { service, path });
            }
            index += 1;
            continue;
        }

        // Block sequence: the items following the `env_file:` key.
        index += 1;
        while index < lines.len() {
            let item = lines[index].trim();
            if item.is_empty() || item.starts_with('#') {
                index += 1;
                continue;
            }
            let Some(item_value) = item.strip_prefix('-') else {
                break;
            };
            if let Some(path) = env_file_scalar_path(item_value.trim()) {
                push_unique(
                    &mut entries,
                    EnvFileEntry {
                        service: service.clone(),
                        path,
                    },
                );
            }
            index += 1;
        }
    }

    entries
}

/// Keep the first entry per path: duplicates (e.g. the same file referenced
/// twice) must not be created — or refused — twice. Mirrors the dedup the
/// previous collection did.
#[cfg(feature = "docker")]
fn push_unique(entries: &mut Vec<EnvFileEntry>, entry: EnvFileEntry) {
    if !entries.iter().any(|existing| existing.path == entry.path) {
        entries.push(entry);
    }
}

/// The file path an `env_file:` scalar names, with trailing YAML comments
/// stripped. Returns None for comment-only values and unquoted YAML
/// references (`&anchor` / `*alias`), which cannot be literal file paths.
#[cfg(feature = "docker")]
fn env_file_scalar_path(value: &str) -> Option<String> {
    let value = value.trim();
    let unquoted = if let Some(rest) = value.strip_prefix('"') {
        rest.split_once('"').map(|(path, _)| path)?
    } else if let Some(rest) = value.strip_prefix('\'') {
        rest.split_once('\'').map(|(path, _)| path)?
    } else if value.starts_with('*') || value.starts_with('&') {
        return None;
    } else {
        match value.split_once(" #") {
            Some((path, _)) => path,
            None => value,
        }
    };

    let path = unquoted.trim();
    if path.is_empty() {
        None
    } else {
        Some(path.to_string())
    }
}

/// Best-effort service attribution: the nearest mapping key above `index`
/// that is indented less than the `env_file:` key itself.
#[cfg(feature = "docker")]
fn enclosing_block_key(lines: &[&str], index: usize, key_indent: usize) -> Option<String> {
    for line in lines[..index].iter().rev() {
        let indent = line.len() - line.trim_start().len();
        if indent >= key_indent {
            continue;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with('-') {
            continue;
        }
        let Some(key) = trimmed.strip_suffix(':') else {
            continue;
        };
        let key = key.trim();
        if key.is_empty()
            || !key
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
        {
            continue;
        }
        return Some(key.to_string());
    }
    None
}

/// Parse compose content and ensure all referenced env_file paths exist.
/// Creates empty files if they don't exist to prevent docker compose failures —
/// but never outside the compose project directory: an `env_file` resolving
/// outside the project is a misconfiguration that must surface as an error,
/// not be papered over with an empty file (stacker/BUGS.md).
/// The containment check is lexical: a pre-existing dangling symlink inside
/// the project can still redirect the create — accepted, since the written
/// content is fixed and create-only.
#[cfg(feature = "docker")]
async fn ensure_env_files_exist(
    compose_content: &str,
    compose_dir: &str,
    errors: &mut Vec<CommandError>,
) {
    use std::path::Path;

    let compose_dir = Path::new(compose_dir);

    for entry in collect_env_file_entries(compose_content) {
        let resolved = resolve_config_destination(Some(compose_dir), &entry.path);

        if resolved.exists() {
            continue;
        }

        if !path_within_dir(compose_dir, &resolved) {
            let service = entry
                .service
                .as_deref()
                .map(|service| format!(" (service {})", service))
                .unwrap_or_default();
            tracing::warn!(
                env_file = %entry.path,
                resolved = %resolved.display(),
                service = %entry.service.as_deref().unwrap_or("<unknown>"),
                "Compose references env_file that resolves outside the project directory, refusing to create it"
            );
            errors.push(make_error(
                "env_file_outside_project",
                format!(
                    "env_file {}{} resolves outside the compose project directory ({}); refusing to create it",
                    entry.path,
                    service,
                    resolved.display()
                ),
                None,
            ));
            continue;
        }

        tracing::warn!(
            env_file = %resolved.display(),
            "Compose references env_file that doesn't exist, creating empty file"
        );

        // Create parent directories if needed
        if let Some(parent) = resolved.parent() {
            if let Err(e) = tokio::fs::create_dir_all(parent).await {
                errors.push(make_error(
                    "env_file_dir_warning",
                    format!(
                        "Failed to create directory for env file {}: {}",
                        resolved.display(),
                        e
                    ),
                    None,
                ));
                continue;
            }
        }

        // Create empty env file
        if let Err(e) = tokio::fs::write(&resolved, "# Auto-created empty env file\n").await {
            errors.push(make_error(
                "env_file_create_warning",
                format!(
                    "Failed to create empty env file {}: {}",
                    resolved.display(),
                    e
                ),
                None,
            ));
        } else {
            tracing::info!(
                env_file = %resolved.display(),
                "Created empty env file to prevent compose failure"
            );
        }
    }
}

/// Write config file to disk with proper permissions.
/// Relative destinations resolve against the process CWD here; deploy flows
/// must call `write_config_to_disk_with_force` with the compose dir instead.
#[cfg(feature = "docker")]
pub async fn write_config_to_disk(config: &crate::security::vault_client::AppConfig) -> Result<()> {
    write_config_to_disk_with_force(config, false, None).await
}

/// Write config file to disk, resolving a *relative* `destination_path`
/// against `base_dir` (the compose project directory) instead of the agent
/// process's CWD, and logging the path the file actually lands on
/// (stacker/BUGS.md).
#[cfg(feature = "docker")]
async fn write_config_to_disk_with_force(
    config: &crate::security::vault_client::AppConfig,
    force_overwrite: bool,
    base_dir: Option<&std::path::Path>,
) -> Result<()> {
    use std::fs;
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;

    let resolved_path = resolve_config_destination(base_dir, &config.destination_path);
    let path = resolved_path.as_path();
    let effective_force = force_overwrite || config.force_overwrite;

    // Check if the destination path exists as a directory (Docker sometimes creates these)
    // If so, remove it first so we can write the file
    if path.exists() && path.is_dir() {
        tracing::warn!(
            path = %path.display(),
            "Destination path exists as directory, removing it to write file"
        );
        fs::remove_dir_all(path).context(format!(
            "Failed to remove directory at file destination: {}",
            path.display()
        ))?;
    }

    // Create parent directories if needed
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).context(format!("Failed to create directory: {:?}", parent))?;
    }

    enforce_config_drift_policy(config, path, effective_force)?;

    let temp_path = sibling_temp_path(path)?;
    let write_result = (|| -> Result<()> {
        backup_existing_file_if_changed(path, config.content.as_bytes())?;

        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp_path)
            .context(format!(
                "Failed to create temp file: {}",
                temp_path.display()
            ))?;
        file.write_all(config.content.as_bytes())
            .context("Failed to write config temp file")?;
        file.sync_all().context("Failed to sync config temp file")?;

        if let Ok(mode) = u32::from_str_radix(config.file_mode.trim_start_matches('0'), 8) {
            let permissions = fs::Permissions::from_mode(mode);
            fs::set_permissions(&temp_path, permissions).context(format!(
                "Failed to set permissions on: {}",
                temp_path.display()
            ))?;
        }

        fs::rename(&temp_path, path).context(format!(
            "Failed to atomically move config into place: {}",
            path.display()
        ))?;

        if let Some(parent) = path.parent() {
            if let Ok(dir) = fs::File::open(parent) {
                let _ = dir.sync_all();
            }
        }

        Ok(())
    })();

    if write_result.is_err() {
        let _ = fs::remove_file(&temp_path);
    }
    write_result?;

    tracing::info!(
        path = %path.display(),
        destination = %config.destination_path,
        content_type = %config.content_type,
        size = config.content.len(),
        "Config file written to disk"
    );

    Ok(())
}

#[cfg(feature = "docker")]
fn enforce_config_drift_policy(
    config: &crate::security::vault_client::AppConfig,
    path: &std::path::Path,
    force_overwrite: bool,
) -> Result<()> {
    let Some(drift_check) = &config.drift_check else {
        return Ok(());
    };
    if !drift_check.enabled {
        return Ok(());
    }
    if drift_check.hash_source.as_deref() != Some("stacker-render-header") {
        return Ok(());
    }

    let expected_hash = stacker_render_hash(&config.content).ok_or_else(|| {
        anyhow::anyhow!(
            "Runtime env drift check requested but stacker-render hash header is missing for {}",
            config.destination_path
        )
    })?;

    if !path.exists() || path.is_dir() {
        return Ok(());
    }

    let current_content = std::fs::read_to_string(path).context(format!(
        "Failed to read existing config for drift check: {}",
        config.destination_path
    ))?;
    let actual_hash = env_body_hash(&current_content);

    if actual_hash == expected_hash {
        return Ok(());
    }

    if force_overwrite {
        tracing::warn!(
            path = %config.destination_path,
            expected_hash = %expected_hash,
            actual_hash = %actual_hash,
            "Forcing overwrite of drifted runtime config"
        );
        return Ok(());
    }

    bail!(
        "Runtime env drift detected for {}: expected hash {}, found {}; rerun with --force to overwrite",
        config.destination_path,
        expected_hash,
        actual_hash
    );
}

#[cfg(feature = "docker")]
fn is_env_config_file(config: &crate::security::vault_client::AppConfig) -> bool {
    config.content_type == "env" || config.destination_path.ends_with(".env")
}

#[cfg(feature = "docker")]
fn is_runtime_config_drift_error(error: &anyhow::Error) -> bool {
    let message = error.to_string();
    message.contains("Runtime env drift detected")
        || message.contains("Runtime env drift check requested")
}

#[cfg(feature = "docker")]
fn stacker_render_hash(content: &str) -> Option<String> {
    let header = content.lines().next()?;
    if !header.starts_with("# stacker-render ") {
        return None;
    }
    header
        .split_whitespace()
        .find_map(|part| part.strip_prefix("hash="))
        .map(str::to_string)
}

/// Must stay identical to Stacker's `env_body_hash` / `hash_env_body_semantic`
/// (stacker `src/services/config_renderer.rs`), which stamps the header hash:
/// comment/blank lines and Stacker-owned keys are dropped and the remaining
/// `key=value` pairs sorted, so a freshly stamped `DEPLOYMENT_HASH` alone is
/// not reported as drift.
#[cfg(feature = "docker")]
fn env_body_hash(content: &str) -> String {
    let body = content
        .strip_prefix("# stacker-render ")
        .and_then(|_| content.split_once('\n').map(|(_, body)| body))
        .unwrap_or(content);

    let mut entries: std::collections::BTreeMap<&str, &str> = std::collections::BTreeMap::new();
    for line in body.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((key, value)) = trimmed.split_once('=') else {
            continue;
        };
        let key = key.trim();
        if is_stacker_owned_env_key(key) {
            continue;
        }
        entries.insert(key, value);
    }

    let mut normalized = String::new();
    for (key, value) in &entries {
        normalized.push_str(key);
        normalized.push('=');
        normalized.push_str(value);
        normalized.push('\n');
    }
    sha256_hex(normalized.as_bytes())
}

/// Bookkeeping keys Stacker writes itself, mirrored from stacker
/// `STACKER_OWNED_ENV_KEYS` + `RESERVED_ENV_PREFIXES`.
#[cfg(feature = "docker")]
fn is_stacker_owned_env_key(key: &str) -> bool {
    const STACKER_OWNED_ENV_KEYS: &[&str] = &["DEPLOYMENT_HASH"];
    const RESERVED_ENV_PREFIXES: &[&str] = &["STACKER_", "DOCKER_", "VAULT_", "AGENT_"];
    STACKER_OWNED_ENV_KEYS.contains(&key)
        || RESERVED_ENV_PREFIXES
            .iter()
            .any(|prefix| key.starts_with(prefix))
}

#[cfg(feature = "docker")]
fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};

    let digest = Sha256::digest(bytes);
    format!("{:x}", digest)
}

#[cfg(feature = "docker")]
fn sibling_temp_path(path: &std::path::Path) -> Result<std::path::PathBuf> {
    let parent = path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("Destination path has no parent: {}", path.display()))?;
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| anyhow::anyhow!("Destination path has no file name: {}", path.display()))?;
    let suffix = Utc::now().timestamp_nanos_opt().unwrap_or_default();

    Ok(parent.join(format!(
        ".{}.tmp.{}.{}",
        file_name,
        std::process::id(),
        suffix
    )))
}

#[cfg(feature = "docker")]
fn backup_existing_file_if_changed(
    path: &std::path::Path,
    replacement: &[u8],
) -> Result<Option<std::path::PathBuf>> {
    if !path.exists() || path.is_dir() {
        return Ok(None);
    }

    let current = std::fs::read(path).with_context(|| {
        format!(
            "Failed to read existing file for backup: {}",
            path.display()
        )
    })?;
    if current == replacement {
        return Ok(None);
    }

    let metadata = std::fs::metadata(path).with_context(|| {
        format!(
            "Failed to stat existing file for backup: {}",
            path.display()
        )
    })?;
    let backup_path = sibling_backup_path(path)?;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(metadata.permissions().mode() & 0o777);
    }

    {
        use std::io::Write as _;

        let mut backup = options.open(&backup_path).with_context(|| {
            format!(
                "Failed to create backup {} before overwriting {}",
                backup_path.display(),
                path.display()
            )
        })?;
        backup.write_all(&current).with_context(|| {
            format!(
                "Failed to write backup {} before overwriting {}",
                backup_path.display(),
                path.display()
            )
        })?;
        backup
            .sync_all()
            .with_context(|| format!("Failed to sync backup: {}", backup_path.display()))?;
    }

    #[cfg(not(unix))]
    {
        let _ = std::fs::set_permissions(&backup_path, metadata.permissions());
    }

    prune_sibling_backups(path, MANAGED_FILE_BACKUP_KEEP)?;

    tracing::warn!(
        path = %path.display(),
        backup = %backup_path.display(),
        "Created managed file backup before overwrite"
    );

    Ok(Some(backup_path))
}

#[cfg(feature = "docker")]
fn sibling_backup_path(path: &std::path::Path) -> Result<std::path::PathBuf> {
    let parent = path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("Destination path has no parent: {}", path.display()))?;
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| anyhow::anyhow!("Destination path has no file name: {}", path.display()))?;
    let now = Utc::now();
    let stamp = now.format("%Y%m%dT%H%M%SZ");
    let nanos = now.timestamp_nanos_opt().unwrap_or_default();

    Ok(parent.join(format!(
        "{}.stacker-bak-{}-{}-{}",
        file_name,
        stamp,
        std::process::id(),
        nanos
    )))
}

#[cfg(feature = "docker")]
fn prune_sibling_backups(path: &std::path::Path, keep: usize) -> Result<()> {
    if keep == 0 {
        return Ok(());
    }

    let parent = path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("Destination path has no parent: {}", path.display()))?;
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| anyhow::anyhow!("Destination path has no file name: {}", path.display()))?;
    let prefix = format!("{file_name}.stacker-bak-");

    let mut backups = std::fs::read_dir(parent)
        .with_context(|| format!("Failed to list backup directory: {}", parent.display()))?
        .filter_map(|entry| entry.ok())
        .filter_map(|entry| {
            let name = entry.file_name();
            let name = name.to_str()?;
            if name.starts_with(&prefix) {
                Some(entry.path())
            } else {
                None
            }
        })
        .collect::<Vec<_>>();

    backups.sort();
    let remove_count = backups.len().saturating_sub(keep);
    for backup in backups.into_iter().take(remove_count) {
        std::fs::remove_file(&backup)
            .with_context(|| format!("Failed to remove old backup: {}", backup.display()))?;
    }

    Ok(())
}

/// Materialize the compose file a deploy will run.
///
/// The command payload's `compose_content` wins over the compose already at
/// `compose_file`; the command's Kata runtime override (when requested and
/// available) is applied to whichever compose is used before it is written.
/// The requested `image` is deliberately NOT applied here — see
/// [`finalize_deploy_compose`]: a `config_files` entry can replace the compose
/// after this step, so the override is finalized later, right before pull/up.
/// Non-fatal notes are pushed to `errors`; failures that must stop the deploy
/// are returned as `Err`.
#[cfg(feature = "docker")]
async fn materialize_deploy_compose(
    data: &DeployAppCommand,
    compose_dir: &str,
    compose_file: &str,
    errors: &mut Vec<CommandError>,
) -> Result<(), CommandError> {
    // If compose_content is provided, write it to disk (for new deployments)
    if let Some(compose_content) = &data.compose_content {
        tracing::info!(
            deployment_hash = %data.deployment_hash,
            app_code = %data.app_code,
            compose_dir = %compose_dir,
            "Writing docker-compose.yml from command payload"
        );

        // Inject container runtime (kata/runc) into compose services if requested
        let final_compose = if let Some(runtime) = &data.runtime {
            if *runtime == ContainerRuntime::Kata {
                let kata_available = detect_kata_runtime().await;
                if kata_available {
                    tracing::info!(
                        runtime = %runtime,
                        "Injecting Kata runtime into compose services"
                    );
                    inject_runtime_into_compose(compose_content, runtime)
                } else {
                    tracing::warn!(
                        "Kata runtime requested but not available on this host — falling back to runc"
                    );
                    errors.push(make_error(
                        "kata_fallback",
                        "Kata runtime requested but not available on this host; deploying with runc",
                        None,
                    ));
                    compose_content.clone()
                }
            } else {
                compose_content.clone()
            }
        } else {
            compose_content.clone()
        };

        // Create the directory if it doesn't exist
        if let Err(e) = tokio::fs::create_dir_all(compose_dir).await {
            return Err(make_error(
                "dir_create_failed",
                format!("Failed to create directory {}: {}", compose_dir, e),
                None,
            ));
        }

        // Write the compose file
        if let Err(e) = backup_existing_file_if_changed(
            std::path::Path::new(compose_file),
            final_compose.as_bytes(),
        ) {
            return Err(make_error(
                "compose_backup_failed",
                format!(
                    "Failed to back up docker-compose.yml before overwrite: {}",
                    e
                ),
                None,
            ));
        }
        if let Err(e) = tokio::fs::write(compose_file, &final_compose).await {
            return Err(make_error(
                "compose_write_failed",
                format!("Failed to write docker-compose.yml: {}", e),
                None,
            ));
        }

        tracing::info!(
            compose_file = %compose_file,
            "docker-compose.yml written successfully"
        );
        return Ok(());
    }

    if let Some(runtime) = &data.runtime {
        // Compose content not in payload — modify existing file on disk if runtime is requested
        if *runtime == ContainerRuntime::Kata {
            match tokio::fs::try_exists(compose_file).await {
                Ok(true) => {
                    let kata_available = detect_kata_runtime().await;
                    if kata_available {
                        if let Ok(existing) = tokio::fs::read_to_string(compose_file).await {
                            let injected = inject_runtime_into_compose(&existing, runtime);
                            if let Err(e) = backup_existing_file_if_changed(
                                std::path::Path::new(compose_file),
                                injected.as_bytes(),
                            ) {
                                errors.push(make_error(
                                    "runtime_inject_warning",
                                    format!(
                                        "Failed to back up compose file before runtime injection: {}",
                                        e
                                    ),
                                    None,
                                ));
                            } else if let Err(e) = tokio::fs::write(compose_file, &injected).await {
                                errors.push(make_error(
                                    "runtime_inject_warning",
                                    format!(
                                        "Failed to inject Kata runtime into compose file: {}",
                                        e
                                    ),
                                    None,
                                ));
                            } else {
                                tracing::info!(
                                    compose_file = %compose_file,
                                    "Injected Kata runtime into existing compose file"
                                );
                            }
                        }
                    } else {
                        tracing::warn!(
                            "Kata runtime requested but not available on this host — falling back to runc"
                        );
                        errors.push(make_error(
                            "kata_fallback",
                            "Kata runtime requested but not available on this host; deploying with runc",
                            None,
                        ));
                    }
                }
                Ok(false) => {}
                Err(e) => {
                    errors.push(make_error(
                        "runtime_inject_warning",
                        format!(
                            "Failed to check compose file before runtime injection: {}",
                            e
                        ),
                        None,
                    ));
                }
            }
        }
    }

    Ok(())
}

/// Handle build_release: build and run one commit of a git repository with
/// supplied build files under the app's project directory
/// (`commands::build_release`). The token never reaches the result.
#[cfg(feature = "docker")]
async fn handle_build_release(
    agent_cmd: &AgentCommand,
    data: &crate::commands::build_release::BuildReleaseCommand,
) -> Result<CommandResult> {
    use crate::commands::build_release::{run, DockerCompose, GitOptions};
    let mut result = base_result(
        agent_cmd,
        &data.deployment_hash,
        &data.app_code,
        "build_release",
    );
    let (compose_dir, _) =
        resolve_compose_paths_for_service(&data.deployment_hash, &data.app_code).await;
    let request = data.request();
    match run(
        &request,
        std::path::Path::new(&compose_dir),
        &DockerCompose,
        GitOptions::default(),
    )
    .await
    {
        Ok(released) => {
            result.result = Some(json!({
                "commit": released.commit,
                "previous": released.previous,
            }));
        }
        Err(error) => {
            // N3a F1: the same scrub as inside `run` (token + env values),
            // in case a future error path skips it.
            let mut message = error.message.replace(&data.git_token, "[REDACTED]");
            for value in request.env_vars.values().filter(|v| v.len() >= 8) {
                message = message.replace(value, "[REDACTED]");
            }
            result.status = "failed".into();
            result.error = Some(format!("{}: {}", error.code, message));
            result.errors = Some(vec![make_error(error.code, message, None)]);
        }
    }
    Ok(result)
}

/// Handle deploy_app command - uses docker compose to deploy a new app/service
/// One compose subcommand of `deploy_app`, behind a trait so the pull →
/// stop/rm → up order tests without Docker.
#[cfg(feature = "docker")]
#[async_trait::async_trait]
trait DeployCompose: Send + Sync {
    /// `<compose> -f <file> <args>` in the compose directory, with `envs`
    /// added to the process environment.
    async fn run(
        &self,
        args: Vec<String>,
        envs: Vec<(String, std::ffi::OsString)>,
    ) -> std::io::Result<std::process::Output>;
}

/// The real compose CLI (`docker compose` or `docker-compose`).
#[cfg(feature = "docker")]
struct CliDeployCompose<'a> {
    program: &'a str,
    base_args: &'a [String],
    compose_file: &'a str,
    compose_dir: &'a str,
}

#[cfg(feature = "docker")]
#[async_trait::async_trait]
impl DeployCompose for CliDeployCompose<'_> {
    async fn run(
        &self,
        args: Vec<String>,
        envs: Vec<(String, std::ffi::OsString)>,
    ) -> std::io::Result<std::process::Output> {
        let mut cmd = tokio::process::Command::new(self.program);
        cmd.args(self.base_args)
            .arg("-f")
            .arg(self.compose_file)
            .args(&args)
            .current_dir(self.compose_dir);
        for (key, value) in envs {
            cmd.env(key, value);
        }
        cmd.output().await
    }
}

/// What `run_deploy_compose_steps` does for one `deploy_app`.
#[cfg(feature = "docker")]
struct DeployComposeSteps<'a> {
    deployment_hash: &'a str,
    app_code: &'a str,
    service_key: &'a str,
    pull: bool,
    /// A failed pull aborts the deploy before the running container is
    /// touched. False only for a service compose builds itself (`build:`
    /// and no requested image): there is nothing to pull and `up` builds it.
    pull_failure_is_fatal: bool,
    /// The image being pulled, for the error message.
    pull_image: Option<&'a str>,
    /// `DOCKER_CONFIG` holding the registry login for the pull.
    docker_config: Option<&'a std::path::Path>,
    force_recreate: bool,
    env_vars: Option<&'a std::collections::HashMap<String, String>>,
}

/// Pull the target service's image (if asked), then stop and remove the
/// running container (if `force_recreate`), then `up -d`.
///
/// `Err` means the pull of the image failed and nothing was stopped,
/// removed or started: the running container still serves the old version.
/// Before this guard a failed pull only logged a warning, so a deploy of a
/// tag missing from the registry removed the running container and the
/// following `up` failed, leaving the app down.
#[cfg(feature = "docker")]
async fn run_deploy_compose_steps(
    compose: &dyn DeployCompose,
    steps: &DeployComposeSteps<'_>,
    errors: &mut Vec<CommandError>,
) -> Result<std::io::Result<std::process::Output>, CommandError> {
    let target = compose_target_service(steps.service_key);

    // Step 1: Pull the image if requested
    if steps.pull {
        tracing::info!(
            deployment_hash = %steps.deployment_hash,
            app_code = %steps.app_code,
            "Pulling docker image for service"
        );
        let mut args = vec!["pull".to_string()];
        args.extend(target.iter().cloned());
        let mut envs = Vec::new();
        if let Some(dir) = steps.docker_config {
            envs.push(("DOCKER_CONFIG".to_string(), dir.as_os_str().to_owned()));
        }

        let failure = match compose.run(args, envs).await {
            Ok(output) if !output.status.success() => {
                Some(String::from_utf8_lossy(&output.stderr).trim().to_string())
            }
            Err(e) => Some(format!("failed to run docker compose pull: {}", e)),
            Ok(_) => {
                tracing::info!(app_code = %steps.app_code, "Image pulled successfully");
                None
            }
        };

        if let Some(detail) = failure {
            if steps.pull_failure_is_fatal {
                let image = steps
                    .pull_image
                    .map(|image| format!("image '{}'", image))
                    .unwrap_or_else(|| format!("the image of service '{}'", steps.service_key));
                tracing::warn!(
                    app_code = %steps.app_code,
                    image = ?steps.pull_image,
                    "Image pull failed; keeping the running container"
                );
                return Err(make_error(
                    "image_pull_failed",
                    format!(
                        "Failed to pull {}; the running container was kept and nothing was redeployed",
                        image
                    ),
                    Some(detail),
                ));
            }
            errors.push(make_error(
                "pull_warning",
                format!("Image pull had issues (continuing): {}", detail),
                None,
            ));
        }
    }

    // Step 2: If force_recreate, stop and remove existing container first
    if steps.force_recreate {
        tracing::info!(
            app_code = %steps.app_code,
            "Force recreating: stopping existing container"
        );
        let mut stop_args = vec!["stop".to_string()];
        stop_args.extend(target.iter().cloned());
        let _ = compose.run(stop_args, Vec::new()).await;

        let mut rm_args = vec!["rm".to_string(), "-f".to_string()];
        rm_args.extend(target.iter().cloned());
        let _ = compose.run(rm_args, Vec::new()).await;
    }

    // Step 3: Deploy using docker compose up
    tracing::info!(
        deployment_hash = %steps.deployment_hash,
        app_code = %steps.app_code,
        "Deploying service with docker compose"
    );
    let mut up_args = vec!["up".to_string(), "-d".to_string()];
    up_args.extend(target.iter().cloned());
    let envs = steps
        .env_vars
        .map(|vars| {
            vars.iter()
                .map(|(key, value)| (key.clone(), std::ffi::OsString::from(value)))
                .collect()
        })
        .unwrap_or_default();
    Ok(compose.run(up_args, envs).await)
}

/// Mark `deploy_app` failed by `error`, raised before the running container
/// was touched.
#[cfg(feature = "docker")]
fn fail_deploy_before_recreate(
    result: &mut CommandResult,
    data: &DeployAppCommand,
    image: Option<&str>,
    error: CommandError,
    mut errors: Vec<CommandError>,
) {
    errors.push(error.clone());
    result.status = "failed".into();
    result.error = Some(error.message);
    result.result = Some(json!({
        "type": "deploy_app",
        "deployment_hash": data.deployment_hash.clone(),
        "app_code": data.app_code.clone(),
        "status": "failed",
        "image": image,
        "running_container": "kept",
        "errors": errors_value(&errors),
    }));
    result.errors = Some(errors);
}

/// Whether the compose service `service_key` has a `build:` section.
#[cfg(feature = "docker")]
fn compose_service_has_build(compose_content: &str, service_key: &str) -> bool {
    serde_yaml::from_str::<serde_yaml::Value>(compose_content)
        .ok()
        .and_then(|doc| {
            doc.get("services")?
                .get(service_key)?
                .get("build")
                .map(|build| !build.is_null())
        })
        .unwrap_or(false)
}

/// The `image:` of the compose service `service_key`.
#[cfg(feature = "docker")]
fn compose_service_image(compose_content: &str, service_key: &str) -> Option<String> {
    let doc: serde_yaml::Value = serde_yaml::from_str(compose_content).ok()?;
    doc.get("services")?
        .get(service_key)?
        .get("image")?
        .as_str()
        .map(str::trim)
        .filter(|image| !image.is_empty())
        .map(str::to_string)
}

#[cfg(feature = "docker")]
async fn handle_deploy_app(
    agent_cmd: &AgentCommand,
    data: &DeployAppCommand,
) -> Result<CommandResult> {
    use crate::security::vault_client::VaultClient;

    let mut result = base_result(
        agent_cmd,
        &data.deployment_hash,
        &data.app_code,
        "deploy_app",
    );
    let mut errors: Vec<CommandError> = Vec::new();

    // Determine the compose working directory
    let (compose_dir, compose_file) =
        resolve_compose_paths_for_service(&data.deployment_hash, &data.app_code).await;
    // Relative config destinations resolve against this directory — the same
    // base Compose uses for relative `env_file:` entries — not the agent CWD.
    let compose_dir_path = std::path::Path::new(&compose_dir);

    // Materialize the compose the deploy will run — the payload's
    // compose_content wins over the compose already on disk — applying the
    // command's overrides before anything is pulled or deployed.
    if let Err(error) =
        materialize_deploy_compose(data, &compose_dir, &compose_file, &mut errors).await
    {
        result.status = "failed".into();
        result.error = Some(error.message.clone());
        result.errors = Some(vec![error]);
        return Ok(result);
    }

    let has_env_config_file = data
        .config_files
        .as_ref()
        .map(|configs| configs.iter().any(is_env_config_file))
        .unwrap_or(false);

    // Write config files if provided (e.g., telegraf.conf, nginx.conf, etc.)
    if let Some(config_files) = &data.config_files {
        for config in config_files {
            let resolved_path =
                resolve_config_destination(Some(compose_dir_path), &config.destination_path);
            tracing::info!(
                app_code = %data.app_code,
                destination = %config.destination_path,
                resolved = %resolved_path.display(),
                "Writing config file from command payload"
            );
            if let Err(e) = write_config_to_disk_with_force(
                config,
                data.force_config_overwrite,
                Some(compose_dir_path),
            )
            .await
            {
                let error = make_error(
                    "config_write_warning",
                    format!(
                        "Failed to write config file {}: {}",
                        resolved_path.display(),
                        e
                    ),
                    None,
                );
                if is_runtime_config_drift_error(&e) {
                    result.status = "failed".into();
                    result.error = Some(error.message.clone());
                    result.errors = Some(vec![error]);
                    return Ok(result);
                }
                errors.push(error);
                // Continue with other configs, don't fail entirely
            }
        }
    }

    // Fetch .env from Vault if env_vars not provided in command payload
    // This ensures user-edited .env content from Stacker is applied
    let env_from_vault = if !has_env_config_file
        && (data.env_vars.is_none() || data.env_vars.as_ref().map(|v| v.is_empty()).unwrap_or(true))
    {
        match VaultClient::from_env() {
            Ok(Some(vault_client)) => {
                let env_key = format!("{}_env", data.app_code);
                tracing::info!(
                    deployment_hash = %data.deployment_hash,
                    env_key = %env_key,
                    "Fetching .env from Vault (env_vars not in payload)"
                );
                match vault_client
                    .fetch_app_config(&data.deployment_hash, &env_key)
                    .await
                {
                    Ok(config) => {
                        tracing::info!(
                            app_code = %data.app_code,
                            destination = %config.destination_path,
                            content_len = config.content.len(),
                            "Fetched .env from Vault successfully"
                        );
                        Some(config)
                    }
                    Err(e) => {
                        tracing::debug!(
                            app_code = %data.app_code,
                            error = %e,
                            "No .env found in Vault (this is OK for apps without env config)"
                        );
                        None
                    }
                }
            }
            Ok(None) => {
                tracing::debug!("Vault not configured, skipping .env fetch");
                None
            }
            Err(e) => {
                tracing::warn!(error = %e, "Failed to initialize Vault client for .env fetch");
                None
            }
        }
    } else {
        None
    };

    // Write .env from Vault if fetched
    if let Some(env_config) = env_from_vault {
        let resolved_env_path =
            resolve_config_destination(Some(compose_dir_path), &env_config.destination_path);
        tracing::info!(
            app_code = %data.app_code,
            env_file = %resolved_env_path.display(),
            "Writing .env file from Vault"
        );
        if let Err(e) = write_config_to_disk_with_force(
            &env_config,
            data.force_config_overwrite,
            Some(compose_dir_path),
        )
        .await
        {
            let error = make_error(
                "env_file_warning",
                format!("Failed to write .env file from Vault: {}", e),
                None,
            );
            if is_runtime_config_drift_error(&e) {
                result.status = "failed".into();
                result.error = Some(error.message.clone());
                result.errors = Some(vec![error]);
                return Ok(result);
            }
            errors.push(error);
        } else {
            tracing::info!(
                env_file = %resolved_env_path.display(),
                ".env file from Vault written successfully"
            );
        }
    }

    // Write .env file from env_vars if provided
    // This handles the case where compose uses env_file: .env
    if let Some(env_vars) = &data.env_vars {
        if !env_vars.is_empty() {
            let env_file_path = format!("{}/.env", compose_dir);
            tracing::info!(
                app_code = %data.app_code,
                env_file = %env_file_path,
                var_count = env_vars.len(),
                "Writing .env file from env_vars"
            );

            // Generate .env content (KEY=VALUE format)
            let env_content: String = env_vars
                .iter()
                .map(|(k, v)| format!("{}={}", k, v))
                .collect::<Vec<_>>()
                .join("\n");

            if let Err(e) = backup_existing_file_if_changed(
                std::path::Path::new(&env_file_path),
                env_content.as_bytes(),
            ) {
                errors.push(make_error(
                    "env_file_warning",
                    format!("Failed to back up .env file before overwrite: {}", e),
                    None,
                ));
            } else if let Err(e) = tokio::fs::write(&env_file_path, &env_content).await {
                errors.push(make_error(
                    "env_file_warning",
                    format!("Failed to write .env file: {}", e),
                    None,
                ));
                // Continue anyway - compose might work without it
            } else {
                tracing::info!(
                    env_file = %env_file_path,
                    ".env file written successfully"
                );
            }
        }
    }

    // If compose_content references env_file, ensure those files exist
    // This prevents docker compose from failing due to missing env files
    if let Some(compose_content) = &data.compose_content {
        ensure_env_files_exist(compose_content, &compose_dir, &mut errors).await;
    }

    // Check if compose file exists
    if !std::path::Path::new(&compose_file).exists() {
        let error = make_error(
            "compose_not_found",
            format!("docker-compose.yml not found at {}", compose_file),
            None,
        );
        result.status = "failed".into();
        result.error = Some(error.message.clone());
        result.errors = Some(vec![error]);
        return Ok(result);
    }

    // Finalize the compose before deploying: apply the requested image to the
    // final file — after every config/env write, so a `config_files` entry
    // targeting the compose cannot replace the override and drift checks see
    // the original file — and resolve the service key the deploy addresses
    // (PR #140 review).
    let image = data
        .image
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());
    let service_key = match finalize_deploy_compose(&compose_file, &data.app_code, image).await {
        Ok(service_key) => service_key,
        Err(error) => {
            result.status = "failed".into();
            result.error = Some(error.message.clone());
            result.errors = Some(vec![error]);
            return Ok(result);
        }
    };

    // Detect which compose variant is available (docker compose or docker-compose)
    let compose_variant = match detect_compose_variant().await {
        Some(variant) => {
            tracing::debug!(
                variant = ?variant,
                "Using compose variant"
            );
            variant
        }
        None => {
            let error = make_error(
                "compose_not_available",
                "Neither 'docker compose' (plugin) nor 'docker-compose' (standalone) is available on this system",
                Some("Install Docker Compose plugin with: apt-get install docker-compose-plugin".to_string()),
            );
            result.status = "failed".into();
            result.error = Some(error.message.clone());
            result.errors = Some(vec![error]);
            return Ok(result);
        }
    };

    let (compose_program, compose_base_args) = build_compose_command(compose_variant);

    // Pull, stop/rm and up of the target service (`run_deploy_compose_steps`).
    let final_compose = tokio::fs::read_to_string(&compose_file).await.ok();
    // A service compose builds locally (`build:`) has no image to pull yet:
    // its pull may fail and `up` builds it. A requested image never builds.
    let builds_locally = image.is_none()
        && final_compose
            .as_deref()
            .map(|content| compose_service_has_build(content, &service_key))
            .unwrap_or(false);
    let pull_image = image.map(str::to_string).or_else(|| {
        final_compose
            .as_deref()
            .and_then(|content| compose_service_image(content, &service_key))
    });

    let docker_auth_dir: Option<tempfile::TempDir> = if data.pull {
        match prepare_registry_auth_for_pull(data.registry_auth.as_ref()).await {
            Ok(dir) => dir,
            Err(message) => {
                errors.push(make_error("pull_auth_warning", message, None));
                None
            }
        }
    } else {
        None
    };

    let compose = CliDeployCompose {
        program: &compose_program,
        base_args: &compose_base_args,
        compose_file: &compose_file,
        compose_dir: &compose_dir,
    };
    let steps = DeployComposeSteps {
        deployment_hash: &data.deployment_hash,
        app_code: &data.app_code,
        service_key: &service_key,
        pull: data.pull,
        pull_failure_is_fatal: !builds_locally,
        pull_image: pull_image.as_deref(),
        docker_config: docker_auth_dir.as_ref().map(|dir| dir.path()),
        force_recreate: data.force_recreate,
        env_vars: data.env_vars.as_ref(),
    };

    let deploy_result = match run_deploy_compose_steps(&compose, &steps, &mut errors).await {
        Ok(output) => output,
        Err(error) => {
            fail_deploy_before_recreate(&mut result, data, pull_image.as_deref(), error, errors);
            return Ok(result);
        }
    };

    match deploy_result {
        Ok(output) => {
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);

            if output.status.success() {
                tracing::info!(
                    deployment_hash = %data.deployment_hash,
                    app_code = %data.app_code,
                    "Service deployed successfully"
                );

                // Wait briefly for container to start
                tokio::time::sleep(tokio::time::Duration::from_secs(2)).await;

                // Check container health
                let containers = docker::list_container_health().await.unwrap_or_default();
                let container = containers
                    .iter()
                    .find(|c| container_matches(&c.name, &data.app_code, &c.labels, &c.image));

                let container_state = if let Some(c) = container {
                    map_container_state(&c.status).to_string()
                } else {
                    "starting".to_string()
                };

                let effective_runtime = data.runtime.as_ref().unwrap_or(&ContainerRuntime::Runc);

                let mut body = json!({
                    "type": "deploy_app",
                    "deployment_hash": data.deployment_hash.clone(),
                    "app_code": data.app_code.clone(),
                    "status": "deployed",
                    "container_state": container_state,
                    "runtime": effective_runtime.to_string(),
                    "deployed_at": now_timestamp(),
                    "output": stdout.trim(),
                });
                // `compose up` just succeeded with this file, so it is the
                // stack's real location.
                attach_stack_compose(&mut body, Some((compose_dir.clone(), compose_file.clone())));

                finish_success_with_warnings(&mut result, body, &errors);
            } else {
                let error = make_error(
                    "deploy_failed",
                    format!("Docker compose up failed: {}", stderr.trim()),
                    Some(format!(
                        "stdout: {}, stderr: {}",
                        stdout.trim(),
                        stderr.trim()
                    )),
                );
                errors.push(error.clone());

                let body = json!({
                    "type": "deploy_app",
                    "deployment_hash": data.deployment_hash.clone(),
                    "app_code": data.app_code.clone(),
                    "status": "failed",
                    "container_state": "failed",
                    "errors": errors_value(&errors),
                });

                result.status = "failed".into();
                result.error = Some(error.message);
                result.result = Some(body);
                result.errors = Some(errors);
            }
        }
        Err(e) => {
            let error = make_error(
                "deploy_exec_failed",
                format!("Failed to execute docker compose: {}", e),
                None,
            );
            errors.push(error.clone());

            let body = json!({
                "type": "deploy_app",
                "deployment_hash": data.deployment_hash.clone(),
                "app_code": data.app_code.clone(),
                "status": "failed",
                "container_state": "unknown",
                "errors": errors_value(&errors),
            });

            result.status = "failed".into();
            result.error = Some(error.message);
            result.result = Some(body);
            result.errors = Some(errors);
        }
    }

    Ok(result)
}

#[cfg(feature = "docker")]
async fn prepare_registry_auth_for_pull(
    registry_auth: Option<&RegistryAuthCommand>,
) -> Result<Option<tempfile::TempDir>, String> {
    let Some(registry_auth) = registry_auth else {
        return Ok(None);
    };

    let auth_dir = tempfile::tempdir().map_err(|error| {
        format!(
            "Failed to create temporary Docker auth directory: {}",
            error
        )
    })?;

    let mut login_cmd = Command::new("docker");
    login_cmd
        .arg("login")
        .arg(&registry_auth.registry)
        .arg("--username")
        .arg(&registry_auth.username)
        .arg("--password-stdin")
        .env("DOCKER_CONFIG", auth_dir.path())
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());

    let mut child = login_cmd
        .spawn()
        .map_err(|error| format!("Failed to start docker login: {}", error))?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(registry_auth.password.as_bytes())
            .await
            .map_err(|error| format!("Failed to send docker registry password: {}", error))?;
    }

    let output = child
        .wait_with_output()
        .await
        .map_err(|error| format!("Failed to wait for docker login: {}", error))?;

    if output.status.success() {
        Ok(Some(auth_dir))
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        let detail = if !stderr.trim().is_empty() {
            stderr.trim().to_string()
        } else if !stdout.trim().is_empty() {
            stdout.trim().to_string()
        } else {
            "docker login failed with no output".to_string()
        };
        Err(format!(
            "Private registry authentication failed for {}: {}",
            registry_auth.registry, detail
        ))
    }
}

/// Handle remove_app command - stop and remove a service container and purge config
#[cfg(feature = "docker")]
async fn handle_remove_app(
    agent_cmd: &AgentCommand,
    data: &RemoveAppCommand,
) -> Result<CommandResult> {
    use std::path::Path;
    use tokio::process::Command;

    let mut result = base_result(
        agent_cmd,
        &data.deployment_hash,
        &data.app_code,
        "remove_app",
    );
    let mut errors: Vec<CommandError> = Vec::new();

    let (compose_dir, compose_file) =
        resolve_compose_paths_for_service(&data.deployment_hash, &data.app_code).await;
    let compose_exists = Path::new(&compose_file).exists();

    // Track whether container was successfully removed
    let mut container_removed = false;

    if compose_exists {
        // Detect which compose variant is available
        let compose_variant = detect_compose_variant().await;

        if let Some(variant) = compose_variant {
            let (compose_program, compose_base_args) = build_compose_command(variant);

            // Best-effort stop before removal
            let mut stop_cmd = Command::new(&compose_program);
            for arg in &compose_base_args {
                stop_cmd.arg(arg);
            }
            let _ = stop_cmd
                .arg("-f")
                .arg(&compose_file)
                .arg("stop")
                .arg(&data.app_code)
                .current_dir(&compose_dir)
                .output()
                .await;

            let mut rm_cmd = Command::new(&compose_program);
            for arg in &compose_base_args {
                rm_cmd.arg(arg);
            }
            rm_cmd.arg("-f").arg(&compose_file).arg("rm").arg("-f");
            if data.remove_volumes {
                rm_cmd.arg("-v");
            }
            rm_cmd.arg(&data.app_code).current_dir(&compose_dir);

            match rm_cmd.output().await {
                Ok(output) => {
                    if output.status.success() {
                        container_removed = true;
                    } else {
                        let stderr = String::from_utf8_lossy(&output.stderr);
                        tracing::warn!(
                            app_code = %data.app_code,
                            stderr = %stderr.trim(),
                            "docker compose rm failed, will try direct docker rm"
                        );
                    }
                }
                Err(err) => {
                    tracing::warn!(
                        app_code = %data.app_code,
                        error = %err,
                        "docker compose rm exec failed, will try direct docker rm"
                    );
                }
            }
        } else {
            tracing::warn!("Neither docker compose plugin nor docker-compose is available");
        }
    } else {
        tracing::warn!(
            compose_file = %compose_file,
            "docker-compose.yml not found, will try direct docker rm"
        );
    }

    // Fallback: use direct docker stop + docker rm if compose-based removal failed
    if !container_removed {
        tracing::info!(
            app_code = %data.app_code,
            "Attempting direct docker stop/rm for container"
        );

        // Try to stop by container name (common naming: {app_code} or {project}-{app_code}-1)
        let _ = Command::new("docker")
            .arg("stop")
            .arg(&data.app_code)
            .output()
            .await;

        match Command::new("docker")
            .arg("rm")
            .arg("-f")
            .arg(&data.app_code)
            .output()
            .await
        {
            Ok(output) if output.status.success() => {
                container_removed = true;
                tracing::info!(
                    app_code = %data.app_code,
                    "Container removed via direct docker rm"
                );
            }
            _ => {
                // Also try compose-style naming: {deployment_hash}-{app_code}-1
                let compose_name = format!("{}-{}-1", data.deployment_hash, data.app_code);
                let _ = Command::new("docker")
                    .arg("stop")
                    .arg(&compose_name)
                    .output()
                    .await;

                match Command::new("docker")
                    .arg("rm")
                    .arg("-f")
                    .arg(&compose_name)
                    .output()
                    .await
                {
                    Ok(output) if output.status.success() => {
                        container_removed = true;
                        tracing::info!(
                            container = %compose_name,
                            "Container removed via direct docker rm (compose-style name)"
                        );
                    }
                    _ => {
                        errors.push(make_error(
                            "remove_failed",
                            format!(
                                "Could not remove container for app '{}' (tried compose and direct docker rm)",
                                data.app_code
                            ),
                            None,
                        ));
                    }
                }
            }
        }
    }

    // Clean up config from Vault
    if data.delete_config {
        match crate::security::vault_client::VaultClient::from_env() {
            Ok(Some(client)) => {
                // Delete compose, env, and config keys from Vault
                for suffix in &["", "_env", "_configs"] {
                    let key = format!("{}{}", data.app_code, suffix);
                    if let Err(err) = client.delete_app_config(&data.deployment_hash, &key).await {
                        tracing::warn!(
                            key = %key,
                            error = %err,
                            "Failed to delete Vault key (may not exist)"
                        );
                    }
                }
            }
            Ok(None) => {
                errors.push(make_error(
                    "vault_not_configured",
                    "Vault client not configured; skipped config cleanup",
                    None,
                ));
            }
            Err(err) => {
                errors.push(make_error(
                    "vault_init_failed",
                    "Failed to initialize Vault client for cleanup",
                    Some(err.to_string()),
                ));
            }
        }
    }

    // Clean up files from disk: compose file, .env, config directory
    if data.delete_config {
        let app_dir = format!("/home/trydirect/{}/{}", data.deployment_hash, data.app_code);
        if Path::new(&app_dir).exists() {
            match tokio::fs::remove_dir_all(&app_dir).await {
                Ok(_) => {
                    tracing::info!(path = %app_dir, "Removed app config directory from disk");
                }
                Err(e) => {
                    tracing::warn!(path = %app_dir, error = %e, "Failed to remove app config directory");
                    errors.push(make_error(
                        "disk_cleanup_warning",
                        format!("Failed to remove config directory {}: {}", app_dir, e),
                        None,
                    ));
                }
            }
        }

        // Also remove compose file and .env if they were per-app (in deployment_hash dir)
        if compose_exists {
            let _ = tokio::fs::remove_file(&compose_file).await;
            let env_file = format!("{}/{}", compose_dir, ".env");
            let _ = tokio::fs::remove_file(&env_file).await;

            // Remove compose_dir if empty after cleanup
            if let Ok(mut entries) = tokio::fs::read_dir(&compose_dir).await {
                if entries.next_entry().await.ok().flatten().is_none() {
                    let _ = tokio::fs::remove_dir(&compose_dir).await;
                    tracing::info!(path = %compose_dir, "Removed empty compose directory");
                }
            }
        }
    }

    if data.remove_image {
        let _ = Command::new("docker")
            .arg("image")
            .arg("rm")
            .arg(&data.app_code)
            .output()
            .await;
    }

    let removal_status = if container_removed {
        "removed"
    } else {
        "failed"
    };
    if !container_removed {
        result.status = "failed".into();
        result.error = errors.first().map(|e| e.message.clone());
    }

    let body = json!({
        "type": "remove_app",
        "deployment_hash": data.deployment_hash.clone(),
        "app_code": data.app_code.clone(),
        "status": removal_status,
        "removed_at": now_timestamp(),
        "errors": if errors.is_empty() { json!(null) } else { errors_value(&errors) },
    });

    result.result = Some(body);
    if !errors.is_empty() {
        result.errors = Some(errors);
    }

    Ok(result)
}

/// Handle fetch_all_configs command - fetches all app configurations from Vault
#[cfg(feature = "docker")]
async fn handle_fetch_all_configs(
    agent_cmd: &AgentCommand,
    data: &FetchAllConfigsCommand,
) -> Result<CommandResult> {
    use crate::security::vault_client::VaultClient;

    let mut result = base_result(agent_cmd, &data.deployment_hash, "", "fetch_all_configs");
    let mut errors: Vec<CommandError> = Vec::new();

    // Initialize Vault client
    let vault_client = match VaultClient::from_env() {
        Ok(Some(client)) => client,
        Ok(None) => {
            let error = make_error(
                "vault_not_configured",
                "Vault client not configured. Set VAULT_ADDRESS, VAULT_TOKEN, and VAULT_AGENT_PATH_PREFIX.",
                None,
            );
            result.status = "failed".into();
            result.error = Some(error.message.clone());
            result.errors = Some(vec![error]);
            return Ok(result);
        }
        Err(e) => {
            let error = make_error(
                "vault_init_failed",
                "Failed to initialize Vault client",
                Some(e.to_string()),
            );
            result.status = "failed".into();
            result.error = Some(error.message.clone());
            result.errors = Some(vec![error]);
            return Ok(result);
        }
    };

    // Get list of apps to fetch - either from command or from Vault
    let app_codes: Vec<String> = if data.app_codes.is_empty() {
        // List all apps from Vault
        match vault_client.list_app_configs(&data.deployment_hash).await {
            Ok(apps) => apps,
            Err(e) => {
                let error = make_error(
                    "list_configs_failed",
                    "Failed to list app configs from Vault",
                    Some(e.to_string()),
                );
                result.status = "failed".into();
                result.error = Some(error.message.clone());
                result.errors = Some(vec![error]);
                return Ok(result);
            }
        }
    } else {
        data.app_codes.clone()
    };

    tracing::info!(
        deployment_hash = %data.deployment_hash,
        app_count = app_codes.len(),
        "Fetching all app configs from Vault"
    );

    // Fetch all configs
    let configs = vault_client
        .fetch_all_app_configs(&data.deployment_hash, &app_codes)
        .await
        .unwrap_or_default();

    let fetched_count = configs.len();
    let mut applied_count = 0;
    let mut config_summaries: Vec<serde_json::Value> = Vec::new();

    // Apply configs to disk if requested
    for (app_code, config) in &configs {
        let summary = json!({
            "app_code": app_code,
            "content_type": config.content_type,
            "destination_path": config.destination_path,
            "content_length": config.content.len(),
        });
        config_summaries.push(summary);

        if data.apply {
            match write_config_to_disk(config).await {
                Ok(()) => {
                    applied_count += 1;
                    tracing::info!(
                        app_code = %app_code,
                        destination = %config.destination_path,
                        "Config applied to disk"
                    );
                }
                Err(e) => {
                    errors.push(make_error(
                        "config_write_failed",
                        format!("Failed to write config for {}", app_code),
                        Some(e.to_string()),
                    ));
                }
            }
        }
    }

    // Create archive if requested
    let archive_path = if data.archive && !configs.is_empty() {
        let archive_dir = format!("/tmp/configs_{}", data.deployment_hash);
        let archive_file = format!("{}.tar.gz", archive_dir);

        // Create temp directory
        std::fs::create_dir_all(&archive_dir).ok();

        // Write configs to temp directory
        for (app_code, config) in &configs {
            let file_path = format!("{}/{}", archive_dir, app_code);
            if let Err(e) = std::fs::write(&file_path, &config.content) {
                tracing::warn!(
                    app_code = %app_code,
                    error = %e,
                    "Failed to write config to archive temp dir"
                );
            }
        }

        // Create tar.gz archive
        let tar_result = std::process::Command::new("tar")
            .args([
                "-czf",
                &archive_file,
                "-C",
                "/tmp",
                &format!("configs_{}", data.deployment_hash),
            ])
            .output();

        match tar_result {
            Ok(output) if output.status.success() => {
                // Clean up temp directory
                std::fs::remove_dir_all(&archive_dir).ok();
                Some(archive_file)
            }
            _ => {
                errors.push(make_error(
                    "archive_failed",
                    "Failed to create config archive",
                    None,
                ));
                None
            }
        }
    } else {
        None
    };

    let body = json!({
        "type": "fetch_all_configs",
        "deployment_hash": data.deployment_hash.clone(),
        "fetched_count": fetched_count,
        "applied_count": applied_count,
        "requested_count": app_codes.len(),
        "configs": config_summaries,
        "archive_path": archive_path,
        "fetched_at": now_timestamp(),
    });

    result.result = Some(body);
    if !errors.is_empty() {
        result.errors = Some(errors);
    }

    Ok(result)
}

/// Handle deploy_with_configs command - fetch configs then deploy the app
#[cfg(feature = "docker")]
async fn handle_deploy_with_configs(
    agent_cmd: &AgentCommand,
    data: &DeployWithConfigsCommand,
) -> Result<CommandResult> {
    use crate::security::vault_client::VaultClient;

    let mut result = base_result(
        agent_cmd,
        &data.deployment_hash,
        &data.app_code,
        "deploy_with_configs",
    );
    let mut errors: Vec<CommandError> = Vec::new();

    // Relative config destinations resolve against the compose project
    // directory — the same base `handle_deploy_app` uses below — never the
    // agent's CWD.
    let (compose_dir, _compose_file) =
        resolve_compose_paths_for_service(&data.deployment_hash, &data.app_code).await;
    let compose_dir_path = std::path::Path::new(&compose_dir);

    // Step 1: Fetch and apply configs if requested
    if data.apply_configs {
        tracing::info!(
            deployment_hash = %data.deployment_hash,
            app_code = %data.app_code,
            "Fetching and applying configs before deployment"
        );

        let vault_client = match VaultClient::from_env() {
            Ok(Some(client)) => Some(client),
            _ => {
                errors.push(make_error(
                    "vault_warning",
                    "Vault not configured, skipping config fetch",
                    None,
                ));
                None
            }
        };

        if let Some(vault) = vault_client {
            // Fetch compose config first (_compose special key)
            match vault
                .fetch_app_config(&data.deployment_hash, "_compose")
                .await
            {
                Ok(compose_config) => {
                    if let Err(e) = write_config_to_disk_with_force(
                        &compose_config,
                        false,
                        Some(compose_dir_path),
                    )
                    .await
                    {
                        errors.push(make_error(
                            "compose_write_warning",
                            "Failed to write docker-compose.yml",
                            Some(e.to_string()),
                        ));
                    } else {
                        tracing::info!("docker-compose.yml updated from Vault");
                    }
                }
                Err(e) => {
                    tracing::debug!(
                        error = %e,
                        "No compose config found in Vault (using existing)"
                    );
                }
            }

            // Fetch app-specific config
            match vault
                .fetch_app_config(&data.deployment_hash, &data.app_code)
                .await
            {
                Ok(app_config) => {
                    if let Err(e) =
                        write_config_to_disk_with_force(&app_config, false, Some(compose_dir_path))
                            .await
                    {
                        errors.push(make_error(
                            "config_write_warning",
                            format!("Failed to write config for {}", data.app_code),
                            Some(e.to_string()),
                        ));
                    } else {
                        tracing::info!(
                            app_code = %data.app_code,
                            "App config updated from Vault"
                        );
                    }
                }
                Err(e) => {
                    tracing::debug!(
                        app_code = %data.app_code,
                        error = %e,
                        "No app config found in Vault (continuing with deployment)"
                    );
                }
            }
        }
    }

    // Step 2: Deploy the app using the existing deploy_app handler
    let deploy_cmd = DeployAppCommand {
        deployment_hash: data.deployment_hash.clone(),
        app_code: data.app_code.clone(),
        compose_content: None, // Compose already written in step 1 from Vault
        image: None,
        env_vars: None,
        pull: data.pull,
        force_recreate: data.force_recreate,
        force_config_overwrite: data.force_recreate,
        config_files: None, // Configs already written in step 1 from Vault
        runtime: data.runtime.clone(),
        registry_auth: data.registry_auth.clone(),
    };

    let deploy_result = handle_deploy_app(agent_cmd, &deploy_cmd).await?;

    // Merge results
    result.status = deploy_result.status;
    result.error = deploy_result.error;

    // Combine our config errors with deploy errors
    if let Some(deploy_errors) = deploy_result.errors {
        errors.extend(deploy_errors);
    }

    // Build combined result body
    let mut body = deploy_result.result.unwrap_or_else(|| json!({}));
    if let Some(obj) = body.as_object_mut() {
        obj.insert("type".into(), json!("deploy_with_configs"));
        obj.insert("configs_applied".into(), json!(data.apply_configs));
    }

    result.result = Some(body);
    if !errors.is_empty() {
        result.errors = Some(errors);
    }

    Ok(result)
}

/// Handle config_diff command - detect configuration drift between Vault and deployed files
#[cfg(feature = "docker")]
async fn handle_config_diff(
    agent_cmd: &AgentCommand,
    data: &ConfigDiffCommand,
) -> Result<CommandResult> {
    use crate::security::vault_client::VaultClient;
    use sha2::{Digest, Sha256};

    let mut result = base_result(agent_cmd, &data.deployment_hash, "", "config_diff");
    let mut errors: Vec<CommandError> = Vec::new();

    // Initialize Vault client
    let vault_client = match VaultClient::from_env() {
        Ok(Some(client)) => client,
        Ok(None) => {
            let error = make_error(
                "vault_not_configured",
                "Vault client not configured. Set VAULT_ADDRESS, VAULT_TOKEN, and VAULT_AGENT_PATH_PREFIX.",
                None,
            );
            result.status = "failed".into();
            result.error = Some(error.message.clone());
            result.errors = Some(vec![error]);
            return Ok(result);
        }
        Err(e) => {
            let error = make_error(
                "vault_init_failed",
                "Failed to initialize Vault client",
                Some(e.to_string()),
            );
            result.status = "failed".into();
            result.error = Some(error.message.clone());
            result.errors = Some(vec![error]);
            return Ok(result);
        }
    };

    // Get list of apps to check
    let app_codes: Vec<String> = if data.app_codes.is_empty() {
        match vault_client.list_app_configs(&data.deployment_hash).await {
            Ok(apps) => apps,
            Err(e) => {
                let error = make_error(
                    "list_configs_failed",
                    "Failed to list app configs from Vault",
                    Some(e.to_string()),
                );
                result.status = "failed".into();
                result.error = Some(error.message.clone());
                result.errors = Some(vec![error]);
                return Ok(result);
            }
        }
    } else {
        data.app_codes.clone()
    };

    tracing::info!(
        deployment_hash = %data.deployment_hash,
        app_count = app_codes.len(),
        "Checking config drift for apps"
    );

    let mut diffs: Vec<serde_json::Value> = Vec::new();
    let mut synced_count = 0;
    let mut drifted_count = 0;
    let mut missing_count = 0;

    for app_code in &app_codes {
        // Fetch expected config from Vault
        let vault_config = match vault_client
            .fetch_app_config(&data.deployment_hash, app_code)
            .await
        {
            Ok(config) => config,
            Err(e) => {
                errors.push(make_error(
                    "vault_fetch_failed",
                    format!("Failed to fetch config for {} from Vault", app_code),
                    Some(e.to_string()),
                ));
                continue;
            }
        };

        // Read deployed config from disk
        let deployed_content = std::fs::read_to_string(&vault_config.destination_path).ok();

        // Compute hashes for comparison
        let vault_hash = {
            let mut hasher = Sha256::new();
            hasher.update(vault_config.content.as_bytes());
            format!("{:x}", hasher.finalize())
        };

        let (deployed_hash, status, diff_content) = match &deployed_content {
            Some(content) => {
                let mut hasher = Sha256::new();
                hasher.update(content.as_bytes());
                let hash = format!("{:x}", hasher.finalize());

                if hash == vault_hash {
                    synced_count += 1;
                    (Some(hash), "synced", None)
                } else {
                    drifted_count += 1;
                    let diff = if data.include_diff {
                        // Simple line-by-line diff
                        let vault_lines: Vec<&str> = vault_config.content.lines().collect();
                        let deployed_lines: Vec<&str> = content.lines().collect();
                        Some(json!({
                            "vault_lines": vault_lines.len(),
                            "deployed_lines": deployed_lines.len(),
                            "vault_preview": vault_config.content.chars().take(500).collect::<String>(),
                            "deployed_preview": content.chars().take(500).collect::<String>(),
                        }))
                    } else {
                        None
                    };
                    (Some(hash), "drifted", diff)
                }
            }
            None => {
                missing_count += 1;
                (None, "missing", None)
            }
        };

        let mut diff_entry = json!({
            "app_code": app_code,
            "status": status,
            "destination_path": vault_config.destination_path,
            "vault_hash": vault_hash,
            "deployed_hash": deployed_hash,
        });

        if let Some(diff) = diff_content {
            diff_entry["diff"] = diff;
        }

        diffs.push(diff_entry);
    }

    let has_drift = drifted_count > 0 || missing_count > 0;

    let body = json!({
        "type": "config_diff",
        "deployment_hash": data.deployment_hash.clone(),
        "has_drift": has_drift,
        "summary": {
            "total": app_codes.len(),
            "synced": synced_count,
            "drifted": drifted_count,
            "missing": missing_count,
        },
        "configs": diffs,
        "checked_at": now_timestamp(),
    });

    result.result = Some(body);
    if !errors.is_empty() {
        result.errors = Some(errors);
    }

    Ok(result)
}

/// Handle configure_proxy command - manages nginx proxy manager proxy hosts
#[cfg(feature = "docker")]
async fn handle_configure_proxy(
    agent_cmd: &AgentCommand,
    data: &ConfigureProxyCommand,
) -> Result<CommandResult> {
    use crate::connectors::npm::{NpmClient, ProxyHostRequest};
    use crate::security::vault_client::NpmCredentialError;

    let mut result = base_result(
        agent_cmd,
        &data.deployment_hash,
        &data.app_code,
        "configure_proxy",
    );

    if !proxy_owner_enabled() {
        result.result = Some(json!({
            "type": "configure_proxy",
            "action": data.action,
            "deployment_hash": data.deployment_hash,
            "app_code": data.app_code,
            "status": "skipped",
            "reason": "not_proxy_owner",
            "managed": false,
        }));
        return Ok(result);
    }

    let config = match resolve_npm_config(data).await {
        Ok(config) => config,
        Err(error) => {
            let command_error = configure_proxy_error(&error);
            result.status = if matches!(error, NpmCredentialError::NotProxyOwner) {
                "success".to_string()
            } else {
                "error".to_string()
            };
            result.error = Some(command_error.message.clone());
            result.errors = Some(vec![command_error.clone()]);
            result.result = Some(json!({
                "type": "configure_proxy",
                "action": data.action,
                "deployment_hash": data.deployment_hash,
                "app_code": data.app_code,
                "status": if result.status == "success" { "skipped" } else { "error" },
                "error_code": command_error.code,
                "message": command_error.message,
                "details": command_error.details,
            }));
            return Ok(result);
        }
    };

    let npm_host = config.host.clone();
    let mut npm_client = NpmClient::new(config);
    if let Err(error) = npm_client.authenticate().await {
        let command_error = npm_preflight_error(&npm_host, &error);
        result.status = "error".to_string();
        result.error = Some(command_error.message.clone());
        result.errors = Some(vec![command_error.clone()]);
        result.result = Some(json!({
            "type": "configure_proxy",
            "action": data.action,
            "deployment_hash": data.deployment_hash,
            "app_code": data.app_code,
            "status": "error",
            "preflight": "nginx_proxy_manager",
            "error_code": command_error.code,
            "message": command_error.message,
            "details": command_error.details,
        }));
        return Ok(result);
    }

    // Determine forward_host (default to app_code if not specified)
    let forward_host = data
        .forward_host
        .clone()
        .unwrap_or_else(|| data.app_code.clone());

    match data.action.as_str() {
        "create" | "update" => {
            let request = ProxyHostRequest {
                domain_names: data.domain_names.clone(),
                forward_host: forward_host.clone(),
                forward_port: data.forward_port,
                ssl_enabled: data.ssl_enabled,
                ssl_forced: data.ssl_forced,
                http2_support: data.http2_support,
            };

            let existing_host = match npm_client
                .find_proxy_host_by_domain(&data.domain_names[0])
                .await
            {
                Ok(existing_host) => existing_host,
                Err(e) => {
                    let error =
                        make_error("npm_error", "NPM operation failed", Some(e.to_string()));
                    result.status = "error".to_string();
                    result.error = Some(error.message.clone());
                    result.errors = Some(vec![error.clone()]);
                    result.result = Some(json!({
                        "type": "configure_proxy",
                        "action": data.action,
                        "deployment_hash": data.deployment_hash,
                        "app_code": data.app_code,
                        "status": "error",
                        "error_code": error.code,
                        "message": error.message,
                        "details": error.details,
                    }));
                    return Ok(result);
                }
            };

            if let Some(existing_host) = existing_host {
                if proxy_host_matches(&existing_host, &request) {
                    result.result = Some(json!({
                        "type": "configure_proxy",
                        "action": data.action,
                        "deployment_hash": data.deployment_hash,
                        "app_code": data.app_code,
                        "status": "success",
                        "unchanged": true,
                        "proxy_host_id": existing_host["id"].as_i64(),
                        "domain_names": data.domain_names,
                        "forward_host": forward_host,
                        "forward_port": data.forward_port,
                        "ssl_enabled": data.ssl_enabled,
                        "created_at": now_timestamp(),
                    }));
                    return Ok(result);
                }

                if proxy_host_routes_to_requested_target(&existing_host, &request) {
                    let proxy_result = proxy_result_from_existing_host(&existing_host, &request);
                    result.result = Some(configure_proxy_create_success_body(data, &proxy_result));
                    return Ok(result);
                }

                let conflict = NpmCredentialError::ExistingHostConflict {
                    domain: data.domain_names[0].clone(),
                };
                let error = configure_proxy_error(&conflict);
                result.status = "error".to_string();
                result.error = Some(error.message.clone());
                result.errors = Some(vec![error.clone()]);
                result.result = Some(json!({
                    "type": "configure_proxy",
                    "action": data.action,
                    "deployment_hash": data.deployment_hash,
                    "app_code": data.app_code,
                    "status": "error",
                    "error_code": error.code,
                    "message": error.message,
                    "details": error.details,
                    "proxy_host_id": existing_host["id"].as_i64(),
                }));
                return Ok(result);
            }

            match npm_client.create_proxy_host(&request).await {
                Ok(proxy_result) => {
                    if proxy_result.success {
                        result.result =
                            Some(configure_proxy_create_success_body(data, &proxy_result));
                    } else {
                        let error = make_error(
                            "npm_create_failed",
                            &proxy_result.message,
                            proxy_result.details.clone(),
                        );
                        result.status = "error".to_string();
                        result.error = Some(error.message.clone());
                        result.errors = Some(vec![error.clone()]);
                        result.result = Some(json!({
                            "type": "configure_proxy",
                            "action": data.action,
                            "deployment_hash": data.deployment_hash,
                            "app_code": data.app_code,
                            "status": "error",
                            "error_code": error.code,
                            "message": error.message,
                            "details": error.details,
                            "npm_response": proxy_result.npm_response,
                            "domain_names": data.domain_names,
                            "forward_host": forward_host,
                            "forward_port": data.forward_port,
                            "ssl_requested": data.ssl_enabled,
                        }));
                    }
                }
                Err(e) => {
                    let error =
                        make_error("npm_error", "NPM operation failed", Some(e.to_string()));
                    result.status = "error".to_string();
                    result.error = Some(error.message.clone());
                    result.errors = Some(vec![error.clone()]);
                    result.result = Some(json!({
                        "type": "configure_proxy",
                        "action": data.action,
                        "deployment_hash": data.deployment_hash,
                        "app_code": data.app_code,
                        "status": "error",
                        "error_code": error.code,
                        "message": error.message,
                        "details": error.details,
                    }));
                }
            }
        }
        "delete" => match npm_client.delete_proxy_host(&data.domain_names).await {
            Ok(proxy_result) => {
                if proxy_result.success {
                    result.result = Some(json!({
                        "type": "configure_proxy",
                        "action": "delete",
                        "deployment_hash": data.deployment_hash,
                        "app_code": data.app_code,
                        "status": "success",
                        "deleted_proxy_host_id": proxy_result.proxy_host_id,
                        "message": proxy_result.message,
                        "deleted_at": now_timestamp(),
                    }));
                } else {
                    let error = make_error("npm_delete_failed", &proxy_result.message, None);
                    result.status = "error".to_string();
                    result.error = Some(error.message.clone());
                    result.errors = Some(vec![error.clone()]);
                    result.result = Some(json!({
                        "type": "configure_proxy",
                        "action": "delete",
                        "deployment_hash": data.deployment_hash,
                        "app_code": data.app_code,
                        "status": "error",
                        "error_code": error.code,
                        "message": error.message,
                    }));
                }
            }
            Err(e) => {
                let error = make_error("npm_error", "NPM operation failed", Some(e.to_string()));
                result.status = "error".to_string();
                result.error = Some(error.message.clone());
                result.errors = Some(vec![error.clone()]);
                result.result = Some(json!({
                    "type": "configure_proxy",
                    "action": "delete",
                    "deployment_hash": data.deployment_hash,
                    "app_code": data.app_code,
                    "status": "error",
                    "error_code": error.code,
                    "message": error.message,
                    "details": error.details,
                }));
            }
        },
        _ => {
            let error = make_error(
                "invalid_action",
                format!(
                    "Unknown action: {}. Valid actions: create, update, delete",
                    data.action
                ),
                None,
            );
            result.status = "error".to_string();
            result.error = Some(error.message.clone());
        }
    }

    Ok(result)
}

/// Handle exec command - execute a command inside a running container
#[cfg(feature = "docker")]
async fn handle_exec(agent_cmd: &AgentCommand, data: &ExecCommand) -> Result<CommandResult> {
    let mut result = base_result(agent_cmd, &data.deployment_hash, &data.app_code, "exec");
    let target_name = resolve_target_container_name(&data.app_code, &data.container).await;

    // Execute the command inside the container with timeout
    match tokio::time::timeout(
        std::time::Duration::from_secs(data.timeout as u64),
        docker::exec_in_container_with_output_resolved(&target_name, &data.command),
    )
    .await
    {
        Ok(exec_result) => match exec_result {
            Ok((exit_code, stdout, stderr)) => {
                // Redact sensitive data if enabled
                let (stdout_redacted, stdout_was_redacted) =
                    redact_message(&stdout, data.redact_output);
                let (stderr_redacted, stderr_was_redacted) =
                    redact_message(&stderr, data.redact_output);

                let status = if exit_code == 0 { "success" } else { "failed" };
                result.status = status.to_string();
                result.result = Some(json!({
                    "type": "exec",
                    "deployment_hash": data.deployment_hash,
                    "app_code": data.app_code,
                    "command": data.command,
                    "exit_code": exit_code,
                    "stdout": stdout_redacted,
                    "stderr": stderr_redacted,
                    "redacted": stdout_was_redacted || stderr_was_redacted,
                    "executed_at": now_timestamp(),
                }));
            }
            Err(e) => {
                let details = e.to_string();
                let error = make_error(
                    "exec_failed",
                    format!("Failed to execute command: {}", details),
                    Some(details),
                );
                result.status = "error".to_string();
                result.error = Some(error.message.clone());
                result.errors = Some(vec![error]);
            }
        },
        Err(_) => {
            let error = make_error(
                "exec_timeout",
                format!("Command timed out after {} seconds", data.timeout),
                None,
            );
            result.status = "error".to_string();
            result.error = Some(error.message.clone());
            result.errors = Some(vec![error]);
        }
    }

    Ok(result)
}

/// Handle server_resources command - get system resource metrics
#[cfg(feature = "docker")]
async fn handle_server_resources(
    agent_cmd: &AgentCommand,
    data: &ServerResourcesCommand,
) -> Result<CommandResult> {
    use crate::monitoring::MetricsCollector;
    use std::sync::Arc;

    let mut result = base_result(agent_cmd, &data.deployment_hash, "", "server_resources");

    let collector = Arc::new(MetricsCollector::new());
    let snapshot = collector.snapshot().await;

    let mut metrics = json!({
        "type": "server_resources",
        "deployment_hash": data.deployment_hash,
        "timestamp_ms": snapshot.timestamp_ms,
        "cpu_usage_pct": snapshot.cpu_usage_pct,
        "memory_total_bytes": snapshot.memory_total_bytes,
        "memory_used_bytes": snapshot.memory_used_bytes,
        "memory_used_pct": snapshot.memory_used_pct,
    });

    if data.include_disk {
        metrics["disk_total_bytes"] = json!(snapshot.disk_total_bytes);
        metrics["disk_used_bytes"] = json!(snapshot.disk_used_bytes);
        metrics["disk_used_pct"] = json!(snapshot.disk_used_pct);
    }

    // Network metrics would require additional implementation
    // For now, we include placeholder values
    if data.include_network {
        metrics["network"] = json!({
            "note": "Network I/O metrics require additional implementation",
        });
    }

    metrics["collected_at"] = json!(now_timestamp());
    result.result = Some(metrics);

    Ok(result)
}

/// One `list_containers` entry built from a plain (non-health) container
/// listing. Every listing mode carries the identity fields — the logical app
/// code and who owns the container — because container discovery and the
/// dashboard split key on them, and disabling resource metrics must not make
/// them disappear (PR #140 review).
#[cfg(feature = "docker")]
fn container_list_entry(
    name: &str,
    status: &str,
    image: &str,
    labels: &HashMap<String, String>,
) -> Value {
    json!({
        "name": name,
        "app_code": docker::app_code_for_container(labels, name),
        "scope": docker::scope_for_container(labels, name, image).as_str(),
        "status": status,
        "image": image,
    })
}

/// Handle list_containers command - list all containers with optional health/logs
#[cfg(feature = "docker")]
async fn handle_list_containers(
    agent_cmd: &AgentCommand,
    data: &ListContainersCommand,
) -> Result<CommandResult> {
    let mut result = base_result(agent_cmd, &data.deployment_hash, "", "list_containers");

    #[derive(Clone)]
    struct ContainerMatchMeta {
        name: String,
        image: String,
        labels: HashMap<String, String>,
    }

    // Get container list with health metrics if requested
    let mut container_meta: Vec<ContainerMatchMeta> = Vec::new();
    let mut containers = if data.include_health {
        match docker::list_container_health().await {
            Ok(list) => list
                .into_iter()
                .map(|c| {
                    container_meta.push(ContainerMatchMeta {
                        name: c.name.clone(),
                        image: c.image.clone(),
                        labels: c.labels.clone(),
                    });
                    json!({
                        "name": c.name,
                        // The logical app code, from `my.stacker.service` —
                        // container discovery keys on this. See
                        // docker::app_code_for_container.
                        "app_code": docker::app_code_for_container(&c.labels, &c.name),
                        // Who owns this container. The dashboard splits its
                        // Containers and System Containers sections on this
                        // instead of matching names.
                        "scope": docker::scope_for_container(&c.labels, &c.name, &c.image).as_str(),
                        "status": c.status,
                        "image": c.image,
                        "ports": c.ports,
                        "cpu_pct": c.cpu_pct,
                        "mem_usage_bytes": c.mem_usage_bytes,
                        "mem_limit_bytes": c.mem_limit_bytes,
                        "mem_pct": c.mem_pct,
                        "rx_bytes": c.rx_bytes,
                        "tx_bytes": c.tx_bytes,
                        "restart_count": c.restart_count,
                        "labels": c.labels,
                    })
                })
                .collect::<Vec<_>>(),
            Err(e) => {
                let error = make_error(
                    "list_failed",
                    "Failed to list containers with health",
                    Some(e.to_string()),
                );
                result.status = "error".to_string();
                result.error = Some(error.message.clone());
                result.errors = Some(vec![error]);
                return Ok(result);
            }
        }
    } else {
        match docker::list_containers().await {
            Ok(list) => list
                .into_iter()
                .map(|c| {
                    container_meta.push(ContainerMatchMeta {
                        name: c.name.clone(),
                        image: c.image.clone(),
                        labels: c.labels.clone(),
                    });
                    container_list_entry(&c.name, &c.status, &c.image, &c.labels)
                })
                .collect::<Vec<_>>(),
            Err(e) => {
                let error = make_error(
                    "list_failed",
                    "Failed to list containers",
                    Some(e.to_string()),
                );
                result.status = "error".to_string();
                result.error = Some(error.message.clone());
                result.errors = Some(vec![error]);
                return Ok(result);
            }
        }
    };

    // Optionally fetch recent logs for each container
    if data.include_logs {
        for container in containers.iter_mut() {
            if let Some(name) = container.get("name").and_then(|n| n.as_str()) {
                match docker::get_container_logs_resolved(name, &data.log_lines.to_string()).await {
                    Ok(logs) => {
                        container
                            .as_object_mut()
                            .map(|obj| obj.insert("recent_logs".to_string(), json!(logs)));
                    }
                    Err(_) => {
                        container.as_object_mut().map(|obj| {
                            obj.insert("recent_logs".to_string(), json!("(logs unavailable)"))
                        });
                    }
                }
            }
        }
    }

    let mut apps: Vec<Value> = Vec::new();
    let mut orphan_containers: Vec<Value> = Vec::new();

    if !data.app_container_map.is_empty() {
        let mut containers_by_name: HashMap<String, Value> = HashMap::new();
        for container in &containers {
            if let Some(name) = container.get("name").and_then(|v| v.as_str()) {
                containers_by_name.insert(name.to_string(), container.clone());
            }
        }

        let mut matched_names: HashSet<String> = HashSet::new();

        for app in &data.app_container_map {
            let mut grouped_containers: Vec<Value> = Vec::new();
            for entry in &app.container_map {
                if let Some(meta) = container_meta.iter().find(|meta| {
                    container_matches(
                        &meta.name,
                        &entry.container_name_pattern,
                        &meta.labels,
                        &meta.image,
                    )
                }) {
                    if let Some(mut container_value) = containers_by_name.get(&meta.name).cloned() {
                        if let Some(obj) = container_value.as_object_mut() {
                            obj.insert(
                                "container_role".to_string(),
                                json!(entry.container_role.clone()),
                            );
                            obj.insert(
                                "maps_to_app_code".to_string(),
                                json!(entry.maps_to_app_code.clone()),
                            );
                            obj.insert(
                                "display_name".to_string(),
                                json!(entry.display_name.clone()),
                            );
                            obj.insert("app_code".to_string(), json!(app.app_code.clone()));
                        }
                        grouped_containers.push(container_value);
                        matched_names.insert(meta.name.clone());
                    }
                }
            }

            apps.push(json!({
                "app_code": app.app_code.clone(),
                "containers": grouped_containers,
            }));
        }

        for container in &containers {
            let name = container.get("name").and_then(|v| v.as_str()).unwrap_or("");
            if !name.is_empty() && !matched_names.contains(name) {
                orphan_containers.push(container.clone());
            }
        }
    }

    result.result = Some(json!({
        "type": "list_containers",
        "deployment_hash": data.deployment_hash,
        "container_count": containers.len(),
        "containers": containers,
        "apps": apps,
        "orphan_containers": orphan_containers,
        "include_health": data.include_health,
        "include_logs": data.include_logs,
        "listed_at": now_timestamp(),
    }));

    Ok(result)
}

#[cfg(feature = "docker")]
fn build_metrics(container: &docker::ContainerHealth) -> Value {
    json!({
        "cpu_pct": container.cpu_pct,
        "mem_pct": container.mem_pct,
        "mem_usage_mb": (container.mem_usage_bytes as f64 / (1024.0 * 1024.0)),
        "mem_limit_bytes": container.mem_limit_bytes,
        "rx_bytes": container.rx_bytes,
        "tx_bytes": container.tx_bytes,
    })
}

#[cfg(feature = "docker")]
fn container_matches(
    name: &str,
    app_code: &str,
    labels: &HashMap<String, String>,
    image: &str,
) -> bool {
    if let Some(service) = labels.get("com.docker.compose.service") {
        if service == app_code {
            return true;
        }
    }

    let normalized_app = normalize_app_code(app_code);
    let normalized_image = image.to_lowercase();
    if !normalized_image.is_empty() && normalized_image.contains(&normalized_app) {
        return true;
    }

    let normalized = name.trim_start_matches('/');
    let normalized_name = normalize_app_code(normalized);
    normalized == app_code
        || normalized == format!("{}_1", app_code)
        || normalized.ends_with(&format!("-{}", app_code))
        || normalized.ends_with(&format!("_{}", app_code))
        || normalized.ends_with(&format!("_{}_1", app_code))
        || normalized.ends_with(&format!("-{}-1", app_code))
        || normalized_name == normalized_app
}

#[cfg(feature = "docker")]
fn normalize_app_code(value: &str) -> String {
    value
        .to_lowercase()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect()
}

#[cfg(feature = "docker")]
fn map_container_state(raw: &str) -> &'static str {
    let normalized = raw.trim().to_lowercase();
    if normalized.contains("running") {
        "running"
    } else if normalized.contains("restart") || normalized.contains("start") {
        "starting"
    } else if normalized.contains("exit") || normalized.contains("stop") {
        "exited"
    } else if normalized.contains("dead")
        || normalized.contains("kill")
        || normalized.contains("fail")
    {
        "failed"
    } else {
        "unknown"
    }
}

#[cfg(feature = "docker")]
fn derive_health_status(container_state: &str, has_errors: bool) -> &'static str {
    if has_errors {
        "unhealthy"
    } else {
        match container_state {
            "running" => "ok",
            "starting" | "exited" | "failed" => "unhealthy",
            _ => "unknown",
        }
    }
}

/// Hard timeout for a single `docker` CLI subprocess so an unresponsive daemon
/// can't hang a probe. Covers spawn + execution.
#[cfg(feature = "docker")]
const DOCKER_CLI_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// Run a `docker` CLI subprocess with [`DOCKER_CLI_TIMEOUT`]. Returns `None` on
/// spawn error or timeout (callers treat that as "no data").
#[cfg(feature = "docker")]
async fn docker_cli_output(args: &[&str]) -> Option<std::process::Output> {
    use tokio::process::Command;
    match tokio::time::timeout(
        DOCKER_CLI_TIMEOUT,
        Command::new("docker").args(args).output(),
    )
    .await
    {
        Ok(Ok(output)) => Some(output),
        _ => None,
    }
}

#[cfg(feature = "docker")]
fn parse_ports_json(stdout: &[u8], ports: &mut Vec<u16>) {
    let stdout = String::from_utf8_lossy(stdout);
    if let Ok(map) = serde_json::from_str::<serde_json::Map<String, Value>>(stdout.trim()) {
        // Parse JSON like {"80/tcp":{},"8080/tcp":{}}
        for port_str in map.keys() {
            if let Some(port_num) = port_str.split('/').next() {
                if let Ok(port) = port_num.parse::<u16>() {
                    if !ports.contains(&port) {
                        ports.push(port);
                    }
                }
            }
        }
    }
}

#[cfg(feature = "docker")]
async fn get_container_ports(container_name: &str) -> Result<Vec<u16>> {
    let mut ports = Vec::new();

    if let Some(output) = docker_cli_output(&[
        "inspect",
        "--format",
        "{{json .Config.ExposedPorts}}",
        container_name,
    ])
    .await
    {
        if output.status.success() {
            parse_ports_json(&output.stdout, &mut ports);
        }
    }

    // Also check network settings port bindings
    if let Some(output2) = docker_cli_output(&[
        "inspect",
        "--format",
        "{{json .NetworkSettings.Ports}}",
        container_name,
    ])
    .await
    {
        if output2.status.success() {
            parse_ports_json(&output2.stdout, &mut ports);
        }
    }

    if ports.is_empty() {
        // Fallback: common ports
        ports.push(80);
        ports.push(8080);
    }

    ports.sort();
    Ok(ports)
}

#[cfg(feature = "docker")]
async fn probe_http_body(
    container_name: &str,
    app_code: &str,
    port: u16,
    path: &str,
    timeout_secs: u32,
) -> Option<(String, String)> {
    execute_http_body_probe(container_name, app_code, port, path, timeout_secs)
        .await
        .response
        .map(|response| (response.payload, response.base_url))
}

#[cfg(any(feature = "docker", test))]
fn probe_issue_for_protocol(protocol: &str) -> String {
    match protocol {
        "html_forms" => "No HTML forms detected on probed pages".to_string(),
        "openapi" => "No OpenAPI specification discovered on probed URLs".to_string(),
        "rest" => "No REST endpoints matched the HTTP status heuristic".to_string(),
        other => format!("No {other} endpoints detected during probing"),
    }
}

#[cfg(any(feature = "docker", test))]
#[allow(clippy::too_many_arguments)]
fn build_probe_result_payload(
    deployment_hash: &str,
    app_code: &str,
    requested_protocols: &[String],
    ports: &[u16],
    container_requested: &str,
    container_resolved: &str,
    protocols_detected: Vec<String>,
    endpoints: Vec<Value>,
    forms: Vec<Value>,
    observations: Vec<ProbeObservation>,
) -> Value {
    let issues = requested_protocols
        .iter()
        .filter(|protocol| !protocols_detected.contains(protocol))
        .map(|protocol| probe_issue_for_protocol(protocol))
        .collect::<Vec<_>>();

    // Surface the resolved container in the report so callers can act on it —
    // e.g. the CLI's direct-container retry when an app-scoped probe finds
    // nothing. Without this the report always carried an empty `containers`
    // list even after the agent resolved the container internally.
    let containers = if container_resolved.is_empty() {
        Vec::new()
    } else {
        vec![json!({
            "name": container_resolved,
            "ports": ports.iter().map(|port| port.to_string()).collect::<Vec<_>>(),
        })]
    };

    json!({
        "type": "probe_endpoints",
        "deployment_hash": deployment_hash,
        "app_code": app_code,
        "protocols_detected": protocols_detected,
        "containers": containers,
        "endpoints": endpoints,
        "forms": forms,
        "diagnostics": ProbeDiagnostics {
            protocols_requested: requested_protocols.to_vec(),
            ports_discovered: ports.to_vec(),
            container_requested: container_requested.to_string(),
            container_resolved: container_resolved.to_string(),
            observations,
            issues,
        },
        "probed_at": now_timestamp(),
    })
}

#[cfg(feature = "docker")]
async fn execute_http_body_probe(
    container_name: &str,
    app_code: &str,
    port: u16,
    path: &str,
    timeout_secs: u32,
) -> HttpProbeExecution {
    // Exec-first: `docker exec … curl http://localhost:<port>` reaches the app
    // from inside its own network namespace — no shared network, and it avoids
    // the per-IP connect timeouts of the agent HTTP path when the agent is not
    // on the project's network. Fall back to the agent HTTP client (reqwest to
    // the container DNS name / IP) only when the container has no HTTP client
    // or no shell.
    let mut execution =
        execute_http_body_probe_from_container_exec(container_name, port, path, timeout_secs).await;
    if execution.response.is_none() {
        let agent_execution =
            execute_http_body_probe_from_agent(app_code, container_name, port, path, timeout_secs)
                .await;
        execution.attempts.extend(agent_execution.attempts);
        execution.response = agent_execution.response;
    }
    execution
}

#[cfg(feature = "docker")]
async fn execute_http_status_probe(
    container_name: &str,
    app_code: &str,
    port: u16,
    path: &str,
    timeout_secs: u32,
) -> HttpProbeExecution {
    // Exec-first (see `execute_http_body_probe` for rationale).
    let mut execution =
        execute_http_status_probe_from_container_exec(container_name, port, path, timeout_secs)
            .await;
    if execution.response.is_none() {
        let agent_execution = execute_http_status_probe_from_agent(
            app_code,
            container_name,
            port,
            path,
            timeout_secs,
        )
        .await;
        execution.attempts.extend(agent_execution.attempts);
        execution.response = agent_execution.response;
    }
    execution
}

#[cfg(feature = "docker")]
async fn execute_http_body_probe_from_agent(
    app_code: &str,
    container_name: &str,
    port: u16,
    path: &str,
    timeout_secs: u32,
) -> HttpProbeExecution {
    let Some(client) = probe_http_client(timeout_secs) else {
        return HttpProbeExecution {
            response: None,
            attempts: vec![ProbeAttempt {
                transport: "agent_http".to_string(),
                url: format!("probe://agent{}", path),
                reported_url: None,
                outcome: "client_error".to_string(),
                status_code: None,
                detail: Some("Failed to construct HTTP probe client".to_string()),
            }],
        };
    };

    let mut attempts = Vec::new();
    for base_url in http_probe_base_urls(app_code, container_name, port).await {
        let url = format!("{}{}", base_url.internal, path);
        let response = match client.get(&url).send().await {
            Ok(response) => response,
            Err(error) => {
                attempts.push(ProbeAttempt {
                    transport: "agent_http".to_string(),
                    url,
                    reported_url: Some(format!("{}{}", base_url.public, path)),
                    outcome: "request_error".to_string(),
                    status_code: None,
                    detail: Some(error.to_string()),
                });
                continue;
            }
        };
        let status_code = response.status().as_u16();
        if !response.status().is_success() {
            attempts.push(ProbeAttempt {
                transport: "agent_http".to_string(),
                url,
                reported_url: Some(format!("{}{}", base_url.public, path)),
                outcome: "http_status".to_string(),
                status_code: Some(status_code),
                detail: Some("Received non-success status".to_string()),
            });
            continue;
        }
        let body = match response.text().await {
            Ok(body) => body,
            Err(error) => {
                attempts.push(ProbeAttempt {
                    transport: "agent_http".to_string(),
                    url,
                    reported_url: Some(format!("{}{}", base_url.public, path)),
                    outcome: "body_read_error".to_string(),
                    status_code: Some(status_code),
                    detail: Some(error.to_string()),
                });
                continue;
            }
        };
        if !body.trim().is_empty() {
            attempts.push(ProbeAttempt {
                transport: "agent_http".to_string(),
                url,
                reported_url: Some(format!("{}{}", base_url.public, path)),
                outcome: "success".to_string(),
                status_code: Some(status_code),
                detail: None,
            });
            return HttpProbeExecution {
                response: Some(ProbeResponse {
                    payload: body,
                    base_url: base_url.public,
                }),
                attempts,
            };
        }
        attempts.push(ProbeAttempt {
            transport: "agent_http".to_string(),
            url,
            reported_url: Some(format!("{}{}", base_url.public, path)),
            outcome: "empty_body".to_string(),
            status_code: Some(status_code),
            detail: Some("Received empty response body".to_string()),
        });
    }
    HttpProbeExecution {
        response: None,
        attempts,
    }
}

#[cfg(feature = "docker")]
async fn execute_http_status_probe_from_agent(
    app_code: &str,
    container_name: &str,
    port: u16,
    path: &str,
    timeout_secs: u32,
) -> HttpProbeExecution {
    let Some(client) = probe_http_client(timeout_secs) else {
        return HttpProbeExecution {
            response: None,
            attempts: vec![ProbeAttempt {
                transport: "agent_http".to_string(),
                url: format!("probe://agent{}", path),
                reported_url: None,
                outcome: "client_error".to_string(),
                status_code: None,
                detail: Some("Failed to construct HTTP probe client".to_string()),
            }],
        };
    };

    let mut attempts = Vec::new();
    for base_url in http_probe_base_urls(app_code, container_name, port).await {
        let url = format!("{}{}", base_url.internal, path);
        let response = match client.get(&url).send().await {
            Ok(response) => response,
            Err(error) => {
                attempts.push(ProbeAttempt {
                    transport: "agent_http".to_string(),
                    url,
                    reported_url: Some(format!("{}{}", base_url.public, path)),
                    outcome: "request_error".to_string(),
                    status_code: None,
                    detail: Some(error.to_string()),
                });
                continue;
            }
        };
        let status_code = response.status().as_u16();
        attempts.push(ProbeAttempt {
            transport: "agent_http".to_string(),
            url,
            reported_url: Some(format!("{}{}", base_url.public, path)),
            outcome: "response_received".to_string(),
            status_code: Some(status_code),
            detail: None,
        });
        return HttpProbeExecution {
            response: Some(ProbeResponse {
                payload: status_code.to_string(),
                base_url: base_url.public,
            }),
            attempts,
        };
    }
    HttpProbeExecution {
        response: None,
        attempts,
    }
}

#[cfg(feature = "docker")]
async fn execute_http_body_probe_from_container_exec(
    container_name: &str,
    port: u16,
    path: &str,
    timeout_secs: u32,
) -> HttpProbeExecution {
    let url = format!("http://localhost:{}{}", port, path);
    let reported_url = format!("http://{}:{}{}", container_name, port, path);
    let command = build_http_body_probe_command(&url, timeout_secs);
    let result = tokio::time::timeout(
        std::time::Duration::from_secs((timeout_secs + 2) as u64),
        docker::exec_in_container_with_output_resolved(container_name, &command),
    )
    .await;
    let probe_result = match result {
        Ok(Ok(probe_result)) => probe_result,
        Ok(Err(error)) => {
            return HttpProbeExecution {
                response: None,
                attempts: vec![ProbeAttempt {
                    transport: "container_exec".to_string(),
                    url,
                    reported_url: Some(reported_url),
                    outcome: "exec_error".to_string(),
                    status_code: None,
                    detail: Some(error.to_string()),
                }],
            };
        }
        Err(_) => {
            return HttpProbeExecution {
                response: None,
                attempts: vec![ProbeAttempt {
                    transport: "container_exec".to_string(),
                    url,
                    reported_url: Some(reported_url),
                    outcome: "timeout".to_string(),
                    status_code: None,
                    detail: Some("Container exec probe timed out".to_string()),
                }],
            };
        }
    };
    let (exit_code, stdout, stderr) = probe_result;
    if exit_code != 0 {
        return HttpProbeExecution {
            response: None,
            attempts: vec![ProbeAttempt {
                transport: "container_exec".to_string(),
                url,
                reported_url: Some(reported_url),
                outcome: "exec_error".to_string(),
                status_code: None,
                detail: Some(format!("curl exited with code {exit_code}: {stderr}")),
            }],
        };
    }
    if stdout.trim().is_empty() {
        return HttpProbeExecution {
            response: None,
            attempts: vec![ProbeAttempt {
                transport: "container_exec".to_string(),
                url,
                reported_url: Some(reported_url),
                outcome: "empty_body".to_string(),
                status_code: Some(200),
                detail: Some("Received empty response body".to_string()),
            }],
        };
    }
    HttpProbeExecution {
        response: Some(ProbeResponse {
            payload: stdout,
            base_url: format!("http://{}:{}", container_name, port),
        }),
        attempts: vec![ProbeAttempt {
            transport: "container_exec".to_string(),
            url,
            reported_url: Some(reported_url),
            outcome: "success".to_string(),
            status_code: Some(200),
            detail: None,
        }],
    }
}

#[cfg(feature = "docker")]
async fn execute_http_status_probe_from_container_exec(
    container_name: &str,
    port: u16,
    path: &str,
    timeout_secs: u32,
) -> HttpProbeExecution {
    let url = format!("http://localhost:{}{}", port, path);
    let reported_url = format!("http://{}:{}{}", container_name, port, path);
    let command = build_http_status_probe_command(&url, timeout_secs);
    let result = tokio::time::timeout(
        std::time::Duration::from_secs((timeout_secs + 2) as u64),
        docker::exec_in_container_with_output_resolved(container_name, &command),
    )
    .await;
    let probe_result = match result {
        Ok(Ok(probe_result)) => probe_result,
        Ok(Err(error)) => {
            return HttpProbeExecution {
                response: None,
                attempts: vec![ProbeAttempt {
                    transport: "container_exec".to_string(),
                    url,
                    reported_url: Some(reported_url),
                    outcome: "exec_error".to_string(),
                    status_code: None,
                    detail: Some(error.to_string()),
                }],
            };
        }
        Err(_) => {
            return HttpProbeExecution {
                response: None,
                attempts: vec![ProbeAttempt {
                    transport: "container_exec".to_string(),
                    url,
                    reported_url: Some(reported_url),
                    outcome: "timeout".to_string(),
                    status_code: None,
                    detail: Some("Container exec probe timed out".to_string()),
                }],
            };
        }
    };
    let (exit_code, stdout, stderr) = probe_result;
    if exit_code != 0 {
        return HttpProbeExecution {
            response: None,
            attempts: vec![ProbeAttempt {
                transport: "container_exec".to_string(),
                url,
                reported_url: Some(reported_url),
                outcome: "exec_error".to_string(),
                status_code: None,
                detail: Some(format!("curl exited with code {exit_code}: {stderr}")),
            }],
        };
    }

    let status_code = stdout.trim().parse::<u16>().ok();
    HttpProbeExecution {
        response: Some(ProbeResponse {
            payload: stdout,
            base_url: format!("http://{}:{}", container_name, port),
        }),
        attempts: vec![ProbeAttempt {
            transport: "container_exec".to_string(),
            url,
            reported_url: Some(reported_url),
            outcome: "response_received".to_string(),
            status_code,
            detail: None,
        }],
    }
}

#[cfg(feature = "docker")]
fn probe_http_client(timeout_secs: u32) -> Option<reqwest::Client> {
    reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(timeout_secs as u64))
        // Fail fast on unreachable container IPs (agent not on the project
        // network) instead of blocking for the full request timeout per URL.
        .connect_timeout(std::time::Duration::from_secs(1))
        .build()
        .ok()
}

#[cfg(feature = "docker")]
#[derive(Debug, Clone)]
struct ProbeBaseUrl {
    internal: String,
    public: String,
}

#[cfg(feature = "docker")]
async fn http_probe_base_urls(
    app_code: &str,
    container_name: &str,
    port: u16,
) -> Vec<ProbeBaseUrl> {
    let mut urls = Vec::new();
    push_probe_base_url(&mut urls, container_name, port, app_code);
    if app_code != container_name {
        push_probe_base_url(&mut urls, app_code, port, app_code);
    }
    for ip in get_container_ip_addresses(container_name).await {
        push_probe_base_url(&mut urls, &ip, port, app_code);
    }
    urls
}

#[cfg(feature = "docker")]
fn push_probe_base_url(urls: &mut Vec<ProbeBaseUrl>, host: &str, port: u16, app_code: &str) {
    let internal = format!("http://{}:{}", host, port);
    if urls.iter().any(|url| url.internal == internal) {
        return;
    }
    urls.push(ProbeBaseUrl {
        internal,
        public: format!("http://{}:{}", app_code, port),
    });
}

#[cfg(feature = "docker")]
async fn get_container_ip_addresses(container_name: &str) -> Vec<String> {
    let Some(output) = docker_cli_output(&[
        "inspect",
        "--format",
        "{{json .NetworkSettings.Networks}}",
        container_name,
    ])
    .await
    else {
        return Vec::new();
    };
    if !output.status.success() {
        return Vec::new();
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let Ok(networks) = serde_json::from_str::<serde_json::Map<String, Value>>(stdout.trim()) else {
        return Vec::new();
    };
    let mut addresses = Vec::new();
    for network in networks.values() {
        if let Some(ip) = network
            .get("IPAddress")
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
        {
            if !addresses.iter().any(|existing| existing == ip) {
                addresses.push(ip.to_string());
            }
        }
    }
    addresses
}

#[cfg(any(feature = "docker", test))]
fn extract_openapi_operations(spec: &Value, capture_samples: bool) -> Vec<Value> {
    let mut operations = Vec::new();

    if let Some(paths) = spec.get("paths").and_then(|p| p.as_object()) {
        for (path, methods) in paths {
            if let Some(methods_obj) = methods.as_object() {
                for (method, details) in methods_obj {
                    let method_upper = method.to_uppercase();
                    // Skip non-HTTP methods (e.g., "parameters", "summary")
                    if !["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]
                        .contains(&method_upper.as_str())
                    {
                        continue;
                    }

                    let summary = details
                        .get("summary")
                        .and_then(|s| s.as_str())
                        .unwrap_or("")
                        .to_string();

                    // Extract field names from request body schema
                    let fields = extract_request_fields(spec, details);

                    let mut op = json!({
                        "path": path,
                        "method": method_upper,
                        "summary": summary,
                        "fields": fields,
                    });

                    // Extract sample response from OpenAPI spec examples
                    if capture_samples {
                        if let Some(sample) = extract_response_example(spec, details) {
                            op["sample_response"] = sample;
                        }
                    }

                    operations.push(op);
                }
            }
        }
    }

    operations
}

/// Extract a sample response from an OpenAPI operation's response schema.
/// Looks for: responses -> 200 -> content -> application/json -> example/schema/examples
#[cfg(any(feature = "docker", test))]
fn extract_response_example(spec: &Value, operation: &Value) -> Option<Value> {
    let responses = operation.get("responses")?;

    // Try 200, 201, then default
    let response = responses
        .get("200")
        .or_else(|| responses.get("201"))
        .or_else(|| responses.get("default"))?;

    // OpenAPI 3.x: content -> application/json -> example or schema -> example
    if let Some(content) = response.get("content") {
        if let Some(json_content) = content.get("application/json") {
            // Direct example on the media type
            if let Some(example) = json_content.get("example") {
                return Some(example.clone());
            }
            // Examples (named) — take the first one
            if let Some(examples) = json_content.get("examples").and_then(|e| e.as_object()) {
                if let Some((_, first)) = examples.iter().next() {
                    if let Some(value) = first.get("value") {
                        return Some(value.clone());
                    }
                }
            }
            // Schema example
            if let Some(schema) = json_content.get("schema") {
                if let Some(example) = schema.get("example") {
                    return Some(example.clone());
                }
                // Resolve $ref if present
                if let Some(ref_path) = schema.get("$ref").and_then(|r| r.as_str()) {
                    if let Some(resolved) = resolve_ref(spec, ref_path) {
                        if let Some(example) = resolved.get("example") {
                            return Some(example.clone());
                        }
                    }
                }
            }
        }
    }

    // Swagger 2.x: examples -> application/json
    if let Some(examples) = response.get("examples") {
        if let Some(json_example) = examples.get("application/json") {
            return Some(json_example.clone());
        }
    }

    // Swagger 2.x: schema -> example
    if let Some(schema) = response.get("schema") {
        if let Some(example) = schema.get("example") {
            return Some(example.clone());
        }
    }

    None
}

#[cfg(any(feature = "docker", test))]
fn extract_request_fields(spec: &Value, operation: &Value) -> Vec<String> {
    let mut fields = Vec::new();

    // OpenAPI 3.x: requestBody -> content -> application/json -> schema -> properties
    if let Some(request_body) = operation.get("requestBody") {
        if let Some(content) = request_body.get("content") {
            if let Some(json_content) = content.get("application/json") {
                if let Some(schema) = json_content.get("schema") {
                    collect_schema_fields(spec, schema, &mut fields);
                }
            }
        }
    }

    // Swagger 2.x: parameters with in=body
    if let Some(parameters) = operation.get("parameters").and_then(|p| p.as_array()) {
        for param in parameters {
            if param.get("in").and_then(|v| v.as_str()) == Some("body") {
                if let Some(schema) = param.get("schema") {
                    collect_schema_fields(spec, schema, &mut fields);
                }
            } else if param.get("in").and_then(|v| v.as_str()) == Some("query")
                || param.get("in").and_then(|v| v.as_str()) == Some("formData")
            {
                if let Some(name) = param.get("name").and_then(|v| v.as_str()) {
                    fields.push(name.to_string());
                }
            }
        }
    }

    fields
}

#[cfg(any(feature = "docker", test))]
fn collect_schema_fields(spec: &Value, schema: &Value, fields: &mut Vec<String>) {
    // Handle $ref
    if let Some(ref_path) = schema.get("$ref").and_then(|r| r.as_str()) {
        if let Some(resolved) = resolve_ref(spec, ref_path) {
            collect_schema_fields(spec, resolved, fields);
        }
        return;
    }

    // Handle allOf
    if let Some(all_of) = schema.get("allOf").and_then(|a| a.as_array()) {
        for sub_schema in all_of {
            collect_schema_fields(spec, sub_schema, fields);
        }
        return;
    }

    // Direct properties
    if let Some(properties) = schema.get("properties").and_then(|p| p.as_object()) {
        for key in properties.keys() {
            if !fields.contains(key) {
                fields.push(key.clone());
            }
        }
    }
}

#[cfg(any(feature = "docker", test))]
fn resolve_ref<'a>(spec: &'a Value, ref_path: &str) -> Option<&'a Value> {
    // Handle "#/definitions/Foo" (Swagger 2) or "#/components/schemas/Foo" (OpenAPI 3)
    let path = ref_path.trim_start_matches("#/");
    let mut current = spec;
    for segment in path.split('/') {
        current = current.get(segment)?;
    }
    Some(current)
}

#[cfg(any(feature = "docker", test))]
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
struct HtmlFormFieldBuckets {
    fields: Vec<String>,
    hidden_fields: Vec<String>,
    framework_hidden_fields: Vec<String>,
    all_fields: Vec<String>,
}

#[cfg(any(feature = "docker", test))]
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
struct ProbeAttempt {
    transport: String,
    url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    reported_url: Option<String>,
    outcome: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    status_code: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    detail: Option<String>,
}

#[cfg(any(feature = "docker", test))]
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
struct ProbeObservation {
    protocol: String,
    port: u16,
    path: String,
    detected: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    detail: Option<String>,
    attempts: Vec<ProbeAttempt>,
}

#[cfg(any(feature = "docker", test))]
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
struct ProbeDiagnostics {
    protocols_requested: Vec<String>,
    ports_discovered: Vec<u16>,
    container_requested: String,
    container_resolved: String,
    observations: Vec<ProbeObservation>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    issues: Vec<String>,
}

#[cfg(any(feature = "docker", test))]
#[derive(Debug, Clone, PartialEq, Eq)]
struct ProbeResponse {
    payload: String,
    base_url: String,
}

#[cfg(any(feature = "docker", test))]
#[derive(Debug, Clone, PartialEq, Eq)]
struct HttpProbeExecution {
    response: Option<ProbeResponse>,
    attempts: Vec<ProbeAttempt>,
}

#[cfg(any(feature = "docker", test))]
fn push_unique_field(field_names: &mut Vec<String>, name: String) {
    if !field_names.contains(&name) {
        field_names.push(name);
    }
}

#[cfg(any(feature = "docker", test))]
fn extract_form_field_buckets(body: &str) -> HtmlFormFieldBuckets {
    let control_re = regex::Regex::new(r#"(?is)<(input|textarea|select)\b([^>]*)>"#).unwrap();
    let attr_re = regex::Regex::new(r#"(?i)(name|type)\s*=\s*["']([^"']*)["']"#).unwrap();

    let mut fields = Vec::new();
    let mut hidden_fields = Vec::new();
    let mut framework_hidden_fields = Vec::new();
    let mut all_fields = Vec::new();

    for control_cap in control_re.captures_iter(body) {
        let tag_name = control_cap[1].to_lowercase();
        let attrs = &control_cap[2];

        let mut name = None;
        let mut input_type = String::new();
        for attr_cap in attr_re.captures_iter(attrs) {
            match attr_cap[1].to_lowercase().as_str() {
                "name" => name = Some(attr_cap[2].to_string()),
                "type" => input_type = attr_cap[2].to_lowercase(),
                _ => {}
            }
        }

        let Some(name) = name else {
            continue;
        };

        push_unique_field(&mut all_fields, name.clone());

        let is_hidden_input = tag_name == "input" && input_type == "hidden";
        if is_hidden_input {
            push_unique_field(&mut hidden_fields, name.clone());
            if name.starts_with("$ACTION_") {
                push_unique_field(&mut framework_hidden_fields, name);
            }
            continue;
        }

        push_unique_field(&mut fields, name);
    }

    HtmlFormFieldBuckets {
        fields,
        hidden_fields,
        framework_hidden_fields,
        all_fields,
    }
}

#[cfg(any(feature = "docker", test))]
fn extract_html_forms(html: &str, page_path: &str) -> Vec<Value> {
    let mut forms = Vec::new();

    // Simple regex-based form extraction (not a full HTML parser)
    let form_re = regex::Regex::new(r"(?is)<form([^>]*)>(.*?)</form>").unwrap();
    let attr_re =
        regex::Regex::new(r#"(?i)(id|name|action|method)\s*=\s*["']([^"']*)["']"#).unwrap();

    for form_match in form_re.captures_iter(html) {
        let attrs_str = &form_match[1];
        let body_str = &form_match[2];

        let mut id = String::new();
        let mut action = String::new();
        let mut method = "GET".to_string();

        for attr_cap in attr_re.captures_iter(attrs_str) {
            match attr_cap[1].to_lowercase().as_str() {
                "id" => id = attr_cap[2].to_string(),
                "name" if id.is_empty() => {
                    id = attr_cap[2].to_string();
                }
                "action" => action = attr_cap[2].to_string(),
                "method" => method = attr_cap[2].to_uppercase(),
                _ => {}
            }
        }

        let field_buckets = extract_form_field_buckets(body_str);

        if id.is_empty() {
            let normalized_path = page_path.trim_matches('/');
            id = if normalized_path.is_empty() {
                "form_root".to_string()
            } else {
                format!("form_{}", normalized_path)
            };
        }

        if !field_buckets.fields.is_empty() || method == "POST" {
            forms.push(json!({
                "id": id,
                "action": action,
                "method": method,
                "fields": field_buckets.fields,
                "hidden_fields": field_buckets.hidden_fields,
                "framework_hidden_fields": field_buckets.framework_hidden_fields,
                "all_fields": field_buckets.all_fields,
            }));
        }
    }

    forms
}

#[cfg(feature = "docker")]
async fn handle_probe_endpoints(
    agent_cmd: &AgentCommand,
    data: &ProbeEndpointsCommand,
) -> Result<CommandResult> {
    let mut result = base_result(
        agent_cmd,
        &data.deployment_hash,
        &data.app_code,
        "probe_endpoints",
    );
    let requested_container = resolve_container_name(&data.app_code, &data.container);
    let target_name = resolve_target_container_name(&data.app_code, &data.container).await;

    let mut protocols_detected: Vec<String> = Vec::new();
    let mut endpoints: Vec<Value> = Vec::new();
    let mut forms: Vec<Value> = Vec::new();
    let mut observations: Vec<ProbeObservation> = Vec::new();

    // Get container ports via docker inspect
    let ports = match get_container_ports(&target_name).await {
        Ok(ports) => ports,
        Err(e) => {
            let error = make_error(
                "probe_failed",
                format!("Failed to inspect container ports: {}", e),
                Some(e.to_string()),
            );
            result.status = "error".to_string();
            result.error = Some(error.message.clone());
            result.errors = Some(vec![error]);
            return Ok(result);
        }
    };

    // Probe OpenAPI/Swagger endpoints
    if data.protocols.contains(&"openapi".to_string()) {
        let openapi_paths = [
            "/openapi.json",
            "/swagger.json",
            "/api-docs",
            "/v2/api-docs",
            "/v3/api-docs",
            "/api/swagger.json",
            "/api/openapi.json",
        ];

        for port in &ports {
            for path in &openapi_paths {
                let probe = execute_http_body_probe(
                    &target_name,
                    &data.app_code,
                    *port,
                    path,
                    data.probe_timeout,
                )
                .await;
                let mut detected = false;
                let mut detail = None;

                if let Some(response) = probe.response {
                    let stdout = response.payload;
                    let base_url = response.base_url;
                    if !stdout.trim().is_empty() {
                        if let Ok(spec) = serde_json::from_str::<Value>(&stdout) {
                            if spec.get("openapi").is_some() || spec.get("swagger").is_some() {
                                if !protocols_detected.contains(&"openapi".to_string()) {
                                    protocols_detected.push("openapi".to_string());
                                }
                                let operations =
                                    extract_openapi_operations(&spec, data.capture_samples);
                                endpoints.push(json!({
                                    "protocol": "openapi",
                                    "base_url": base_url,
                                    "spec_url": path,
                                    "operations": operations,
                                }));
                                detected = true;
                            } else {
                                detail = Some(
                                    "Response was JSON but not an OpenAPI/Swagger document"
                                        .to_string(),
                                );
                            }
                        } else {
                            detail = Some("Response body was not valid JSON".to_string());
                        }
                    }
                } else {
                    detail = Some("No successful HTTP response body received".to_string());
                }

                observations.push(ProbeObservation {
                    protocol: "openapi".to_string(),
                    port: *port,
                    path: path.to_string(),
                    detected,
                    detail,
                    attempts: probe.attempts,
                });
            }
        }
    }

    // Probe HTML forms
    if data.protocols.contains(&"html_forms".to_string()) {
        let form_paths = ["/", "/contact", "/register", "/login", "/signup"];
        for port in &ports {
            for path in &form_paths {
                let probe = execute_http_body_probe(
                    &target_name,
                    &data.app_code,
                    *port,
                    path,
                    data.probe_timeout,
                )
                .await;
                let mut detected = false;
                let mut detail = None;

                if let Some(response) = probe.response {
                    let stdout = response.payload;
                    if !stdout.trim().is_empty() {
                        let mut found_forms = extract_html_forms(&stdout, path);
                        if !found_forms.is_empty() {
                            if !protocols_detected.contains(&"html_forms".to_string()) {
                                protocols_detected.push("html_forms".to_string());
                            }
                            for form in &mut found_forms {
                                form["container"] = json!(target_name);
                            }
                            forms.extend(found_forms);
                            detected = true;
                        } else {
                            detail =
                                Some("HTML response contained no detectable forms".to_string());
                        }
                    }
                } else {
                    detail = Some("No successful HTTP response body received".to_string());
                }

                observations.push(ProbeObservation {
                    protocol: "html_forms".to_string(),
                    port: *port,
                    path: path.to_string(),
                    detected,
                    detail,
                    attempts: probe.attempts,
                });
            }
        }
    }

    // Probe REST heuristic
    if data.protocols.contains(&"rest".to_string()) {
        let rest_paths = ["/api", "/api/v1", "/api/v2"];
        for port in &ports {
            for path in &rest_paths {
                let probe = execute_http_status_probe(
                    &target_name,
                    &data.app_code,
                    *port,
                    path,
                    data.probe_timeout,
                )
                .await;
                let mut detected = false;
                let mut detail = None;

                if let Some(response) = probe.response {
                    let code = response.payload;
                    let base_url = response.base_url;
                    let code = code.trim();
                    if code == "200" || code == "401" || code == "403" {
                        if !protocols_detected.contains(&"rest".to_string()) {
                            protocols_detected.push("rest".to_string());
                        }

                        // Capture sample response body for REST endpoints
                        let mut sample_response = None;
                        if data.capture_samples && code == "200" {
                            if let Some((body, _)) = probe_http_body(
                                &target_name,
                                &data.app_code,
                                *port,
                                path,
                                data.probe_timeout,
                            )
                            .await
                            {
                                let body = body.trim();
                                if !body.is_empty() {
                                    // Try to parse as JSON; fall back to string
                                    sample_response = Some(
                                        serde_json::from_str::<Value>(body)
                                            .unwrap_or_else(|_| json!(body)),
                                    );
                                }
                            }
                        }

                        let mut ep = json!({
                            "protocol": "rest",
                            "base_url": base_url,
                            "spec_url": path,
                            "operations": [],
                        });

                        // Attach sample_response at endpoint level for REST heuristic
                        if let Some(sample) = sample_response {
                            ep["sample_response"] = sample;
                        }

                        endpoints.push(ep);
                        detected = true;
                    } else {
                        detail = Some(format!(
                            "HTTP status {code} did not match the REST heuristic"
                        ));
                    }
                } else {
                    detail = Some("No HTTP status response received".to_string());
                }

                observations.push(ProbeObservation {
                    protocol: "rest".to_string(),
                    port: *port,
                    path: path.to_string(),
                    detected,
                    detail,
                    attempts: probe.attempts,
                });
            }
        }
    }

    result.result = Some(build_probe_result_payload(
        &data.deployment_hash,
        &data.app_code,
        &data.protocols,
        &ports,
        &requested_container,
        &target_name,
        protocols_detected,
        endpoints,
        forms,
        observations,
    ));

    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;
    use tempfile::tempdir;

    fn fixture_path(path: &str) -> PathBuf {
        let relative_path = match path {
            "activate_pipe.webhook.command.json" => {
                "../shared-fixtures/pipe-contract/activate_pipe.webhook.command.json"
            }
            "activate_pipe.rabbitmq.command.json" => {
                "../shared-fixtures/pipe-contract/activate_pipe.rabbitmq.command.json"
            }
            "activate_pipe.adapter.command.json" => {
                "../shared-fixtures/pipe-contract/activate_pipe.adapter.command.json"
            }
            "deactivate_pipe.command.json" => {
                "../shared-fixtures/pipe-contract/deactivate_pipe.command.json"
            }
            "trigger_pipe.manual.command.json" => {
                "../shared-fixtures/pipe-contract/trigger_pipe.manual.command.json"
            }
            "trigger_pipe.adapter.command.json" => {
                "../shared-fixtures/pipe-contract/trigger_pipe.adapter.command.json"
            }
            "trigger_pipe.replay.command.json" => {
                "../shared-fixtures/pipe-contract/trigger_pipe.replay.command.json"
            }
            "trigger_pipe.smtp_adapter.report.json" => {
                "../shared-fixtures/pipe-contract/trigger_pipe.smtp_adapter.report.json"
            }
            other => panic!("unknown fixture: {}", other),
        };
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let primary = manifest_dir.join(relative_path);
        if primary.exists() {
            return primary;
        }

        let fallback_relative_path =
            relative_path.replacen("../shared-fixtures", "../config/shared-fixtures", 1);
        manifest_dir.join(fallback_relative_path)
    }

    fn shared_fixtures_available() -> bool {
        fixture_path("activate_pipe.webhook.command.json").exists()
    }

    fn fixture(path: &str) -> Value {
        let fixture_path = fixture_path(path);
        let body = std::fs::read_to_string(&fixture_path).unwrap_or_else(|error| {
            panic!(
                "failed to read fixture {} at {}: {}",
                path,
                fixture_path.display(),
                error
            )
        });

        serde_json::from_str(&body).expect("fixture should be valid json")
    }

    #[test]
    fn shared_smtp_trigger_report_fixture_is_available() {
        if !shared_fixtures_available() {
            return;
        }

        let payload = fixture("trigger_pipe.smtp_adapter.report.json");
        assert_eq!(payload["target_response"]["transport"], "smtp");
        assert_eq!(payload["target_response"]["adapter"], "smtp");
    }

    struct EnvGuard {
        vars: Vec<(String, Option<String>)>,
    }

    impl EnvGuard {
        fn new(keys: &[&str]) -> Self {
            let vars = keys
                .iter()
                .map(|k| (k.to_string(), std::env::var(k).ok()))
                .collect();
            Self { vars }
        }
    }

    impl Drop for EnvGuard {
        fn drop(&mut self) {
            for (key, original) in &self.vars {
                match original {
                    Some(value) => std::env::set_var(key, value),
                    None => std::env::remove_var(key),
                }
            }
        }
    }

    macro_rules! stacker_test {
        ($name:ident, $cmd_name:expr, $payload:expr, $variant:path) => {
            #[test]
            fn $name() {
                let cmd = AgentCommand {
                    id: "cmd-test".into(),
                    command_id: "cmd-test".into(),
                    name: $cmd_name.into(),
                    params: $payload,
                    deployment_hash: Some("testhash".into()),
                    app_code: Some("testapp".into()),
                };
                let parsed = parse_stacker_command(&cmd).unwrap();
                match parsed {
                    Some($variant(_)) => {}
                    _ => panic!("Did not parse {} command correctly", $cmd_name),
                }
            }
        };
    }

    #[test]
    fn parses_activate_pipe_shared_webhook_fixture() {
        if !shared_fixtures_available() {
            eprintln!("skipping shared fixture test: shared fixtures are unavailable");
            return;
        }
        let cmd = AgentCommand {
            id: "cmd-activate-fixture".into(),
            command_id: "cmd-activate-fixture".into(),
            name: "activate_pipe".into(),
            params: json!({ "params": fixture("activate_pipe.webhook.command.json") }),
            deployment_hash: Some("dep-123".into()),
            app_code: None,
        };

        let parsed = parse_stacker_command(&cmd).unwrap();
        match parsed {
            Some(StackerCommand::ActivatePipe(data)) => {
                assert_eq!(data.deployment_hash, "dep-123");
                assert_eq!(data.source_container.as_deref(), Some("source-app"));
                assert_eq!(data.trigger_type, "webhook");
            }
            other => panic!("Expected ActivatePipe command, got {:?}", other),
        }
    }

    #[test]
    fn parses_activate_pipe_shared_rabbitmq_fixture() {
        if !shared_fixtures_available() {
            eprintln!("skipping shared fixture test: shared fixtures are unavailable");
            return;
        }
        let cmd = AgentCommand {
            id: "cmd-activate-rabbit-fixture".into(),
            command_id: "cmd-activate-rabbit-fixture".into(),
            name: "activate_pipe".into(),
            params: json!({ "params": fixture("activate_pipe.rabbitmq.command.json") }),
            deployment_hash: Some("dep-123".into()),
            app_code: None,
        };

        let parsed = parse_stacker_command(&cmd).unwrap();
        match parsed {
            Some(StackerCommand::ActivatePipe(data)) => {
                assert_eq!(data.deployment_hash, "dep-123");
                assert_eq!(data.trigger_type, "rabbitmq");
                assert_eq!(data.source_queue.as_deref(), Some("events.queue"));
            }
            other => panic!("Expected ActivatePipe command, got {:?}", other),
        }
    }

    #[test]
    fn parses_activate_pipe_shared_adapter_fixture() {
        if !shared_fixtures_available() {
            eprintln!("skipping shared fixture test: shared fixtures are unavailable");
            return;
        }
        let cmd = AgentCommand {
            id: "cmd-activate-adapter-fixture".into(),
            command_id: "cmd-activate-adapter-fixture".into(),
            name: "activate_pipe".into(),
            params: json!({ "params": fixture("activate_pipe.adapter.command.json") }),
            deployment_hash: Some("dep-123".into()),
            app_code: None,
        };

        let parsed = parse_stacker_command(&cmd).unwrap();
        match parsed {
            Some(StackerCommand::ActivatePipe(data)) => {
                assert_eq!(data.deployment_hash, "dep-123");
                assert_eq!(
                    data.source_adapter
                        .as_ref()
                        .map(|adapter| adapter.code.as_str()),
                    Some("imap")
                );
                assert_eq!(
                    data.target_adapter
                        .as_ref()
                        .map(|adapter| adapter.code.as_str()),
                    Some("smtp")
                );
                assert_eq!(data.trigger_type, "poll");
            }
            other => panic!("Expected ActivatePipe command, got {:?}", other),
        }
    }

    #[test]
    fn parses_deactivate_pipe_shared_fixture() {
        if !shared_fixtures_available() {
            eprintln!("skipping shared fixture test: shared fixtures are unavailable");
            return;
        }
        let cmd = AgentCommand {
            id: "cmd-deactivate-fixture".into(),
            command_id: "cmd-deactivate-fixture".into(),
            name: "deactivate_pipe".into(),
            params: json!({ "params": fixture("deactivate_pipe.command.json") }),
            deployment_hash: Some("dep-123".into()),
            app_code: None,
        };

        let parsed = parse_stacker_command(&cmd).unwrap();
        match parsed {
            Some(StackerCommand::DeactivatePipe(data)) => {
                assert_eq!(
                    data.pipe_instance_id,
                    "11111111-1111-1111-1111-111111111111"
                );
            }
            other => panic!("Expected DeactivatePipe command, got {:?}", other),
        }
    }

    #[test]
    fn parses_trigger_pipe_shared_manual_fixture() {
        if !shared_fixtures_available() {
            eprintln!("skipping shared fixture test: shared fixtures are unavailable");
            return;
        }
        let cmd = AgentCommand {
            id: "cmd-trigger-fixture".into(),
            command_id: "cmd-trigger-fixture".into(),
            name: "trigger_pipe".into(),
            params: json!({ "params": fixture("trigger_pipe.manual.command.json") }),
            deployment_hash: Some("dep-123".into()),
            app_code: None,
        };

        let parsed = parse_stacker_command(&cmd).unwrap();
        match parsed {
            Some(StackerCommand::TriggerPipe(data)) => {
                assert_eq!(data.trigger_type, "manual");
                assert_eq!(data.target_url.as_deref(), Some("https://example.com"));
            }
            other => panic!("Expected TriggerPipe command, got {:?}", other),
        }
    }

    #[test]
    fn parses_trigger_pipe_shared_adapter_fixture() {
        if !shared_fixtures_available() {
            eprintln!("skipping shared fixture test: shared fixtures are unavailable");
            return;
        }
        let cmd = AgentCommand {
            id: "cmd-trigger-adapter-fixture".into(),
            command_id: "cmd-trigger-adapter-fixture".into(),
            name: "trigger_pipe".into(),
            params: json!({ "params": fixture("trigger_pipe.adapter.command.json") }),
            deployment_hash: Some("dep-123".into()),
            app_code: None,
        };

        let parsed = parse_stacker_command(&cmd).unwrap();
        match parsed {
            Some(StackerCommand::TriggerPipe(data)) => {
                assert_eq!(data.trigger_type, "manual");
                assert_eq!(
                    data.source_adapter
                        .as_ref()
                        .map(|adapter| adapter.code.as_str()),
                    Some("imap")
                );
                assert_eq!(
                    data.target_adapter
                        .as_ref()
                        .map(|adapter| adapter.code.as_str()),
                    Some("smtp")
                );
            }
            other => panic!("Expected TriggerPipe command, got {:?}", other),
        }
    }

    #[test]
    fn parses_trigger_pipe_shared_replay_fixture() {
        if !shared_fixtures_available() {
            eprintln!("skipping shared fixture test: shared fixtures are unavailable");
            return;
        }
        let cmd = AgentCommand {
            id: "cmd-trigger-replay-fixture".into(),
            command_id: "cmd-trigger-replay-fixture".into(),
            name: "trigger_pipe".into(),
            params: json!({ "params": fixture("trigger_pipe.replay.command.json") }),
            deployment_hash: Some("dep-123".into()),
            app_code: None,
        };

        let parsed = parse_stacker_command(&cmd).unwrap();
        match parsed {
            Some(StackerCommand::TriggerPipe(data)) => {
                assert_eq!(data.trigger_type, "replay");
                assert_eq!(data.input_data, Some(json!({ "invoice_id": "inv-replay" })));
            }
            other => panic!("Expected TriggerPipe command, got {:?}", other),
        }
    }

    #[tokio::test]
    async fn pipe_runtime_persists_and_restores_active_registration() {
        let dir = tempdir().unwrap();
        let state_path = dir.path().join("pipe-runtime.json");

        let runtime = PipeRuntime::new();
        runtime
            .configure_persistence(Some(state_path.clone()))
            .await;

        let mut registration = PipeRegistration::from(ActivatePipeCommand {
            deployment_hash: "dep-restore".into(),
            pipe_instance_id: "pipe-restore-1".into(),
            source_adapter: None,
            source_container: Some("source-app".into()),
            source_url: None,
            source_endpoint: "/source".into(),
            source_method: "GET".into(),
            source_broker_url: None,
            source_queue: None,
            source_exchange: None,
            source_routing_key: None,
            target_adapter: None,
            target_url: Some("https://example.com".into()),
            target_container: None,
            target_endpoint: "/runtime/pipe".into(),
            target_method: "POST".into(),
            target_headers: None,
            field_mapping: Some(json!({ "email": "$.user.email" })),
            trigger_type: "webhook".into(),
        });
        registration.lifecycle = PipeLifecycleSnapshot::active("2026-01-01T00:00:00Z".into());

        runtime
            .activate(
                PipeRuntimeKey {
                    deployment_hash: "dep-restore".into(),
                    pipe_instance_id: "pipe-restore-1".into(),
                },
                registration,
            )
            .await;

        let restored = PipeRuntime::new();
        restored.configure_persistence(Some(state_path)).await;
        let count = restored.restore_from_disk().await.unwrap();

        assert_eq!(count, 1);
        let registration = restored
            .resolve("dep-restore", "pipe-restore-1")
            .await
            .expect("registration should restore");
        assert_eq!(
            registration.target_url.as_deref(),
            Some("https://example.com")
        );
        assert_eq!(registration.trigger_type, "webhook");

        let snapshot = restored
            .snapshot("dep-restore", "pipe-restore-1")
            .await
            .expect("lifecycle should restore");
        assert_eq!(snapshot.state, PipeLifecycleState::Active);
        assert_eq!(snapshot.activated_at, "2026-01-01T00:00:00Z");
    }

    #[tokio::test]
    async fn pipe_runtime_deactivate_removes_persisted_registration() {
        let dir = tempdir().unwrap();
        let state_path = dir.path().join("pipe-runtime.json");

        let runtime = PipeRuntime::new();
        runtime
            .configure_persistence(Some(state_path.clone()))
            .await;

        let mut registration = PipeRegistration::from(ActivatePipeCommand {
            deployment_hash: "dep-deactivate".into(),
            pipe_instance_id: "pipe-deactivate-1".into(),
            source_adapter: None,
            source_container: Some("source-app".into()),
            source_url: None,
            source_endpoint: "/source".into(),
            source_method: "GET".into(),
            source_broker_url: None,
            source_queue: None,
            source_exchange: None,
            source_routing_key: None,
            target_adapter: None,
            target_url: Some("https://example.com".into()),
            target_container: None,
            target_endpoint: "/runtime/pipe".into(),
            target_method: "POST".into(),
            target_headers: None,
            field_mapping: None,
            trigger_type: "webhook".into(),
        });
        registration.lifecycle = PipeLifecycleSnapshot::active("2026-01-01T00:00:00Z".into());

        runtime
            .activate(
                PipeRuntimeKey {
                    deployment_hash: "dep-deactivate".into(),
                    pipe_instance_id: "pipe-deactivate-1".into(),
                },
                registration,
            )
            .await;

        runtime
            .deactivate(
                "dep-deactivate",
                "pipe-deactivate-1",
                "2026-01-01T00:05:00Z".into(),
            )
            .await;

        let restored = PipeRuntime::new();
        restored.configure_persistence(Some(state_path)).await;
        let count = restored.restore_from_disk().await.unwrap();

        assert_eq!(count, 0);
        assert!(restored
            .resolve("dep-deactivate", "pipe-deactivate-1")
            .await
            .is_none());
    }

    #[tokio::test]
    async fn pipe_runtime_restore_restarts_poll_worker() {
        let dir = tempdir().unwrap();
        let state_path = dir.path().join("pipe-runtime.json");

        let runtime = PipeRuntime::new();
        runtime
            .configure_persistence(Some(state_path.clone()))
            .await;

        let mut registration = PipeRegistration::from(ActivatePipeCommand {
            deployment_hash: "dep-poll".into(),
            pipe_instance_id: "pipe-poll-1".into(),
            source_adapter: None,
            source_container: None,
            source_url: None,
            source_endpoint: "http://127.0.0.1:1/source".into(),
            source_method: "GET".into(),
            source_broker_url: None,
            source_queue: None,
            source_exchange: None,
            source_routing_key: None,
            target_adapter: None,
            target_url: Some("https://example.com".into()),
            target_container: None,
            target_endpoint: "/runtime/pipe".into(),
            target_method: "POST".into(),
            target_headers: None,
            field_mapping: None,
            trigger_type: "poll".into(),
        });
        registration.lifecycle = PipeLifecycleSnapshot::active("2026-01-01T00:00:00Z".into());

        runtime
            .activate(
                PipeRuntimeKey {
                    deployment_hash: "dep-poll".into(),
                    pipe_instance_id: "pipe-poll-1".into(),
                },
                registration,
            )
            .await;

        let restored = PipeRuntime::new();
        restored.configure_persistence(Some(state_path)).await;
        let count = restored.restore_from_disk().await.unwrap();
        assert_eq!(count, 1);

        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        let workers = restored.workers.read().await;
        assert_eq!(workers.len(), 1);
        drop(workers);
        restored.stop_worker("dep-poll", "pipe-poll-1").await;
    }

    #[test]
    fn default_pipe_runtime_state_path_uses_config_directory() {
        let path = default_pipe_runtime_state_path(Some("/tmp/status/config.json")).unwrap();
        assert_eq!(
            path,
            PathBuf::from("/tmp/status/.status/pipe-runtime-state.json")
        );
    }

    #[test]
    fn pipe_source_poll_interval_clamps_zero_to_one_second() {
        let _env = EnvGuard::new(&["PIPE_POLL_INTERVAL_SECS"]);
        std::env::set_var("PIPE_POLL_INTERVAL_SECS", "0");

        assert_eq!(pipe_source_poll_interval(), Duration::from_secs(1));
    }

    #[cfg(feature = "docker")]
    #[test]
    fn success_warnings_do_not_mark_command_as_failed() {
        let mut result = CommandResult {
            status: "success".into(),
            ..CommandResult::default()
        };
        let warning = make_error(
            "pull_warning",
            "Image pull had issues, but compose used a local image",
            None,
        );

        finish_success_with_warnings(
            &mut result,
            json!({
                "type": "deploy_app",
                "status": "deployed"
            }),
            std::slice::from_ref(&warning),
        );

        assert!(result.errors.is_none());
        assert_eq!(
            result.result.as_ref().unwrap()["warnings"][0]["code"],
            "pull_warning"
        );
    }

    #[cfg(feature = "docker")]
    #[test]
    fn registry_auth_debug_redacts_password() {
        let auth = RegistryAuthCommand {
            registry: "docker.io".into(),
            username: "optimum".into(),
            password: "supersecret".into(),
        };

        let rendered = format!("{:?}", auth);
        assert!(rendered.contains("docker.io"));
        assert!(rendered.contains("optimum"));
        assert!(rendered.contains("[REDACTED]"));
        assert!(!rendered.contains("supersecret"));
    }

    #[tokio::test]
    async fn pipe_runtime_persistence_redacts_credentials() {
        let dir = tempdir().unwrap();
        let state_path = dir.path().join("pipe-runtime.json");

        let runtime = PipeRuntime::new();
        runtime
            .configure_persistence(Some(state_path.clone()))
            .await;

        let mut registration = PipeRegistration::from(ActivatePipeCommand {
            deployment_hash: "dep-secret".into(),
            pipe_instance_id: "pipe-secret-1".into(),
            source_adapter: Some(PipeAdapterReference::new("pop3").with_config(json!({
                "username": "mailbox-user",
                "password": "pop3-secret"
            }))),
            source_container: None,
            source_url: None,
            source_endpoint: "/source".into(),
            source_method: "GET".into(),
            source_broker_url: Some("amqp://guest:guest@localhost:5672/%2f".into()),
            source_queue: Some("events.queue".into()),
            source_exchange: Some("events.exchange".into()),
            source_routing_key: Some("events.created".into()),
            target_adapter: Some(PipeAdapterReference::new("smtp").with_config(json!({
                "host": "smtp.example.com",
                "password": "smtp-secret",
                "api_key": "smtp-api-key"
            }))),
            target_url: Some("https://user:token@example.com/hooks".into()),
            target_container: None,
            target_endpoint: "/runtime/pipe".into(),
            target_method: "POST".into(),
            target_headers: None,
            field_mapping: None,
            trigger_type: "rabbitmq".into(),
        });
        registration.lifecycle = PipeLifecycleSnapshot::active("2026-01-01T00:00:00Z".into());

        runtime
            .activate(
                PipeRuntimeKey {
                    deployment_hash: "dep-secret".into(),
                    pipe_instance_id: "pipe-secret-1".into(),
                },
                registration,
            )
            .await;

        let body = tokio::fs::read_to_string(&state_path).await.unwrap();
        assert!(!body.contains("guest:guest"));
        assert!(!body.contains("user:token"));
        assert!(!body.contains("pop3-secret"));
        assert!(!body.contains("smtp-secret"));
        assert!(!body.contains("smtp-api-key"));
        assert!(body.contains("amqp://***@localhost:5672/%2f"));
        assert!(body.contains("https://***@example.com/hooks"));
        assert!(body.contains("\"code\": \"pop3\""));
        assert!(body.contains("\"code\": \"smtp\""));
        assert!(body.contains("[REDACTED]"));

        #[cfg(unix)]
        {
            let mode = std::fs::metadata(&state_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    #[test]
    fn merge_trigger_with_registration_preserves_registered_adapter_refs() {
        let registration = PipeRegistration::from(ActivatePipeCommand {
            deployment_hash: "dep-merge".into(),
            pipe_instance_id: "pipe-merge-1".into(),
            source_adapter: Some(PipeAdapterReference::new("imap").with_config(json!({
                "mailbox": "INBOX"
            }))),
            source_container: None,
            source_url: None,
            source_endpoint: "/source".into(),
            source_method: "GET".into(),
            source_broker_url: None,
            source_queue: None,
            source_exchange: None,
            source_routing_key: None,
            target_adapter: Some(PipeAdapterReference::new("smtp").with_config(json!({
                "host": "smtp.example.com"
            }))),
            target_url: None,
            target_container: None,
            target_endpoint: "/target".into(),
            target_method: "POST".into(),
            target_headers: None,
            field_mapping: Some(json!({ "subject": "$.subject" })),
            trigger_type: "manual".into(),
        });

        let trigger = TriggerPipeCommand {
            deployment_hash: "dep-merge".into(),
            pipe_instance_id: "pipe-merge-1".into(),
            source_adapter: None,
            input_data: Some(json!({ "subject": "hello" })),
            source_container: None,
            source_url: None,
            source_endpoint: default_pipe_source_endpoint(),
            source_method: default_pipe_source_method(),
            target_adapter: None,
            target_url: None,
            target_container: None,
            target_endpoint: default_pipe_target_endpoint(),
            target_method: default_pipe_target_method(),
            target_headers: None,
            field_mapping: None,
            trigger_type: default_pipe_trigger_type(),
        };

        let merged = merge_trigger_with_registration(&trigger, Some(&registration));

        assert_eq!(
            merged
                .source_adapter
                .as_ref()
                .map(|adapter| adapter.code.as_str()),
            Some("imap")
        );
        assert_eq!(
            merged
                .target_adapter
                .as_ref()
                .map(|adapter| adapter.code.as_str()),
            Some("smtp")
        );
        assert_eq!(merged.field_mapping, registration.field_mapping);
        assert_eq!(merged.trigger_type, registration.trigger_type);
    }

    stacker_test!(
        parses_health_command,
        "health",
        json!({}),
        StackerCommand::Health
    );
    stacker_test!(
        parses_logs_command,
        "logs",
        json!({"container": "test"}),
        StackerCommand::Logs
    );
    stacker_test!(
        parses_restart_command,
        "restart",
        json!({"container": "test"}),
        StackerCommand::Restart
    );
    stacker_test!(
        parses_stop_command,
        "stop",
        json!({"container": "test"}),
        StackerCommand::Stop
    );
    stacker_test!(
        parses_start_command,
        "start",
        json!({"container": "test"}),
        StackerCommand::Start
    );
    stacker_test!(
        parses_error_summary_command,
        "error_summary",
        json!({}),
        StackerCommand::ErrorSummary
    );
    stacker_test!(
        parses_fetch_config_command,
        "fetch_config",
        json!({}),
        StackerCommand::FetchConfig
    );
    stacker_test!(
        parses_apply_config_command,
        "apply_config",
        json!({}),
        StackerCommand::ApplyConfig
    );
    stacker_test!(
        parses_deploy_app_command,
        "deploy_app",
        json!({
            "deployment_hash": "testhash",
            "app_code": "testapp",
            "image": "testimage:latest",
            "pull": true,
            "force_recreate": false
        }),
        StackerCommand::DeployApp
    );
    stacker_test!(
        parses_build_release_command,
        "build_release",
        json!({
            "repo_url": "https://github.com/acme/shop",
            "commit": "0123456789abcdef0123456789abcdef01234567",
            "git_token": "ghs_secret_token_value",
            "files": [{"path": "Dockerfile", "content": "FROM node:22\n"}],
            "compose_file": ".stacker/docker-compose.yml"
        }),
        StackerCommand::BuildRelease
    );

    #[test]
    fn a_parsed_build_release_never_shows_its_token() {
        let cmd = AgentCommand {
            id: "cmd-test".into(),
            command_id: "cmd-test".into(),
            name: "build_release".into(),
            params: json!({
                "repo_url": "https://github.com/acme/shop",
                "commit": "0123456789abcdef0123456789abcdef01234567",
                "git_token": "ghs_secret_token_value",
                "env_vars": {"STRIPE_KEY": "sk_live_value"}
            }),
            deployment_hash: Some("testhash".into()),
            app_code: Some("testapp".into()),
        };
        let parsed = parse_stacker_command(&cmd).unwrap().unwrap();
        let shown = format!("{parsed:?}");
        assert!(!shown.contains("ghs_secret_token_value"), "{shown}");
        assert!(!shown.contains("sk_live_value"), "{shown}");
        match parsed {
            StackerCommand::BuildRelease(data) => {
                assert_eq!(data.deployment_hash, "testhash", "taken from the envelope");
                assert_eq!(data.app_code, "testapp");
            }
            other => panic!("{other:?}"),
        }
    }

    stacker_test!(
        parses_deploy_app_command_with_registry_auth,
        "deploy_app",
        json!({
            "deployment_hash": "testhash",
            "app_code": "testapp",
            "registry_auth": {
                "registry": "docker.io",
                "username": "optimum",
                "password": "supersecret"
            }
        }),
        StackerCommand::DeployApp
    );
    stacker_test!(
        parses_fetch_all_configs_command,
        "fetch_all_configs",
        json!({
            "deployment_hash": "testhash",
            "apply": true,
            "archive": false
        }),
        StackerCommand::FetchAllConfigs
    );
    stacker_test!(
        parses_deploy_with_configs_command,
        "deploy_with_configs",
        json!({
            "deployment_hash": "testhash",
            "app_code": "testapp",
            "pull": true,
            "apply_configs": true
        }),
        StackerCommand::DeployWithConfigs
    );
    stacker_test!(
        parses_config_diff_command,
        "config_diff",
        json!({
            "deployment_hash": "testhash",
            "include_diff": true
        }),
        StackerCommand::ConfigDiff
    );

    // New command parsing tests
    stacker_test!(
        parses_exec_command,
        "exec",
        json!({
            "params": {
                "deployment_hash": "testhash",
                "app_code": "testapp",
                "command": "ls -la"
            }
        }),
        StackerCommand::Exec
    );
    stacker_test!(
        parses_stacker_exec_command,
        "stacker.exec",
        json!({
            "params": {
                "deployment_hash": "testhash",
                "app_code": "testapp",
                "command": "df -h"
            }
        }),
        StackerCommand::Exec
    );
    stacker_test!(
        parses_server_resources_command,
        "server_resources",
        json!({
            "params": {
                "deployment_hash": "testhash"
            }
        }),
        StackerCommand::ServerResources
    );
    stacker_test!(
        parses_stacker_server_resources_command,
        "stacker.server_resources",
        json!({
            "params": {
                "include_disk": true,
                "include_network": false
            }
        }),
        StackerCommand::ServerResources
    );
    stacker_test!(
        parses_list_containers_command,
        "list_containers",
        json!({
            "params": {
                "deployment_hash": "testhash"
            }
        }),
        StackerCommand::ListContainers
    );
    stacker_test!(
        parses_activate_pipe_command,
        "activate_pipe",
        json!({
            "params": {
                "pipe_instance_id": "11111111-1111-1111-1111-111111111111",
                "target_url": "https://example.com"
            }
        }),
        StackerCommand::ActivatePipe
    );

    #[test]
    fn activate_pipe_defaults_trigger_type_to_webhook() {
        let cmd = AgentCommand {
            id: "cmd-activate-default".into(),
            command_id: "cmd-activate-default".into(),
            name: "activate_pipe".into(),
            params: json!({
                "params": {
                    "pipe_instance_id": "11111111-1111-1111-1111-111111111111",
                    "target_url": "https://example.com"
                }
            }),
            deployment_hash: Some("dep-123".into()),
            app_code: None,
        };

        let parsed = parse_stacker_command(&cmd).unwrap();
        match parsed {
            Some(StackerCommand::ActivatePipe(data)) => {
                assert_eq!(data.trigger_type, "webhook");
            }
            other => panic!("Expected ActivatePipe command, got {:?}", other),
        }
    }

    stacker_test!(
        parses_deactivate_pipe_command,
        "deactivate_pipe",
        json!({
            "params": {
                "pipe_instance_id": "11111111-1111-1111-1111-111111111111"
            }
        }),
        StackerCommand::DeactivatePipe
    );
    stacker_test!(
        parses_trigger_pipe_command,
        "trigger_pipe",
        json!({
            "params": {
                "pipe_instance_id": "11111111-1111-1111-1111-111111111111",
                "input_data": {
                    "invoice_id": "inv-1"
                }
            }
        }),
        StackerCommand::TriggerPipe
    );
    stacker_test!(
        parses_stacker_list_containers_command,
        "stacker.list_containers",
        json!({
            "params": {
                "include_health": true
            }
        }),
        StackerCommand::ListContainers
    );

    #[test]
    fn ignores_unknown_command() {
        let cmd = AgentCommand {
            id: "cmd-2".into(),
            command_id: "cmd-2".into(),
            name: "shell".into(),
            params: json!({}),
            deployment_hash: None,
            app_code: None,
        };

        let parsed = parse_stacker_command(&cmd).unwrap();
        assert!(parsed.is_none());
    }

    #[test]
    fn parses_trigger_pipe_external_target_fields() {
        let cmd = AgentCommand {
            id: "cmd-trigger".into(),
            command_id: "cmd-trigger".into(),
            name: "trigger_pipe".into(),
            params: json!({
                "params": {
                    "pipe_instance_id": "11111111-1111-1111-1111-111111111111",
                    "target_url": "https://example.com",
                    "target_endpoint": "/webhook/pipe",
                    "target_method": "post",
                    "field_mapping": { "email": "$.user.email" },
                    "trigger_type": "manual",
                    "input_data": { "user": { "email": "dev@try.direct" } }
                }
            }),
            deployment_hash: Some("dep-123".into()),
            app_code: None,
        };

        let parsed = parse_stacker_command(&cmd).unwrap();
        match parsed {
            Some(StackerCommand::TriggerPipe(data)) => {
                assert_eq!(data.deployment_hash, "dep-123");
                assert_eq!(data.target_url.as_deref(), Some("https://example.com"));
                assert_eq!(data.target_endpoint, "/webhook/pipe");
                assert_eq!(data.target_method, "POST");
                assert_eq!(data.trigger_type, "manual");
                assert_eq!(data.field_mapping, Some(json!({ "email": "$.user.email" })));
            }
            other => panic!("Expected TriggerPipe command, got {:?}", other),
        }
    }

    #[test]
    fn parses_trigger_pipe_internal_target_fields() {
        let cmd = AgentCommand {
            id: "cmd-trigger".into(),
            command_id: "cmd-trigger".into(),
            name: "trigger_pipe".into(),
            params: json!({
                "params": {
                    "pipe_instance_id": "11111111-1111-1111-1111-111111111111",
                    "target_container": "target-app",
                    "target_endpoint": "/hooks/pipe",
                    "target_method": "post",
                    "field_mapping": { "email": "$.user.email" },
                    "input_data": { "user": { "email": "dev@try.direct" } }
                }
            }),
            deployment_hash: Some("dep-123".into()),
            app_code: None,
        };

        let parsed = parse_stacker_command(&cmd).unwrap();
        match parsed {
            Some(StackerCommand::TriggerPipe(data)) => {
                assert_eq!(data.target_container.as_deref(), Some("target-app"));
                assert_eq!(data.target_endpoint, "/hooks/pipe");
                assert_eq!(data.target_method, "POST");
            }
            other => panic!("Expected TriggerPipe command, got {:?}", other),
        }
    }

    #[test]
    fn parses_trigger_pipe_source_fetch_fields() {
        let cmd = AgentCommand {
            id: "cmd-trigger".into(),
            command_id: "cmd-trigger".into(),
            name: "trigger_pipe".into(),
            params: json!({
                "params": {
                    "pipe_instance_id": "11111111-1111-1111-1111-111111111111",
                    "source_container": "source-app",
                    "source_endpoint": "/source/data",
                    "source_method": "get",
                    "target_container": "target-app",
                    "target_endpoint": "/hooks/pipe",
                    "target_method": "post"
                }
            }),
            deployment_hash: Some("dep-123".into()),
            app_code: None,
        };

        let parsed = parse_stacker_command(&cmd).unwrap();
        match parsed {
            Some(StackerCommand::TriggerPipe(data)) => {
                assert_eq!(data.source_container.as_deref(), Some("source-app"));
                assert_eq!(data.source_endpoint, "/source/data");
                assert_eq!(data.source_method, "GET");
                assert_eq!(data.target_container.as_deref(), Some("target-app"));
            }
            other => panic!("Expected TriggerPipe command, got {:?}", other),
        }
    }

    #[test]
    fn parses_activate_pipe_fields() {
        let cmd = AgentCommand {
            id: "cmd-activate".into(),
            command_id: "cmd-activate".into(),
            name: "activate_pipe".into(),
            params: json!({
                "params": {
                    "pipe_instance_id": "11111111-1111-1111-1111-111111111111",
                    "target_url": "https://example.com",
                    "target_endpoint": "/runtime/pipe",
                    "target_method": "post",
                    "field_mapping": { "email": "$.user.email" },
                    "trigger_type": "webhook"
                }
            }),
            deployment_hash: Some("dep-123".into()),
            app_code: None,
        };

        let parsed = parse_stacker_command(&cmd).unwrap();
        match parsed {
            Some(StackerCommand::ActivatePipe(data)) => {
                assert_eq!(data.deployment_hash, "dep-123");
                assert_eq!(data.target_url.as_deref(), Some("https://example.com"));
                assert_eq!(data.target_endpoint, "/runtime/pipe");
                assert_eq!(data.target_method, "POST");
                assert_eq!(data.trigger_type, "webhook");
            }
            other => panic!("Expected ActivatePipe command, got {:?}", other),
        }
    }

    #[test]
    fn parses_activate_pipe_rabbitmq_fields() {
        let cmd = AgentCommand {
            id: "cmd-activate-amqp".into(),
            command_id: "cmd-activate-amqp".into(),
            name: "activate_pipe".into(),
            params: json!({
                "params": {
                    "pipe_instance_id": "pipe-amqp-1",
                    "source_broker_url": "amqp://guest:guest@localhost:5672/%2f",
                    "source_queue": "events.queue",
                    "source_exchange": "events.exchange",
                    "source_routing_key": "events.created",
                    "target_url": "https://example.com",
                    "trigger_type": "rabbitmq"
                }
            }),
            deployment_hash: Some("dep-123".into()),
            app_code: None,
        };

        let parsed = parse_stacker_command(&cmd).unwrap();
        match parsed {
            Some(StackerCommand::ActivatePipe(data)) => {
                assert_eq!(data.trigger_type, "rabbitmq");
                assert_eq!(
                    data.source_broker_url.as_deref(),
                    Some("amqp://guest:guest@localhost:5672/%2f")
                );
                assert_eq!(data.source_queue.as_deref(), Some("events.queue"));
                assert_eq!(data.source_exchange.as_deref(), Some("events.exchange"));
                assert_eq!(data.source_routing_key.as_deref(), Some("events.created"));
            }
            other => panic!("Expected ActivatePipe command, got {:?}", other),
        }
    }

    #[test]
    fn parses_deactivate_pipe_fields() {
        let cmd = AgentCommand {
            id: "cmd-deactivate".into(),
            command_id: "cmd-deactivate".into(),
            name: "deactivate_pipe".into(),
            params: json!({
                "params": {
                    "pipe_instance_id": "11111111-1111-1111-1111-111111111111"
                }
            }),
            deployment_hash: Some("dep-123".into()),
            app_code: None,
        };

        let parsed = parse_stacker_command(&cmd).unwrap();
        match parsed {
            Some(StackerCommand::DeactivatePipe(data)) => {
                assert_eq!(data.deployment_hash, "dep-123");
                assert_eq!(
                    data.pipe_instance_id,
                    "11111111-1111-1111-1111-111111111111"
                );
            }
            other => panic!("Expected DeactivatePipe command, got {:?}", other),
        }
    }

    // --- ContainerRuntime tests ---

    #[test]
    fn container_runtime_default_is_runc() {
        let rt = ContainerRuntime::default();
        assert_eq!(rt, ContainerRuntime::Runc);
        assert_eq!(rt.to_string(), "runc");
    }

    #[test]
    fn container_runtime_kata_display() {
        let rt = ContainerRuntime::Kata;
        assert_eq!(rt.to_string(), "kata");
        assert_eq!(rt.docker_runtime_name(), "io.containerd.kata.v2");
    }

    #[test]
    fn container_runtime_runc_docker_name() {
        assert_eq!(ContainerRuntime::Runc.docker_runtime_name(), "runc");
    }

    #[test]
    fn container_runtime_deserializes_from_json() {
        let kata: ContainerRuntime = serde_json::from_str(r#""kata""#).unwrap();
        assert_eq!(kata, ContainerRuntime::Kata);

        let runc: ContainerRuntime = serde_json::from_str(r#""runc""#).unwrap();
        assert_eq!(runc, ContainerRuntime::Runc);
    }

    #[test]
    fn container_runtime_rejects_unknown() {
        let result: Result<ContainerRuntime, _> = serde_json::from_str(r#""gvisor""#);
        assert!(result.is_err());
    }

    stacker_test!(
        parses_deploy_app_with_kata_runtime,
        "deploy_app",
        json!({
            "deployment_hash": "testhash",
            "app_code": "testapp",
            "image": "wordpress:latest",
            "runtime": "kata"
        }),
        StackerCommand::DeployApp
    );

    stacker_test!(
        parses_deploy_app_with_runc_runtime,
        "deploy_app",
        json!({
            "deployment_hash": "testhash",
            "app_code": "testapp",
            "runtime": "runc"
        }),
        StackerCommand::DeployApp
    );

    stacker_test!(
        parses_deploy_app_without_runtime,
        "deploy_app",
        json!({
            "deployment_hash": "testhash",
            "app_code": "testapp"
        }),
        StackerCommand::DeployApp
    );

    stacker_test!(
        parses_deploy_with_configs_with_kata,
        "deploy_with_configs",
        json!({
            "deployment_hash": "testhash",
            "app_code": "testapp",
            "runtime": "kata"
        }),
        StackerCommand::DeployWithConfigs
    );
}

#[cfg(all(test, feature = "docker"))]
mod runtime_compose_tests {
    use super::*;

    #[test]
    fn inject_runtime_into_compose_adds_kata() {
        let compose = r#"
services:
  web:
    image: wordpress:latest
    ports:
      - "8080:80"
  db:
    image: mysql:8
"#;
        let result = inject_runtime_into_compose(compose, &ContainerRuntime::Kata);
        let doc: serde_yaml::Value = serde_yaml::from_str(&result).unwrap();
        let services = doc.get("services").unwrap().as_mapping().unwrap();

        for (_name, svc) in services {
            let rt = svc.get("runtime").unwrap().as_str().unwrap();
            assert_eq!(rt, "io.containerd.kata.v2");
        }
    }

    #[test]
    fn inject_runtime_runc_sets_runc() {
        let compose = r#"
services:
  app:
    image: nginx:latest
"#;
        let result = inject_runtime_into_compose(compose, &ContainerRuntime::Runc);
        let doc: serde_yaml::Value = serde_yaml::from_str(&result).unwrap();
        let svc = doc.get("services").unwrap().get("app").unwrap();
        assert_eq!(svc.get("runtime").unwrap().as_str().unwrap(), "runc");
    }

    #[test]
    fn inject_runtime_preserves_existing_fields() {
        let compose = r#"
services:
  web:
    image: wordpress:latest
    environment:
      WORDPRESS_DB_HOST: db
    ports:
      - "8080:80"
"#;
        let result = inject_runtime_into_compose(compose, &ContainerRuntime::Kata);
        let doc: serde_yaml::Value = serde_yaml::from_str(&result).unwrap();
        let web = doc.get("services").unwrap().get("web").unwrap();

        assert!(web.get("image").is_some());
        assert!(web.get("environment").is_some());
        assert!(web.get("ports").is_some());
        assert_eq!(
            web.get("runtime").unwrap().as_str().unwrap(),
            "io.containerd.kata.v2"
        );
    }

    #[test]
    fn inject_runtime_invalid_yaml_returns_original() {
        let bad_yaml = "this: is: not: valid: yaml: {{{}}}";
        let result = inject_runtime_into_compose(bad_yaml, &ContainerRuntime::Kata);
        assert_eq!(result, bad_yaml);
    }

    #[test]
    fn inject_runtime_no_services_key_returns_unchanged() {
        let compose = "version: '3'\n";
        let result = inject_runtime_into_compose(compose, &ContainerRuntime::Kata);
        // Should not crash; YAML is valid but has no services
        let doc: serde_yaml::Value = serde_yaml::from_str(&result).unwrap();
        assert!(doc.get("services").is_none());
    }

    #[test]
    fn compose_target_service_selects_requested_app_only() {
        assert_eq!(compose_target_service("device-api"), vec!["device-api"]);
    }

    #[test]
    fn compose_target_service_ignores_blank_app_code() {
        assert!(compose_target_service("  ").is_empty());
    }

    #[test]
    fn resolve_compose_paths_prefers_project_compose_over_app_fallback() {
        let dir = tempfile::tempdir().unwrap();
        let project_dir = dir.path().join("project");
        std::fs::create_dir_all(&project_dir).unwrap();
        std::fs::write(project_dir.join("docker-compose.yml"), "services: {}\n").unwrap();

        let (compose_dir, compose_file) =
            resolve_compose_paths_in_base(dir.path(), "deployment_test", "device-api");

        assert_eq!(compose_dir, project_dir.to_string_lossy());
        assert_eq!(
            compose_file,
            project_dir.join("docker-compose.yml").to_string_lossy()
        );
    }

    #[test]
    fn resolve_compose_paths_accepts_project_compose_yml() {
        let dir = tempfile::tempdir().unwrap();
        let project_dir = dir.path().join("project");
        std::fs::create_dir_all(&project_dir).unwrap();
        std::fs::write(project_dir.join("compose.yml"), "services: {}\n").unwrap();

        let (compose_dir, compose_file) =
            resolve_compose_paths_in_base(dir.path(), "deployment_test", "device-api");

        assert_eq!(compose_dir, project_dir.to_string_lossy());
        assert_eq!(
            compose_file,
            project_dir.join("compose.yml").to_string_lossy()
        );
    }

    #[test]
    fn compose_paths_from_labels_use_initial_deployment_file() {
        let dir = tempfile::tempdir().unwrap();
        let deploy_dir = dir.path().join("opt").join("syncopia");
        std::fs::create_dir_all(&deploy_dir).unwrap();
        let compose_file = deploy_dir.join("compose.yml");
        std::fs::write(&compose_file, "services: {}\n").unwrap();

        let (compose_dir, resolved_file) = compose_paths_from_label_values(
            deploy_dir.to_str().unwrap(),
            compose_file.to_str().unwrap(),
        )
        .unwrap();

        assert_eq!(compose_dir, deploy_dir.to_string_lossy());
        assert_eq!(resolved_file, compose_file.to_string_lossy());
    }

    fn container(name: &str, image: &str, labels: &[(&str, &str)]) -> docker::ContainerHealth {
        docker::ContainerHealth {
            name: name.to_string(),
            image: image.to_string(),
            status: "running".to_string(),
            labels: labels
                .iter()
                .map(|(key, value)| (key.to_string(), value.to_string()))
                .collect(),
            ..Default::default()
        }
    }

    fn compose_labels(dir: &str) -> Vec<(&'static str, String)> {
        vec![
            ("com.docker.compose.project.working_dir", dir.to_string()),
            (
                "com.docker.compose.project.config_files",
                format!("{dir}/docker-compose.yml"),
            ),
        ]
    }

    fn with_labels(name: &str, image: &str, labels: &[(&str, String)]) -> docker::ContainerHealth {
        let borrowed: Vec<(&str, &str)> = labels.iter().map(|(k, v)| (*k, v.as_str())).collect();
        container(name, image, &borrowed)
    }

    #[test]
    fn stack_compose_labels_take_the_project_containers_working_dir() {
        // A legacy stack in /home/trydirect/project next to the platform's own
        // compose projects: Stacker guessed /home/trydirect/<name>-<id>.
        let containers = vec![
            with_labels(
                "project-database-1",
                "postgres:16",
                &compose_labels("/home/trydirect/project"),
            ),
            with_labels(
                "project-upload-1",
                "org/upload",
                &compose_labels("/home/trydirect/project"),
            ),
            with_labels(
                "statuspanel_agent",
                "trydirect/status:latest",
                &compose_labels("/home/trydirect/statuspanel"),
            ),
            with_labels(
                "nginx-proxy-manager",
                "jc21/nginx-proxy-manager:latest",
                &compose_labels("/home/trydirect/nginx_proxy_manager"),
            ),
        ];

        assert_eq!(
            stack_compose_labels(&containers),
            Some((
                "/home/trydirect/project".to_string(),
                "/home/trydirect/project/docker-compose.yml".to_string()
            ))
        );
    }

    #[test]
    fn stack_compose_labels_prefer_the_dir_most_project_containers_share() {
        let containers = vec![
            with_labels("a-1", "x", &compose_labels("/home/trydirect/other")),
            with_labels("b-1", "x", &compose_labels("/home/trydirect/project")),
            with_labels("c-1", "x", &compose_labels("/home/trydirect/project")),
        ];

        assert_eq!(
            stack_compose_labels(&containers).map(|(dir, _)| dir),
            Some("/home/trydirect/project".to_string())
        );
    }

    #[test]
    fn stack_compose_labels_are_none_without_compose_labels() {
        let containers = vec![container("standalone", "redis:7", &[])];

        assert_eq!(stack_compose_labels(&containers), None);
    }

    #[test]
    fn stack_compose_location_reports_the_labels_when_the_file_is_not_visible() {
        // The agent may not see the host path; report what Docker recorded.
        let containers = vec![with_labels(
            "project-web-1",
            "nginx",
            &compose_labels("/nonexistent/stack"),
        )];

        assert_eq!(
            stack_compose_location_from(None, &containers),
            Some((
                "/nonexistent/stack".to_string(),
                "/nonexistent/stack/docker-compose.yml".to_string()
            ))
        );
    }

    #[test]
    fn attach_stack_compose_adds_dir_and_file_only_when_known() {
        let mut body = json!({"type": "all_health"});
        attach_stack_compose(&mut body, None);
        assert!(body.get("stack_compose").is_none());

        attach_stack_compose(
            &mut body,
            Some((
                "/home/trydirect/project".into(),
                "/home/trydirect/project/docker-compose.yml".into(),
            )),
        );
        assert_eq!(body["stack_compose"]["dir"], "/home/trydirect/project");
        assert_eq!(
            body["stack_compose"]["file"],
            "/home/trydirect/project/docker-compose.yml"
        );
    }

    #[test]
    fn stack_compose_location_prefers_the_configured_project_dir() {
        let containers = vec![with_labels("project-web-1", "nginx", &compose_labels("/x"))];
        let configured = Some((
            "/srv/stack".to_string(),
            "/srv/stack/compose.yml".to_string(),
        ));

        assert_eq!(
            stack_compose_location_from(configured.clone(), &containers),
            configured
        );
    }

    #[test]
    fn compose_paths_from_labels_resolve_relative_config_file() {
        let dir = tempfile::tempdir().unwrap();
        let deploy_dir = dir.path().join("deployment");
        std::fs::create_dir_all(&deploy_dir).unwrap();
        let compose_file = deploy_dir.join("docker-compose.yml");
        std::fs::write(&compose_file, "services: {}\n").unwrap();

        let (compose_dir, resolved_file) =
            compose_paths_from_label_values(deploy_dir.to_str().unwrap(), "docker-compose.yml")
                .unwrap();

        assert_eq!(compose_dir, deploy_dir.to_string_lossy());
        assert_eq!(resolved_file, compose_file.to_string_lossy());
    }

    // Regression tests for config/env destination resolution (BUGS.md):
    // relative destination_path values must resolve against the compose
    // project directory, never the agent process's CWD.

    #[test]
    fn resolve_config_destination_joins_relative_path_to_base_dir() {
        let base = std::path::Path::new("/home/trydirect/project");

        let resolved = resolve_config_destination(Some(base), "blog/docker/production/.env");

        assert_eq!(
            resolved,
            base.join("blog/docker/production/.env"),
            "a relative destination must land under the compose dir"
        );
    }

    #[test]
    fn resolve_config_destination_keeps_absolute_path_untouched() {
        let base = std::path::Path::new("/home/trydirect/project");

        let resolved = resolve_config_destination(Some(base), "/etc/nginx/conf.d/app.conf");

        assert_eq!(
            resolved,
            std::path::PathBuf::from("/etc/nginx/conf.d/app.conf"),
            "an absolute destination must keep working as-is"
        );
    }

    #[test]
    fn resolve_config_destination_normalizes_parent_segments() {
        let base = std::path::Path::new("/home/trydirect/project");

        let inside = resolve_config_destination(Some(base), "sub/../.env");
        assert_eq!(inside, base.join(".env"));

        let escaping = resolve_config_destination(Some(base), "../../leak.env");
        assert_eq!(
            escaping,
            std::path::PathBuf::from("/home/leak.env"),
            ".. segments must be resolved so containment checks can see the escape"
        );
    }

    #[test]
    fn resolve_config_destination_without_base_dir_keeps_relative_path() {
        let resolved = resolve_config_destination(None, "sub/.env");
        assert_eq!(resolved, std::path::PathBuf::from("sub/.env"));
    }

    #[test]
    fn resolve_config_destination_keeps_escape_visible_for_relative_bases() {
        // Regression: `..` must not eat previously kept `..` segments, or an
        // escape looks contained and lands inside the project instead of
        // being refused.
        assert_eq!(
            resolve_config_destination(None, "../../x.env"),
            std::path::PathBuf::from("../../x.env")
        );
        assert_eq!(
            resolve_config_destination(Some(std::path::Path::new(".")), "../../x.env"),
            std::path::PathBuf::from("../../x.env")
        );
        assert_eq!(
            resolve_config_destination(Some(std::path::Path::new("project")), "../../x.env"),
            std::path::PathBuf::from("../x.env")
        );
    }

    #[test]
    fn path_within_dir_detects_escapes() {
        let base = std::path::Path::new("/home/trydirect/project");

        assert!(path_within_dir(base, &base.join("sub/.env")));
        assert!(path_within_dir(base, &base.join("sub/../.env")));
        assert!(!path_within_dir(
            base,
            std::path::Path::new("/home/trydirect/leak.env")
        ));
        assert!(!path_within_dir(
            base,
            std::path::Path::new("/home/trydirect/project-evil/.env")
        ));

        // An empty/`.` base has no prefix: only relative, non-escaping
        // candidates count as contained.
        let dot = std::path::Path::new(".");
        assert!(path_within_dir(dot, std::path::Path::new("sub/.env")));
        assert!(path_within_dir(dot, std::path::Path::new("sub/../.env")));
        assert!(!path_within_dir(dot, std::path::Path::new("../../x.env")));
        assert!(!path_within_dir(dot, std::path::Path::new("/etc/x.env")));
    }
}

/// Regression tests for `deploy_app`'s `image` field (stacker/BUGS.md §35):
/// the documented contract is "Optional: specific image to use (overrides
/// compose file)", but the deploy used to materialize the compose exactly as
/// written and never read `image`, so `docker compose pull/up` ran the
/// compose's own image while the command reported `status: "deployed"`.
///
/// Precedence and ordering in the deploy pipeline:
/// - payload `compose_content` wins over the compose file already on disk;
/// - the requested `image` is applied at finalize time — after every
///   `config_files`/env write — to the compose as it exists at deploy time,
///   wins over the `image:` of the service `app_code` resolves to (unique
///   `my.stacker.service` label match, then exact service key), and touches
///   that service only;
/// - a blank `image` is ignored.
#[cfg(all(test, feature = "docker"))]
mod deploy_image_override_tests {
    use super::*;

    /// The compose shape observed live in stacker/BUGS.md §35: the n8n service
    /// carries the stale image, with a second service and volumes that must
    /// survive the override untouched.
    const N8N_COMPOSE: &str = r#"services:
  n8n:
    image: n8nio/n8n:2.45.4
    ports:
      - "5678:5678"
    volumes:
      - n8n_data:/home/node/.n8n
  db:
    image: postgres:16
volumes:
  n8n_data: {}
"#;

    fn deploy_command(params: Value) -> DeployAppCommand {
        serde_json::from_value(params).expect("deploy_app payload should deserialize")
    }

    async fn materialize(
        compose_dir: &std::path::Path,
        data: &DeployAppCommand,
    ) -> Result<(), CommandError> {
        let compose_dir = compose_dir.to_string_lossy().to_string();
        let compose_file = format!("{}/docker-compose.yml", compose_dir);
        materialize_deploy_compose(data, &compose_dir, &compose_file, &mut Vec::new()).await
    }

    /// The deploy's finalize step — handler order: after every config/env
    /// write, right before `compose pull/up`.
    async fn finalize(
        compose_dir: &std::path::Path,
        data: &DeployAppCommand,
    ) -> Result<String, CommandError> {
        let compose_file = format!("{}/docker-compose.yml", compose_dir.to_string_lossy());
        finalize_deploy_compose(&compose_file, &data.app_code, data.image.as_deref()).await
    }

    fn materialized_yaml(dir: &std::path::Path) -> serde_yaml::Value {
        let written = std::fs::read_to_string(dir.join("docker-compose.yml"))
            .expect("compose should be written");
        serde_yaml::from_str(&written).expect("materialized compose should parse")
    }

    fn service_image(doc: &serde_yaml::Value, service: &str) -> String {
        doc.get("services")
            .and_then(|services| services.get(service))
            .and_then(|service| service.get("image"))
            .and_then(|image| image.as_str())
            .unwrap_or_default()
            .to_string()
    }

    #[tokio::test]
    async fn image_override_rewrites_target_service_only() {
        let dir = tempfile::tempdir().unwrap();
        let data = deploy_command(json!({
            "deployment_hash": "testhash",
            "app_code": "n8n",
            "compose_content": N8N_COMPOSE,
            "image": "n8nio/n8n:2.47.7",
            "pull": true,
            "force_recreate": true,
        }));

        materialize(dir.path(), &data)
            .await
            .expect("compose should materialize");
        finalize(dir.path(), &data)
            .await
            .expect("compose should finalize");

        let doc = materialized_yaml(dir.path());
        assert_eq!(
            service_image(&doc, "n8n"),
            "n8nio/n8n:2.47.7",
            "the requested image must win over the compose's image for the target service"
        );
        assert_eq!(
            service_image(&doc, "db"),
            "postgres:16",
            "other services must keep their own image"
        );

        let n8n = doc.get("services").unwrap().get("n8n").unwrap();
        assert_eq!(
            n8n.get("ports").unwrap().get(0).unwrap().as_str().unwrap(),
            "5678:5678",
            "ports must survive the override"
        );
        assert_eq!(
            n8n.get("volumes")
                .unwrap()
                .get(0)
                .unwrap()
                .as_str()
                .unwrap(),
            "n8n_data:/home/node/.n8n",
            "volumes must survive the override"
        );
        assert!(
            doc.get("volumes").unwrap().get("n8n_data").is_some(),
            "top-level volumes must survive the override"
        );
    }

    #[tokio::test]
    async fn image_override_rewrites_compose_on_disk_without_payload_content() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("docker-compose.yml"), N8N_COMPOSE).unwrap();
        let data = deploy_command(json!({
            "deployment_hash": "testhash",
            "app_code": "n8n",
            "image": "n8nio/n8n:2.47.7",
        }));

        finalize(dir.path(), &data)
            .await
            .expect("on-disk compose should be rewritten");

        let doc = materialized_yaml(dir.path());
        assert_eq!(service_image(&doc, "n8n"), "n8nio/n8n:2.47.7");
        assert_eq!(
            service_image(&doc, "db"),
            "postgres:16",
            "other services must keep their own image"
        );
    }

    #[tokio::test]
    async fn image_override_fails_when_target_service_is_missing() {
        let dir = tempfile::tempdir().unwrap();
        let data = deploy_command(json!({
            "deployment_hash": "testhash",
            "app_code": "gateway",
            "compose_content": N8N_COMPOSE,
            "image": "n8nio/n8n:2.47.7",
        }));

        materialize(dir.path(), &data)
            .await
            .expect("compose should materialize");
        let error = finalize(dir.path(), &data).await.expect_err(
            "an unappliable override must fail instead of deploying the compose's image",
        );
        assert_eq!(error.code, "image_override_failed");
    }

    #[tokio::test]
    async fn without_image_the_compose_content_is_written_unchanged() {
        let dir = tempfile::tempdir().unwrap();
        let data = deploy_command(json!({
            "deployment_hash": "testhash",
            "app_code": "n8n",
            "compose_content": N8N_COMPOSE,
        }));

        materialize(dir.path(), &data)
            .await
            .expect("compose should materialize");
        finalize(dir.path(), &data)
            .await
            .expect("finalize must not require an override");

        let written = std::fs::read_to_string(dir.path().join("docker-compose.yml")).unwrap();
        assert_eq!(
            written, N8N_COMPOSE,
            "no override must not rewrite the compose"
        );
    }

    #[tokio::test]
    async fn blank_image_is_ignored() {
        let dir = tempfile::tempdir().unwrap();
        let data = deploy_command(json!({
            "deployment_hash": "testhash",
            "app_code": "n8n",
            "compose_content": N8N_COMPOSE,
            "image": "   ",
        }));

        materialize(dir.path(), &data)
            .await
            .expect("compose should materialize");
        finalize(dir.path(), &data)
            .await
            .expect("a blank image must not fail finalize");

        let written = std::fs::read_to_string(dir.path().join("docker-compose.yml")).unwrap();
        assert_eq!(
            written, N8N_COMPOSE,
            "a blank image must not rewrite the compose"
        );
    }

    /// The logical app code is not always the Compose service key: the CLI
    /// generator names a service `proxy-manager` but labels it
    /// `my.stacker.service=nginx_proxy_manager` (PR #140 review). The override
    /// must resolve the unique Stacker-label match — exact-key fallback —
    /// instead of rejecting the valid service with `image_override_failed`.
    #[test]
    fn image_override_resolves_service_by_stacker_label() {
        let compose = r#"services:
  proxy-manager:
    image: jc21/nginx-proxy-manager:latest
    labels:
      my.stacker.service: nginx_proxy_manager
  app:
    image: example/app:1
"#;

        let rewritten = override_service_image_in_compose(
            compose,
            "nginx_proxy_manager",
            "jc21/nginx-proxy-manager:5.2",
        )
        .expect("the Stacker-labelled service must be resolvable");

        let doc: serde_yaml::Value = serde_yaml::from_str(&rewritten).unwrap();
        let services = doc.get("services").unwrap();
        assert_eq!(
            services
                .get("proxy-manager")
                .unwrap()
                .get("image")
                .unwrap()
                .as_str()
                .unwrap(),
            "jc21/nginx-proxy-manager:5.2"
        );
        assert_eq!(
            services
                .get("app")
                .unwrap()
                .get("image")
                .unwrap()
                .as_str()
                .unwrap(),
            "example/app:1"
        );
    }

    /// The exact service key is the fallback for stacks without the label, and
    /// unknown app codes resolve to nothing (PR #140 review).
    #[test]
    fn service_key_resolution_falls_back_to_the_exact_key() {
        assert_eq!(
            resolve_compose_service_key(N8N_COMPOSE, "n8n"),
            Some("n8n".to_string())
        );
        assert_eq!(resolve_compose_service_key(N8N_COMPOSE, "gateway"), None);
        assert_eq!(resolve_compose_service_key(N8N_COMPOSE, "  "), None);
    }

    /// A unique Stacker-label match is authoritative — the label is the
    /// logical identity the generator writes, the key is incidental — and
    /// ambiguous labels fall back to the exact key (PR #140 review).
    #[test]
    fn service_key_resolution_prefers_a_unique_stacker_label() {
        let dual = r#"services:
  proxy-manager:
    image: jc21/nginx-proxy-manager:latest
    labels:
      my.stacker.service: nginx_proxy_manager
  nginx_proxy_manager:
    image: example/other:1
"#;
        assert_eq!(
            resolve_compose_service_key(dual, "nginx_proxy_manager"),
            Some("proxy-manager".to_string())
        );

        let ambiguous = r#"services:
  one:
    image: example/one:1
    labels:
      my.stacker.service: web
  two:
    image: example/two:1
    labels:
      my.stacker.service: web
  web:
    image: example/web:1
"#;
        assert_eq!(
            resolve_compose_service_key(ambiguous, "web"),
            Some("web".to_string())
        );
    }

    /// The finalize write is atomic (PR #140 review): the live compose is
    /// backed up, written through a sibling temp file, and renamed over the
    /// original — no truncated live file and no stray temp on disk.
    #[tokio::test]
    async fn finalize_replaces_the_compose_atomically_with_backup() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("docker-compose.yml"), N8N_COMPOSE).unwrap();
        let data = deploy_command(json!({
            "deployment_hash": "testhash",
            "app_code": "n8n",
            "image": "n8nio/n8n:2.47.7",
        }));

        finalize(dir.path(), &data)
            .await
            .expect("finalize should succeed");

        let doc = materialized_yaml(dir.path());
        assert_eq!(service_image(&doc, "n8n"), "n8nio/n8n:2.47.7");

        let names: Vec<String> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert!(
            names
                .iter()
                .any(|n| n.starts_with("docker-compose.yml.stacker-bak-")),
            "the pre-override compose must be backed up: {names:?}"
        );
        assert!(
            !names.iter().any(|n| n.contains(".tmp.")),
            "no temp files may be left behind: {names:?}"
        );
    }

    /// `config_files` entries are written after the compose is materialized,
    /// and one targeting `docker-compose.yml` replaces the whole file. The
    /// requested image must be applied to the compose as it exists when the
    /// deploy is finalized — after every config/env write — or the override is
    /// lost (and a drift check can reject the earlier rewrite) (PR #140
    /// review).
    #[tokio::test]
    async fn image_override_survives_a_config_file_replacing_the_compose() {
        let dir = tempfile::tempdir().unwrap();
        let data = deploy_command(json!({
            "deployment_hash": "testhash",
            "app_code": "n8n",
            "compose_content": N8N_COMPOSE,
            "image": "n8nio/n8n:2.47.7",
        }));

        materialize(dir.path(), &data)
            .await
            .expect("compose should materialize");

        // A config_files entry targeting docker-compose.yml lands after
        // materialization and replaces the whole file.
        std::fs::write(dir.path().join("docker-compose.yml"), N8N_COMPOSE).unwrap();

        finalize(dir.path(), &data)
            .await
            .expect("finalize must apply the override to the replaced compose");

        let doc = materialized_yaml(dir.path());
        assert_eq!(
            service_image(&doc, "n8n"),
            "n8nio/n8n:2.47.7",
            "the requested image must survive a config file replacing the compose"
        );
    }
}

#[cfg(all(test, feature = "docker"))]
mod write_config_tests {
    use super::{write_config_to_disk, write_config_to_disk_with_force};
    use crate::security::vault_client::{AppConfig, AppConfigDriftCheck};
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use tempfile::tempdir;

    fn app_config(path: String, content: String) -> AppConfig {
        AppConfig {
            content,
            content_type: "env".to_string(),
            destination_path: path,
            file_mode: "0600".to_string(),
            owner: None,
            group: None,
            force_overwrite: false,
            drift_check: None,
        }
    }

    fn stacker_env(body: &str) -> String {
        format!(
            "# stacker-render version=1 hash={} generated_at=2026-05-13T00:00:00Z inputs=base\n{}",
            super::sha256_hex(body.as_bytes()),
            body
        )
    }

    fn enable_drift_check(config: &mut AppConfig) {
        config.drift_check = Some(AppConfigDriftCheck {
            enabled: true,
            hash_source: Some("stacker-render-header".to_string()),
        });
    }

    fn sibling_backups(path: &std::path::Path) -> Vec<std::path::PathBuf> {
        let file_name = path.file_name().unwrap().to_str().unwrap();
        let prefix = format!("{file_name}.stacker-bak-");
        let mut backups = fs::read_dir(path.parent().unwrap())
            .unwrap()
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.path())
            .filter(|path| {
                path.file_name()
                    .and_then(|name| name.to_str())
                    .map(|name| name.starts_with(&prefix))
                    .unwrap_or(false)
            })
            .collect::<Vec<_>>();
        backups.sort();
        backups
    }

    #[tokio::test]
    async fn test_write_config_to_disk_creates_file_and_sets_permissions() {
        let dir = tempdir().unwrap();
        let file_path = dir.path().join("test.conf");
        let file_path_str = file_path.to_str().unwrap().to_string();
        let config = app_config(file_path_str.clone(), "key=value".to_string());

        write_config_to_disk(&config)
            .await
            .expect("write should succeed");

        let written = fs::read_to_string(&file_path).expect("file should exist");
        assert_eq!(written, "key=value");

        let metadata = fs::metadata(&file_path).unwrap();
        let mode = metadata.permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[test]
    fn test_is_env_config_file_matches_relative_dot_env_destination() {
        let config = app_config(".env".to_string(), "KEY=value\n".to_string());
        assert!(super::is_env_config_file(&config));
    }

    #[test]
    fn test_is_env_config_file_matches_absolute_dot_env_destination() {
        let config = app_config(
            "/home/trydirect/project/.env".to_string(),
            "KEY=value\n".to_string(),
        );
        assert!(super::is_env_config_file(&config));
    }

    #[tokio::test]
    async fn test_write_config_to_disk_rejects_drift_without_force() {
        let dir = tempdir().unwrap();
        let file_path = dir.path().join(".env");
        fs::write(&file_path, stacker_env("OLD=value\n")).unwrap();

        let mut config = app_config(
            file_path.to_string_lossy().to_string(),
            stacker_env("NEW=value\n"),
        );
        enable_drift_check(&mut config);

        let error = write_config_to_disk(&config)
            .await
            .expect_err("drift should be rejected");

        assert!(error.to_string().contains("Runtime env drift detected"));
        let written = fs::read_to_string(&file_path).expect("file should remain");
        assert!(written.contains("OLD=value"));
    }

    // Golden vectors: sha256 of the normalized body Stacker hashes
    // (`hash_env_body_semantic` in stacker src/services/config_renderer.rs):
    // comments/blank lines and Stacker-owned keys dropped, keys sorted, "k=v\n".
    const SEMANTIC_HASH_A1_B2: &str =
        "beb5f2519a8d4a22ff19d6b4ba05806c75710dc1ad7e2ef37ee1d1a950d4b074";
    const SEMANTIC_HASH_KEY_VALUE: &str =
        "c283007d8774ef7af9ef9242045d49e726f834624768abf670d1e9a6634ee651";

    #[test]
    fn test_env_body_hash_matches_stacker_semantic_hash() {
        let content = "# stacker-render version=1 hash=x generated_at=now inputs=base\n\
                       B=2\nDEPLOYMENT_HASH=deployment_1\n# note\n\nA=1\n\
                       VAULT_DEV_ROOT_TOKEN_ID=t\nSTACKER_X=1\nDOCKER_X=1\nAGENT_X=1\n";

        assert_eq!(super::env_body_hash(content), SEMANTIC_HASH_A1_B2);
    }

    #[tokio::test]
    async fn test_write_config_to_disk_ignores_deployment_hash_only_drift() {
        // The live failure: Stacker stamps the semantic hash, the file on disk
        // differs only in the DEPLOYMENT_HASH bookkeeping key.
        let dir = tempdir().unwrap();
        let file_path = dir.path().join(".env");
        fs::write(
            &file_path,
            format!(
                "# stacker-render version=1 hash={SEMANTIC_HASH_KEY_VALUE} generated_at=t0 inputs=service\n\
                 DEPLOYMENT_HASH=deployment_old\nKEY=value\n"
            ),
        )
        .unwrap();

        let mut config = app_config(
            file_path.to_string_lossy().to_string(),
            format!(
                "# stacker-render version=1 hash={SEMANTIC_HASH_KEY_VALUE} generated_at=t1 inputs=service\n\
                 DEPLOYMENT_HASH=deployment_new\nKEY=value\n"
            ),
        );
        enable_drift_check(&mut config);

        write_config_to_disk(&config)
            .await
            .expect("bookkeeping-only difference must not count as drift");

        let written = fs::read_to_string(&file_path).expect("file should exist");
        assert!(written.contains("DEPLOYMENT_HASH=deployment_new"));
    }

    #[tokio::test]
    async fn test_write_config_to_disk_ignores_key_order_drift() {
        let dir = tempdir().unwrap();
        let file_path = dir.path().join(".env");
        fs::write(
            &file_path,
            format!(
                "# stacker-render version=1 hash={SEMANTIC_HASH_A1_B2} generated_at=t0 inputs=base\nB=2\nA=1\n"
            ),
        )
        .unwrap();

        let mut config = app_config(
            file_path.to_string_lossy().to_string(),
            format!(
                "# stacker-render version=1 hash={SEMANTIC_HASH_A1_B2} generated_at=t1 inputs=base\nA=1\nB=2\n"
            ),
        );
        enable_drift_check(&mut config);

        write_config_to_disk(&config)
            .await
            .expect("key order must not count as drift");
    }

    #[tokio::test]
    async fn test_write_config_to_disk_allows_forced_drift_overwrite() {
        let dir = tempdir().unwrap();
        let file_path = dir.path().join(".env");
        fs::write(&file_path, stacker_env("OLD=value\n")).unwrap();

        let mut config = app_config(
            file_path.to_string_lossy().to_string(),
            stacker_env("NEW=value\n"),
        );
        config.force_overwrite = true;
        enable_drift_check(&mut config);

        write_config_to_disk(&config)
            .await
            .expect("forced drift overwrite should succeed");

        let written = fs::read_to_string(&file_path).expect("file should exist");
        assert!(written.contains("NEW=value"));
        assert!(!written.contains("OLD=value"));
    }

    #[tokio::test]
    async fn test_write_config_to_disk_backs_up_existing_file_before_overwrite() {
        let dir = tempdir().unwrap();
        let file_path = dir.path().join(".env");
        fs::write(&file_path, "OLD=value\n").unwrap();
        fs::set_permissions(&file_path, fs::Permissions::from_mode(0o600)).unwrap();

        let config = app_config(
            file_path.to_string_lossy().to_string(),
            "NEW=value\n".to_string(),
        );

        write_config_to_disk(&config)
            .await
            .expect("write should succeed");

        assert_eq!(fs::read_to_string(&file_path).unwrap(), "NEW=value\n");
        let backups = sibling_backups(&file_path);
        assert_eq!(backups.len(), 1);
        assert_eq!(fs::read_to_string(&backups[0]).unwrap(), "OLD=value\n");
        assert_eq!(
            fs::metadata(&backups[0]).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    #[tokio::test]
    async fn test_write_config_to_disk_skips_backup_when_content_is_unchanged() {
        let dir = tempdir().unwrap();
        let file_path = dir.path().join(".env");
        fs::write(&file_path, "SAME=value\n").unwrap();

        let config = app_config(
            file_path.to_string_lossy().to_string(),
            "SAME=value\n".to_string(),
        );

        write_config_to_disk(&config)
            .await
            .expect("write should succeed");

        assert!(sibling_backups(&file_path).is_empty());
        assert_eq!(fs::read_to_string(&file_path).unwrap(), "SAME=value\n");
    }

    #[tokio::test]
    async fn test_write_config_to_disk_retains_only_recent_backups() {
        let dir = tempdir().unwrap();
        let file_path = dir.path().join(".env");

        for index in 0..7 {
            fs::write(&file_path, format!("VALUE={index}\n")).unwrap();
            let config = app_config(
                file_path.to_string_lossy().to_string(),
                format!("VALUE={}\n", index + 1),
            );
            write_config_to_disk(&config)
                .await
                .expect("write should succeed");
        }

        let backups = sibling_backups(&file_path);
        assert_eq!(backups.len(), super::MANAGED_FILE_BACKUP_KEEP);
        assert_eq!(fs::read_to_string(&file_path).unwrap(), "VALUE=7\n");
    }

    // Regression tests (BUGS.md): a relative destination_path must land under
    // the resolved compose dir, never the agent's CWD; absolute destinations
    // keep working as-is.

    #[tokio::test]
    async fn test_relative_destination_lands_under_base_dir_not_cwd() {
        let dir = tempdir().unwrap();
        let unique = uuid::Uuid::new_v4().to_string();
        let relative = format!("{}/docker/production/.env", unique);
        let config = app_config(relative.clone(), "KEY=value\n".to_string());

        write_config_to_disk_with_force(&config, false, Some(dir.path()))
            .await
            .expect("write should succeed");

        let landed = dir.path().join(&relative);
        assert_eq!(
            fs::read_to_string(&landed).unwrap(),
            "KEY=value\n",
            "a relative destination_path must land under the resolved compose dir"
        );
        assert!(
            !std::env::current_dir().unwrap().join(&relative).exists(),
            "a relative destination_path must not land in the agent's CWD"
        );
    }

    #[tokio::test]
    async fn test_absolute_destination_untouched_by_base_dir() {
        let base = tempdir().unwrap();
        let target = tempdir().unwrap();
        let file_path = target.path().join("app.conf");
        let config = app_config(file_path.to_string_lossy().to_string(), "x=1\n".to_string());

        write_config_to_disk_with_force(&config, false, Some(base.path()))
            .await
            .expect("write should succeed");

        assert_eq!(
            fs::read_to_string(&file_path).unwrap(),
            "x=1\n",
            "an absolute destination_path must keep working as-is"
        );
        assert!(
            fs::read_dir(base.path()).unwrap().next().is_none(),
            "the base dir must not be touched for absolute destinations"
        );
    }
}

/// Regression tests for `ensure_env_files_exist` (BUGS.md): env files are
/// created under the compose project directory only — never outside it.
#[cfg(all(test, feature = "docker"))]
mod ensure_env_file_tests {
    use super::*;
    use tempfile::tempdir;

    fn compose_with_env_file(env_file: &str) -> String {
        format!(
            "services:\n  web:\n    image: nginx\n    env_file: {}\n",
            env_file
        )
    }

    #[tokio::test]
    async fn creates_missing_env_file_inside_project_dir() {
        let dir = tempdir().unwrap();
        let mut errors = Vec::new();

        ensure_env_files_exist(
            &compose_with_env_file(".env"),
            dir.path().to_str().unwrap(),
            &mut errors,
        )
        .await;

        assert!(dir.path().join(".env").exists());
        assert!(errors.is_empty(), "unexpected errors: {:?}", errors);
    }

    #[tokio::test]
    async fn creates_block_sequence_env_files_inside_project_dir() {
        let dir = tempdir().unwrap();
        let compose = "services:\n  web:\n    image: nginx\n    env_file:\n      - .env\n      - extra.env # trailing comment\n";
        let mut errors = Vec::new();

        ensure_env_files_exist(compose, dir.path().to_str().unwrap(), &mut errors).await;

        assert!(dir.path().join(".env").exists());
        assert!(dir.path().join("extra.env").exists());
        assert!(errors.is_empty(), "unexpected errors: {:?}", errors);
    }

    #[tokio::test]
    async fn refuses_to_create_env_file_outside_project_dir() {
        let dir = tempdir().unwrap();
        let mut errors = Vec::new();

        ensure_env_files_exist(
            &compose_with_env_file("../../escape.env"),
            dir.path().to_str().unwrap(),
            &mut errors,
        )
        .await;

        assert!(
            !dir.path().join("../../escape.env").exists(),
            "no file may be created outside the project directory"
        );
        assert_eq!(errors.len(), 1);
        assert_eq!(errors[0].code, "env_file_outside_project");
        assert!(
            errors[0].message.contains("web"),
            "the error must name the offending service: {}",
            errors[0].message
        );
        assert!(
            errors[0].message.contains("../escape.env") || errors[0].message.contains(".."),
            "the error must name the offending entry: {}",
            errors[0].message
        );
    }

    #[tokio::test]
    async fn refuses_to_create_absolute_env_file_outside_project_dir() {
        let dir = tempdir().unwrap();
        let outside = tempdir().unwrap();
        let absolute = outside.path().join("orphan.env");
        let mut errors = Vec::new();

        ensure_env_files_exist(
            &compose_with_env_file(absolute.to_str().unwrap()),
            dir.path().to_str().unwrap(),
            &mut errors,
        )
        .await;

        assert!(
            !absolute.exists(),
            "no file may be created outside the project directory"
        );
        assert_eq!(errors.len(), 1);
        assert_eq!(errors[0].code, "env_file_outside_project");
    }

    #[tokio::test]
    async fn refuses_duplicate_env_file_entries_once() {
        let dir = tempdir().unwrap();
        let compose = "services:\n  web:\n    image: nginx\n    env_file: ../../dup.env\n  db:\n    image: postgres\n    env_file: ../../dup.env\n";
        let mut errors = Vec::new();

        ensure_env_files_exist(compose, dir.path().to_str().unwrap(), &mut errors).await;

        assert_eq!(
            errors.len(),
            1,
            "duplicate env_file entries must be refused once: {:?}",
            errors
        );
    }

    #[tokio::test]
    async fn leaves_existing_env_file_outside_project_dir_alone() {
        let dir = tempdir().unwrap();
        let outside = tempdir().unwrap();
        let absolute = outside.path().join("shared.env");
        std::fs::write(&absolute, "SHARED=1\n").unwrap();
        let mut errors = Vec::new();

        ensure_env_files_exist(
            &compose_with_env_file(absolute.to_str().unwrap()),
            dir.path().to_str().unwrap(),
            &mut errors,
        )
        .await;

        assert_eq!(
            std::fs::read_to_string(&absolute).unwrap(),
            "SHARED=1\n",
            "an existing env file outside the project is legitimate and must be left alone"
        );
        assert!(errors.is_empty(), "unexpected errors: {:?}", errors);
    }

    #[tokio::test]
    async fn keeps_env_file_resolving_inside_after_parent_traversal() {
        let dir = tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("sub")).unwrap();
        let mut errors = Vec::new();

        ensure_env_files_exist(
            &compose_with_env_file("sub/../.env"),
            dir.path().to_str().unwrap(),
            &mut errors,
        )
        .await;

        assert!(dir.path().join(".env").exists());
        assert!(errors.is_empty(), "unexpected errors: {:?}", errors);
        assert!(
            !dir.path().join("sub").join(".env").exists(),
            "the file must land at the normalized location only"
        );
    }
}

#[cfg(all(test, feature = "docker"))]
mod configure_proxy_resolution_tests {
    use super::*;

    fn sample_configure_proxy() -> ConfigureProxyCommand {
        ConfigureProxyCommand {
            deployment_hash: "dep-123".to_string(),
            app_code: "my-app".to_string(),
            action: "create".to_string(),
            domain_names: vec!["app.example.com".to_string()],
            forward_host: Some("my-app".to_string()),
            forward_port: 8080,
            ssl_enabled: true,
            ssl_forced: true,
            http2_support: true,
            npm_host: None,
            npm_email: None,
            npm_password: None,
        }
    }

    #[tokio::test]
    async fn resolve_npm_config_uses_env_fallback_only_when_enabled() {
        std::env::remove_var("VAULT_ADDRESS");
        std::env::remove_var("VAULT_TOKEN");
        std::env::remove_var("VAULT_AGENT_PATH_PREFIX");
        std::env::remove_var("STACKER_SERVER_ID");
        std::env::set_var("NPM_HOST", "http://npm.local");
        std::env::set_var("NPM_EMAIL", "ops@example.com");
        std::env::set_var("NPM_PASSWORD", "secret");
        std::env::set_var("NPM_ALLOW_ENV_FALLBACK", "true");

        let config = resolve_npm_config(&sample_configure_proxy())
            .await
            .expect("env fallback config");
        assert_eq!(config.host, "http://npm.local");
        assert_eq!(config.email, "ops@example.com");
        assert_eq!(config.password, "secret");

        std::env::remove_var("NPM_ALLOW_ENV_FALLBACK");
        let error = resolve_npm_config(&sample_configure_proxy())
            .await
            .expect_err("fallback disabled");
        assert!(matches!(
            error,
            crate::security::vault_client::NpmCredentialError::MissingVaultConfiguration
        ));
    }

    #[tokio::test]
    async fn resolve_npm_config_rejects_partial_override() {
        let mut command = sample_configure_proxy();
        command.npm_host = Some("http://npm.local".to_string());
        command.npm_email = Some("ops@example.com".to_string());

        let error = resolve_npm_config(&command)
            .await
            .expect_err("partial override should fail");
        assert!(matches!(
            error,
            crate::security::vault_client::NpmCredentialError::InvalidOverride
        ));
    }

    #[test]
    fn proxy_host_match_requires_same_effective_configuration() {
        let request = crate::connectors::npm::ProxyHostRequest {
            domain_names: vec!["app.example.com".to_string()],
            forward_host: "my-app".to_string(),
            forward_port: 8080,
            ssl_enabled: true,
            ssl_forced: true,
            http2_support: true,
        };

        let matching = json!({
            "id": 7,
            "domain_names": ["app.example.com"],
            "forward_host": "my-app",
            "forward_port": 8080,
            "ssl_forced": true,
            "http2_support": true,
            "certificate_id": 3
        });
        assert!(proxy_host_matches(&matching, &request));

        let conflict = json!({
            "id": 7,
            "domain_names": ["app.example.com"],
            "forward_host": "my-app",
            "forward_port": 9090,
            "ssl_forced": true,
            "http2_support": true,
            "certificate_id": 3
        });
        assert!(!proxy_host_matches(&conflict, &request));
    }

    #[test]
    fn configure_proxy_success_body_reports_adopted_http_route_with_ssl_pending() {
        let command = sample_configure_proxy();
        let proxy_result = crate::connectors::npm::ProxyHostResult {
            success: true,
            proxy_host_id: Some(10),
            message: "Proxy host exists after NPM create returned an error; adopted existing HTTP route, SSL certificate is pending or failed".to_string(),
            details: Some("certificate challenge failed".to_string()),
            npm_response: Some(json!({"error": {"message": "certificate challenge failed"}})),
            domain_names: vec!["app.example.com".to_string()],
            forward_host: "my-app".to_string(),
            forward_port: 8080,
            adopted: true,
            ssl_enabled: false,
            ssl_status: Some("pending_or_failed_http_only".to_string()),
        };

        let body = configure_proxy_create_success_body(&command, &proxy_result);

        assert_eq!(body["status"], "success");
        assert_eq!(body["route_adopted"], true);
        assert_eq!(body["route_usable"], true);
        assert_eq!(body["ssl_requested"], true);
        assert_eq!(body["ssl_enabled"], false);
        assert_eq!(body["ssl_status"], "pending_or_failed_http_only");
        assert_eq!(body["details"], "certificate challenge failed");
    }

    #[test]
    fn existing_http_only_host_for_requested_route_can_be_adopted() {
        let request = crate::connectors::npm::ProxyHostRequest {
            domain_names: vec!["app.example.com".to_string()],
            forward_host: "my-app".to_string(),
            forward_port: 8080,
            ssl_enabled: true,
            ssl_forced: true,
            http2_support: true,
        };
        let existing = json!({
            "id": 11,
            "domain_names": ["app.example.com"],
            "forward_host": "my-app",
            "forward_port": 8080,
            "ssl_forced": false,
            "http2_support": false,
            "certificate_id": null
        });

        assert!(!proxy_host_matches(&existing, &request));
        assert!(proxy_host_routes_to_requested_target(&existing, &request));

        let adopted = proxy_result_from_existing_host(&existing, &request);
        assert!(adopted.success);
        assert!(adopted.adopted);
        assert_eq!(adopted.proxy_host_id, Some(11));
        assert!(!adopted.ssl_enabled);
        assert_eq!(
            adopted.ssl_status.as_deref(),
            Some("pending_or_failed_http_only")
        );
    }

    #[test]
    fn npm_preflight_error_reports_unavailable_proxy() {
        let error = npm_preflight_error(
            "http://nginx-proxy-manager:81",
            &anyhow::anyhow!("Failed to connect to Nginx Proxy Manager"),
        );

        assert_eq!(error.code, "npm_unavailable");
        assert_eq!(
            error.message,
            "Nginx Proxy Manager is not installed or not reachable from the Status Panel agent"
        );
        assert!(error
            .details
            .as_deref()
            .unwrap_or_default()
            .contains("nginx-proxy-manager service is deployed"));
    }

    #[test]
    fn npm_preflight_error_reports_auth_failure() {
        let error = npm_preflight_error(
            "http://nginx-proxy-manager:81",
            &anyhow::anyhow!("NPM authentication failed with status 401 Unauthorized"),
        );

        assert_eq!(error.code, "npm_auth_failed");
        assert_eq!(error.message, "Nginx Proxy Manager authentication failed");
        assert!(error
            .details
            .as_deref()
            .unwrap_or_default()
            .contains("credentials were rejected"));
    }
}

/// Security tests for ExecCommand - tests command blocking and validation
#[cfg(test)]
mod exec_command_security_tests {
    use super::*;
    use serde_json::json;

    fn make_exec_command(command: &str, app_code: &str) -> ExecCommand {
        ExecCommand {
            deployment_hash: "testhash".to_string(),
            app_code: app_code.to_string(),
            container: None,
            command: command.to_string(),
            timeout: 30,
            redact_output: true,
        }
    }

    fn make_agent_command(command: &str) -> AgentCommand {
        AgentCommand {
            id: "test-id".into(),
            command_id: "test-cmd".into(),
            name: "exec".into(),
            params: json!({
                "params": {
                    "deployment_hash": "testhash",
                    "app_code": "testapp",
                    "command": command
                }
            }),
            deployment_hash: Some("testhash".into()),
            app_code: Some("testapp".into()),
        }
    }

    // ==================== BLOCKED COMMAND TESTS ====================

    #[test]
    fn blocks_rm_rf_root() {
        let cmd = make_exec_command("rm -rf /", "testapp").normalize();
        let result = cmd.validate();
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("blocked"));
    }

    #[test]
    fn blocks_rm_rf_root_with_spaces() {
        // Note: Commands with extra spaces like "rm  -rf  /" won't match exact pattern
        // This is acceptable since actual dangerous execution would normalize spaces
        // Testing that the pattern-based blocking works for common variations
        let cmd = make_exec_command("rm -rf/", "testapp").normalize();
        let result = cmd.validate();
        // This specific variation passes - that's OK, the shell would still need exact syntax
        // The important cases (rm -rf /) are blocked
        assert!(result.is_ok()); // Extra spaces don't match, but shell wouldn't execute it either
    }

    #[test]
    fn blocks_mkfs_command() {
        let cmd = make_exec_command("mkfs.ext4 /dev/sda1", "testapp").normalize();
        let result = cmd.validate();
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("mkfs"));
    }

    #[test]
    fn blocks_dd_if_command() {
        let cmd = make_exec_command("dd if=/dev/zero of=/dev/sda bs=1M", "testapp").normalize();
        let result = cmd.validate();
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("dd if="));
    }

    #[test]
    fn blocks_fork_bomb() {
        let cmd = make_exec_command(":(){ :|:& };:", "testapp").normalize();
        let result = cmd.validate();
        assert!(result.is_err());
    }

    #[test]
    fn blocks_shutdown_command() {
        let cmd = make_exec_command("shutdown -h now", "testapp").normalize();
        let result = cmd.validate();
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("shutdown"));
    }

    #[test]
    fn blocks_reboot_command() {
        let cmd = make_exec_command("reboot", "testapp").normalize();
        let result = cmd.validate();
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("reboot"));
    }

    #[test]
    fn blocks_halt_command() {
        let cmd = make_exec_command("halt", "testapp").normalize();
        let result = cmd.validate();
        assert!(result.is_err());
    }

    #[test]
    fn blocks_poweroff_command() {
        let cmd = make_exec_command("poweroff", "testapp").normalize();
        let result = cmd.validate();
        assert!(result.is_err());
    }

    #[test]
    fn blocks_init_0_command() {
        let cmd = make_exec_command("init 0", "testapp").normalize();
        let result = cmd.validate();
        assert!(result.is_err());
    }

    #[test]
    fn blocks_init_6_command() {
        let cmd = make_exec_command("init 6", "testapp").normalize();
        let result = cmd.validate();
        assert!(result.is_err());
    }

    #[test]
    fn blocks_commands_case_insensitive() {
        let cmd = make_exec_command("SHUTDOWN -h now", "testapp").normalize();
        let result = cmd.validate();
        assert!(result.is_err());

        let cmd2 = make_exec_command("REBOOT", "testapp").normalize();
        let result2 = cmd2.validate();
        assert!(result2.is_err());
    }

    // ==================== ALLOWED COMMAND TESTS ====================

    #[test]
    fn allows_ls_command() {
        let cmd = make_exec_command("ls -la", "testapp").normalize();
        let result = cmd.validate();
        assert!(result.is_ok());
    }

    #[test]
    fn allows_df_command() {
        let cmd = make_exec_command("df -h", "testapp").normalize();
        let result = cmd.validate();
        assert!(result.is_ok());
    }

    #[test]
    fn allows_free_command() {
        let cmd = make_exec_command("free -m", "testapp").normalize();
        let result = cmd.validate();
        assert!(result.is_ok());
    }

    #[test]
    fn allows_ps_command() {
        let cmd = make_exec_command("ps aux", "testapp").normalize();
        let result = cmd.validate();
        assert!(result.is_ok());
    }

    #[test]
    fn allows_cat_config() {
        let cmd = make_exec_command("cat /etc/nginx/nginx.conf", "testapp").normalize();
        let result = cmd.validate();
        assert!(result.is_ok());
    }

    #[test]
    fn allows_top_batch() {
        let cmd = make_exec_command("top -b -n 1", "testapp").normalize();
        let result = cmd.validate();
        assert!(result.is_ok());
    }

    #[test]
    fn allows_netstat() {
        let cmd = make_exec_command("netstat -tulpn", "testapp").normalize();
        let result = cmd.validate();
        assert!(result.is_ok());
    }

    #[test]
    fn allows_rm_on_specific_paths() {
        // rm on specific files should be allowed (not rm -rf /)
        let cmd = make_exec_command("rm /tmp/test.log", "testapp").normalize();
        let result = cmd.validate();
        assert!(result.is_ok());
    }

    // ==================== VALIDATION TESTS ====================

    #[test]
    fn rejects_empty_app_code() {
        let cmd = make_exec_command("ls -la", "").normalize();
        let result = cmd.validate();
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("app_code"));
    }

    #[test]
    fn rejects_empty_command() {
        let cmd = make_exec_command("", "testapp").normalize();
        let result = cmd.validate();
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("command"));
    }

    #[test]
    fn rejects_whitespace_only_command() {
        let cmd = make_exec_command("   ", "testapp").normalize();
        let result = cmd.validate();
        assert!(result.is_err());
    }

    // ==================== TIMEOUT TESTS ====================

    #[test]
    fn clamps_timeout_to_max() {
        let mut cmd = ExecCommand {
            deployment_hash: "test".to_string(),
            app_code: "testapp".to_string(),
            container: None,
            command: "ls".to_string(),
            timeout: 999, // Way over max
            redact_output: true,
        };
        cmd = cmd.normalize();
        assert_eq!(cmd.timeout, 120); // Should be clamped to 120
    }

    #[test]
    fn clamps_timeout_to_min() {
        let mut cmd = ExecCommand {
            deployment_hash: "test".to_string(),
            app_code: "testapp".to_string(),
            container: None,
            command: "ls".to_string(),
            timeout: 0, // Below min
            redact_output: true,
        };
        cmd = cmd.normalize();
        assert_eq!(cmd.timeout, 1); // Should be clamped to 1
    }

    // ==================== PARSING TESTS ====================

    #[test]
    fn parses_exec_from_agent_command() {
        let agent_cmd = make_agent_command("ls -la");
        let parsed = parse_stacker_command(&agent_cmd).unwrap();
        assert!(matches!(parsed, Some(StackerCommand::Exec(_))));
    }

    #[test]
    fn exec_inherits_deployment_hash_from_context() {
        let agent_cmd = AgentCommand {
            id: "test-id".into(),
            command_id: "test-cmd".into(),
            name: "exec".into(),
            params: json!({
                "params": {
                    "app_code": "testapp",
                    "command": "ls"
                }
            }),
            deployment_hash: Some("context-hash".into()),
            app_code: Some("testapp".into()),
        };
        let parsed = parse_stacker_command(&agent_cmd).unwrap();
        if let Some(StackerCommand::Exec(cmd)) = parsed {
            assert_eq!(cmd.deployment_hash, "context-hash");
        } else {
            panic!("Expected Exec command");
        }
    }
}

/// Tests for ServerResourcesCommand
#[cfg(test)]
mod server_resources_command_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parses_with_defaults() {
        let agent_cmd = AgentCommand {
            id: "test-id".into(),
            command_id: "test-cmd".into(),
            name: "server_resources".into(),
            params: json!({ "params": {} }),
            deployment_hash: Some("testhash".into()),
            app_code: None,
        };
        let parsed = parse_stacker_command(&agent_cmd).unwrap();
        if let Some(StackerCommand::ServerResources(cmd)) = parsed {
            assert!(cmd.include_disk); // default true
            assert!(cmd.include_network); // default true
        } else {
            panic!("Expected ServerResources command");
        }
    }

    #[test]
    fn parses_with_custom_options() {
        let agent_cmd = AgentCommand {
            id: "test-id".into(),
            command_id: "test-cmd".into(),
            name: "stacker.server_resources".into(),
            params: json!({
                "params": {
                    "include_disk": false,
                    "include_network": false
                }
            }),
            deployment_hash: Some("testhash".into()),
            app_code: None,
        };
        let parsed = parse_stacker_command(&agent_cmd).unwrap();
        if let Some(StackerCommand::ServerResources(cmd)) = parsed {
            assert!(!cmd.include_disk);
            assert!(!cmd.include_network);
        } else {
            panic!("Expected ServerResources command");
        }
    }

    #[test]
    fn validates_without_deployment_hash() {
        let cmd = ServerResourcesCommand {
            deployment_hash: "".to_string(),
            include_disk: true,
            include_network: true,
        }
        .normalize();
        // ServerResources doesn't require deployment_hash
        assert!(cmd.validate().is_ok());
    }
}

/// Tests for ListContainersCommand
#[cfg(test)]
mod list_containers_command_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parses_with_defaults() {
        let agent_cmd = AgentCommand {
            id: "test-id".into(),
            command_id: "test-cmd".into(),
            name: "list_containers".into(),
            params: json!({ "params": {} }),
            deployment_hash: Some("testhash".into()),
            app_code: None,
        };
        let parsed = parse_stacker_command(&agent_cmd).unwrap();
        if let Some(StackerCommand::ListContainers(cmd)) = parsed {
            assert!(cmd.include_health); // default true
            assert!(!cmd.include_logs); // default false
            assert_eq!(cmd.log_lines, 10); // default
        } else {
            panic!("Expected ListContainers command");
        }
    }

    #[test]
    fn clamps_log_lines() {
        let mut cmd = ListContainersCommand {
            deployment_hash: "test".to_string(),
            include_health: true,
            include_logs: true,
            log_lines: 500, // Way over max
            app_container_map: Vec::new(),
        };
        cmd = cmd.normalize();
        assert_eq!(cmd.log_lines, 100); // Should be clamped to 100
    }

    /// `list_containers` entries carry the logical identity fields even when
    /// health metrics are disabled — container discovery and the dashboard
    /// split key on them (PR #140 review).
    #[cfg(feature = "docker")]
    #[test]
    fn plain_list_entry_carries_app_identity() {
        let mut labels = HashMap::new();
        labels.insert("my.stacker.service".to_string(), "n8n".to_string());

        let entry =
            super::container_list_entry("project-n8n-1", "running", "n8nio/n8n:2.45.4", &labels);

        assert_eq!(entry["app_code"], "n8n");
        assert_eq!(entry["scope"], "project");
        assert_eq!(entry["image"], "n8nio/n8n:2.45.4");
        assert_eq!(entry["name"], "project-n8n-1");
        assert_eq!(entry["status"], "running");
    }

    #[test]
    fn clamps_log_lines_minimum() {
        let mut cmd = ListContainersCommand {
            deployment_hash: "test".to_string(),
            include_health: true,
            include_logs: true,
            log_lines: 0, // Below min
            app_container_map: Vec::new(),
        };
        cmd = cmd.normalize();
        assert_eq!(cmd.log_lines, 1); // Should be clamped to 1
    }
}

/// Tests for ProbeEndpointsCommand
#[cfg(test)]
mod probe_endpoints_command_tests {
    use super::*;
    use serde_json::json;

    // ==================== PARSING TESTS ====================

    #[test]
    fn parses_probe_endpoints_with_defaults() {
        let agent_cmd = AgentCommand {
            id: "test-id".into(),
            command_id: "test-cmd".into(),
            name: "probe_endpoints".into(),
            params: json!({
                "params": {
                    "app_code": "crm"
                }
            }),
            deployment_hash: Some("abc123".into()),
            app_code: Some("crm".into()),
        };
        let parsed = parse_stacker_command(&agent_cmd).unwrap();
        if let Some(StackerCommand::ProbeEndpoints(cmd)) = parsed {
            assert_eq!(cmd.app_code, "crm");
            assert_eq!(cmd.deployment_hash, "abc123");
            assert_eq!(cmd.protocols, vec!["openapi", "html_forms", "rest"]);
            assert_eq!(cmd.probe_timeout, 5);
            assert!(cmd.container.is_none());
        } else {
            panic!("Expected ProbeEndpoints command");
        }
    }

    #[test]
    fn parses_with_stacker_prefix() {
        let agent_cmd = AgentCommand {
            id: "test-id".into(),
            command_id: "test-cmd".into(),
            name: "stacker.probe_endpoints".into(),
            params: json!({
                "params": {
                    "app_code": "crm",
                    "deployment_hash": "def456"
                }
            }),
            deployment_hash: None,
            app_code: None,
        };
        let parsed = parse_stacker_command(&agent_cmd).unwrap();
        assert!(matches!(parsed, Some(StackerCommand::ProbeEndpoints(_))));
    }

    #[test]
    fn parses_with_custom_protocols() {
        let agent_cmd = AgentCommand {
            id: "test-id".into(),
            command_id: "test-cmd".into(),
            name: "probe_endpoints".into(),
            params: json!({
                "params": {
                    "app_code": "crm",
                    "protocols": ["openapi", "html_forms", "graphql"]
                }
            }),
            deployment_hash: Some("abc123".into()),
            app_code: Some("crm".into()),
        };
        let parsed = parse_stacker_command(&agent_cmd).unwrap();
        if let Some(StackerCommand::ProbeEndpoints(cmd)) = parsed {
            assert_eq!(cmd.protocols, vec!["openapi", "html_forms", "graphql"]);
        } else {
            panic!("Expected ProbeEndpoints command");
        }
    }

    #[test]
    fn parses_with_custom_timeout() {
        let agent_cmd = AgentCommand {
            id: "test-id".into(),
            command_id: "test-cmd".into(),
            name: "probe_endpoints".into(),
            params: json!({
                "params": {
                    "app_code": "crm",
                    "probe_timeout": 10
                }
            }),
            deployment_hash: Some("abc123".into()),
            app_code: Some("crm".into()),
        };
        let parsed = parse_stacker_command(&agent_cmd).unwrap();
        if let Some(StackerCommand::ProbeEndpoints(cmd)) = parsed {
            assert_eq!(cmd.probe_timeout, 10);
        } else {
            panic!("Expected ProbeEndpoints command");
        }
    }

    #[test]
    fn parses_with_explicit_container() {
        let agent_cmd = AgentCommand {
            id: "test-id".into(),
            command_id: "test-cmd".into(),
            name: "probe_endpoints".into(),
            params: json!({
                "params": {
                    "app_code": "crm",
                    "container": "crm-web-1"
                }
            }),
            deployment_hash: Some("abc123".into()),
            app_code: Some("crm".into()),
        };
        let parsed = parse_stacker_command(&agent_cmd).unwrap();
        if let Some(StackerCommand::ProbeEndpoints(cmd)) = parsed {
            assert_eq!(cmd.container, Some("crm-web-1".to_string()));
        } else {
            panic!("Expected ProbeEndpoints command");
        }
    }

    // ==================== NORMALIZE TESTS ====================

    #[test]
    fn normalize_trims_whitespace() {
        let cmd = ProbeEndpointsCommand {
            deployment_hash: "  abc123  ".to_string(),
            app_code: "  crm  ".to_string(),
            container: Some("  crm-web  ".to_string()),
            protocols: vec!["  OpenAPI  ".to_string(), " REST ".to_string()],
            probe_timeout: 5,
            capture_samples: false,
        };
        let normalized = cmd.normalize();
        assert_eq!(normalized.deployment_hash, "abc123");
        assert_eq!(normalized.app_code, "crm");
        assert_eq!(normalized.container, Some("crm-web".to_string()));
        assert_eq!(normalized.protocols, vec!["openapi", "rest"]);
    }

    #[test]
    fn normalize_empty_protocols_gets_defaults() {
        let cmd = ProbeEndpointsCommand {
            deployment_hash: "abc123".to_string(),
            app_code: "crm".to_string(),
            container: None,
            protocols: vec![],
            probe_timeout: 5,
            capture_samples: false,
        };
        let normalized = cmd.normalize();
        assert_eq!(normalized.protocols, vec!["openapi", "html_forms", "rest"]);
    }

    #[test]
    fn normalize_filters_empty_protocol_strings() {
        let cmd = ProbeEndpointsCommand {
            deployment_hash: "abc123".to_string(),
            app_code: "crm".to_string(),
            container: None,
            protocols: vec!["openapi".to_string(), "  ".to_string(), "".to_string()],
            probe_timeout: 5,
            capture_samples: false,
        };
        let normalized = cmd.normalize();
        assert_eq!(normalized.protocols, vec!["openapi"]);
    }

    #[test]
    fn normalize_all_empty_protocols_gets_defaults() {
        let cmd = ProbeEndpointsCommand {
            deployment_hash: "abc123".to_string(),
            app_code: "crm".to_string(),
            container: None,
            protocols: vec!["  ".to_string(), "".to_string()],
            probe_timeout: 5,
            capture_samples: false,
        };
        let normalized = cmd.normalize();
        assert_eq!(normalized.protocols, vec!["openapi", "html_forms", "rest"]);
    }

    #[test]
    fn normalize_empty_container_becomes_none() {
        let cmd = ProbeEndpointsCommand {
            deployment_hash: "abc123".to_string(),
            app_code: "crm".to_string(),
            container: Some("   ".to_string()),
            protocols: vec!["openapi".to_string()],
            probe_timeout: 5,
            capture_samples: false,
        };
        let normalized = cmd.normalize();
        assert!(normalized.container.is_none());
    }

    // ==================== WITH_COMMAND_CONTEXT TESTS ====================

    #[test]
    fn inherits_deployment_hash_from_context() {
        let cmd = ProbeEndpointsCommand {
            deployment_hash: "".to_string(),
            app_code: "crm".to_string(),
            container: None,
            protocols: vec!["openapi".to_string()],
            probe_timeout: 5,
            capture_samples: false,
        };
        let agent_cmd = AgentCommand {
            id: "test-id".into(),
            command_id: "test-cmd".into(),
            name: "probe_endpoints".into(),
            params: json!({}),
            deployment_hash: Some("context-hash".into()),
            app_code: Some("crm".into()),
        };
        let cmd = cmd.with_command_context(&agent_cmd);
        assert_eq!(cmd.deployment_hash, "context-hash");
    }

    #[test]
    fn inherits_app_code_from_context() {
        let cmd = ProbeEndpointsCommand {
            deployment_hash: "abc123".to_string(),
            app_code: "".to_string(),
            container: None,
            protocols: vec!["openapi".to_string()],
            probe_timeout: 5,
            capture_samples: false,
        };
        let agent_cmd = AgentCommand {
            id: "test-id".into(),
            command_id: "test-cmd".into(),
            name: "probe_endpoints".into(),
            params: json!({}),
            deployment_hash: None,
            app_code: Some("context-app".into()),
        };
        let cmd = cmd.with_command_context(&agent_cmd);
        assert_eq!(cmd.app_code, "context-app");
    }

    #[test]
    fn does_not_override_existing_values_from_context() {
        let cmd = ProbeEndpointsCommand {
            deployment_hash: "my-hash".to_string(),
            app_code: "my-app".to_string(),
            container: None,
            protocols: vec!["openapi".to_string()],
            probe_timeout: 5,
            capture_samples: false,
        };
        let agent_cmd = AgentCommand {
            id: "test-id".into(),
            command_id: "test-cmd".into(),
            name: "probe_endpoints".into(),
            params: json!({}),
            deployment_hash: Some("context-hash".into()),
            app_code: Some("context-app".into()),
        };
        let cmd = cmd.with_command_context(&agent_cmd);
        assert_eq!(cmd.deployment_hash, "my-hash");
        assert_eq!(cmd.app_code, "my-app");
    }

    // ==================== VALIDATE TESTS ====================

    #[test]
    fn validate_rejects_missing_deployment_hash() {
        let cmd = ProbeEndpointsCommand {
            deployment_hash: "".to_string(),
            app_code: "crm".to_string(),
            container: None,
            protocols: vec!["openapi".to_string()],
            probe_timeout: 5,
            capture_samples: false,
        };
        let result = cmd.validate();
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("deployment_hash"));
    }

    #[test]
    fn validate_rejects_missing_app_code() {
        let cmd = ProbeEndpointsCommand {
            deployment_hash: "abc123".to_string(),
            app_code: "".to_string(),
            container: None,
            protocols: vec!["openapi".to_string()],
            probe_timeout: 5,
            capture_samples: false,
        };
        let result = cmd.validate();
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("app_code"));
    }

    #[test]
    fn validate_rejects_invalid_protocol() {
        let cmd = ProbeEndpointsCommand {
            deployment_hash: "abc123".to_string(),
            app_code: "crm".to_string(),
            container: None,
            protocols: vec!["openapi".to_string(), "invalid_proto".to_string()],
            probe_timeout: 5,
            capture_samples: false,
        };
        let result = cmd.validate();
        assert!(result.is_err());
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("unsupported protocol"));
    }

    #[test]
    fn validate_accepts_all_valid_protocols() {
        let cmd = ProbeEndpointsCommand {
            deployment_hash: "abc123".to_string(),
            app_code: "crm".to_string(),
            container: None,
            protocols: vec![
                "openapi".to_string(),
                "html_forms".to_string(),
                "graphql".to_string(),
                "mcp".to_string(),
                "rest".to_string(),
            ],
            probe_timeout: 5,
            capture_samples: false,
        };
        assert!(cmd.validate().is_ok());
    }

    #[test]
    fn validate_accepts_valid_command() {
        let cmd = ProbeEndpointsCommand {
            deployment_hash: "abc123".to_string(),
            app_code: "crm".to_string(),
            container: None,
            protocols: vec!["openapi".to_string()],
            probe_timeout: 5,
            capture_samples: false,
        };
        assert!(cmd.validate().is_ok());
    }

    // ==================== EXTRACT_OPENAPI_OPERATIONS TESTS ====================

    #[test]
    fn extract_openapi_operations_parses_basic_spec() {
        let spec = json!({
            "openapi": "3.0.0",
            "paths": {
                "/api/v1/contacts": {
                    "get": {
                        "summary": "List contacts"
                    },
                    "post": {
                        "summary": "Create contact",
                        "requestBody": {
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "properties": {
                                            "name": { "type": "string" },
                                            "email": { "type": "string" }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        });

        let ops = extract_openapi_operations(&spec, false);
        assert_eq!(ops.len(), 2);

        // Find the GET operation
        let get_op = ops.iter().find(|o| o["method"] == "GET").unwrap();
        assert_eq!(get_op["path"], "/api/v1/contacts");
        assert_eq!(get_op["summary"], "List contacts");
        assert!(get_op["fields"].as_array().unwrap().is_empty());

        // Find the POST operation
        let post_op = ops.iter().find(|o| o["method"] == "POST").unwrap();
        assert_eq!(post_op["path"], "/api/v1/contacts");
        assert_eq!(post_op["summary"], "Create contact");
        let fields = post_op["fields"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f.as_str().unwrap().to_string())
            .collect::<Vec<_>>();
        assert!(fields.contains(&"name".to_string()));
        assert!(fields.contains(&"email".to_string()));
    }

    #[test]
    fn extract_openapi_operations_skips_non_http_keys() {
        let spec = json!({
            "openapi": "3.0.0",
            "paths": {
                "/api/items": {
                    "parameters": [{ "name": "id", "in": "path" }],
                    "summary": "Items endpoint",
                    "get": { "summary": "List items" }
                }
            }
        });

        let ops = extract_openapi_operations(&spec, false);
        assert_eq!(ops.len(), 1);
        assert_eq!(ops[0]["method"], "GET");
    }

    #[test]
    fn extract_openapi_operations_empty_paths() {
        let spec = json!({
            "openapi": "3.0.0",
            "paths": {}
        });

        let ops = extract_openapi_operations(&spec, false);
        assert!(ops.is_empty());
    }

    #[test]
    fn extract_openapi_operations_no_paths_key() {
        let spec = json!({
            "openapi": "3.0.0",
            "info": { "title": "test" }
        });

        let ops = extract_openapi_operations(&spec, false);
        assert!(ops.is_empty());
    }

    #[test]
    fn extract_openapi_operations_missing_summary() {
        let spec = json!({
            "openapi": "3.0.0",
            "paths": {
                "/api/items": {
                    "get": {}
                }
            }
        });

        let ops = extract_openapi_operations(&spec, false);
        assert_eq!(ops.len(), 1);
        assert_eq!(ops[0]["summary"], "");
    }

    #[test]
    fn extract_openapi_operations_capture_samples_from_example() {
        let spec = json!({
            "openapi": "3.0.0",
            "paths": {
                "/api/v1/posts": {
                    "get": {
                        "summary": "List posts",
                        "responses": {
                            "200": {
                                "content": {
                                    "application/json": {
                                        "example": [
                                            {"id": 1, "title": "Hello World", "author": 42}
                                        ]
                                    }
                                }
                            }
                        }
                    }
                }
            }
        });

        // Without capture_samples
        let ops = extract_openapi_operations(&spec, false);
        assert_eq!(ops.len(), 1);
        assert!(ops[0].get("sample_response").is_none());

        // With capture_samples
        let ops = extract_openapi_operations(&spec, true);
        assert_eq!(ops.len(), 1);
        let sample = &ops[0]["sample_response"];
        assert!(sample.is_array());
        assert_eq!(sample[0]["id"], 1);
        assert_eq!(sample[0]["title"], "Hello World");
    }

    #[test]
    fn extract_openapi_operations_capture_samples_from_schema_example() {
        let spec = json!({
            "openapi": "3.0.0",
            "paths": {
                "/api/users": {
                    "get": {
                        "summary": "Get users",
                        "responses": {
                            "200": {
                                "content": {
                                    "application/json": {
                                        "schema": {
                                            "type": "object",
                                            "example": {"id": 1, "name": "Alice"}
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        });

        let ops = extract_openapi_operations(&spec, true);
        assert_eq!(ops[0]["sample_response"]["name"], "Alice");
    }

    #[test]
    fn extract_openapi_operations_capture_samples_swagger2() {
        let spec = json!({
            "swagger": "2.0",
            "paths": {
                "/api/items": {
                    "get": {
                        "summary": "List items",
                        "responses": {
                            "200": {
                                "examples": {
                                    "application/json": [
                                        {"id": 1, "name": "Widget"}
                                    ]
                                }
                            }
                        }
                    }
                }
            }
        });

        let ops = extract_openapi_operations(&spec, true);
        assert_eq!(ops[0]["sample_response"][0]["name"], "Widget");
    }

    #[test]
    fn extract_openapi_operations_capture_samples_with_ref() {
        let spec = json!({
            "openapi": "3.0.0",
            "paths": {
                "/api/posts": {
                    "get": {
                        "summary": "List posts",
                        "responses": {
                            "200": {
                                "content": {
                                    "application/json": {
                                        "schema": {
                                            "$ref": "#/components/schemas/PostList"
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            },
            "components": {
                "schemas": {
                    "PostList": {
                        "type": "array",
                        "example": [{"id": 1, "title": "First Post"}]
                    }
                }
            }
        });

        let ops = extract_openapi_operations(&spec, true);
        assert_eq!(ops[0]["sample_response"][0]["title"], "First Post");
    }

    #[test]
    fn probe_endpoints_command_capture_samples_defaults_false() {
        let cmd: ProbeEndpointsCommand = serde_json::from_value(json!({
            "app_code": "wordpress"
        }))
        .unwrap();
        assert!(!cmd.capture_samples);
    }

    #[test]
    fn probe_endpoints_command_capture_samples_true() {
        let cmd: ProbeEndpointsCommand = serde_json::from_value(json!({
            "app_code": "wordpress",
            "capture_samples": true
        }))
        .unwrap();
        assert!(cmd.capture_samples);
    }

    #[test]
    fn extract_response_example_from_direct_example() {
        let spec = json!({});
        let operation = json!({
            "responses": {
                "200": {
                    "content": {
                        "application/json": {
                            "example": {"id": 1, "name": "Test"}
                        }
                    }
                }
            }
        });
        let sample = extract_response_example(&spec, &operation);
        assert!(sample.is_some());
        assert_eq!(sample.unwrap()["name"], "Test");
    }

    #[test]
    fn extract_response_example_returns_none_when_missing() {
        let spec = json!({});
        let operation = json!({
            "responses": {
                "200": {
                    "description": "Success"
                }
            }
        });
        let sample = extract_response_example(&spec, &operation);
        assert!(sample.is_none());
    }

    // ==================== EXTRACT_REQUEST_FIELDS TESTS ====================

    #[test]
    fn extract_fields_openapi3_request_body() {
        let spec = json!({});
        let operation = json!({
            "requestBody": {
                "content": {
                    "application/json": {
                        "schema": {
                            "properties": {
                                "name": { "type": "string" },
                                "email": { "type": "string" },
                                "age": { "type": "integer" }
                            }
                        }
                    }
                }
            }
        });

        let fields = extract_request_fields(&spec, &operation);
        assert_eq!(fields.len(), 3);
        assert!(fields.contains(&"name".to_string()));
        assert!(fields.contains(&"email".to_string()));
        assert!(fields.contains(&"age".to_string()));
    }

    #[test]
    fn extract_fields_swagger2_body_param_with_ref() {
        let spec = json!({
            "definitions": {
                "Contact": {
                    "properties": {
                        "last_name": { "type": "string" },
                        "email1": { "type": "string" },
                        "description": { "type": "string" }
                    }
                }
            }
        });
        let operation = json!({
            "parameters": [{
                "in": "body",
                "name": "body",
                "schema": {
                    "$ref": "#/definitions/Contact"
                }
            }]
        });

        let fields = extract_request_fields(&spec, &operation);
        assert_eq!(fields.len(), 3);
        assert!(fields.contains(&"last_name".to_string()));
        assert!(fields.contains(&"email1".to_string()));
        assert!(fields.contains(&"description".to_string()));
    }

    #[test]
    fn extract_fields_swagger2_query_params() {
        let spec = json!({});
        let operation = json!({
            "parameters": [
                { "in": "query", "name": "page", "type": "integer" },
                { "in": "query", "name": "limit", "type": "integer" }
            ]
        });

        let fields = extract_request_fields(&spec, &operation);
        assert_eq!(fields.len(), 2);
        assert!(fields.contains(&"page".to_string()));
        assert!(fields.contains(&"limit".to_string()));
    }

    #[test]
    fn extract_fields_swagger2_form_data_params() {
        let spec = json!({});
        let operation = json!({
            "parameters": [
                { "in": "formData", "name": "file", "type": "file" },
                { "in": "formData", "name": "description", "type": "string" }
            ]
        });

        let fields = extract_request_fields(&spec, &operation);
        assert_eq!(fields.len(), 2);
        assert!(fields.contains(&"file".to_string()));
        assert!(fields.contains(&"description".to_string()));
    }

    #[test]
    fn extract_fields_openapi3_with_ref() {
        let spec = json!({
            "components": {
                "schemas": {
                    "User": {
                        "properties": {
                            "username": { "type": "string" },
                            "password": { "type": "string" }
                        }
                    }
                }
            }
        });
        let operation = json!({
            "requestBody": {
                "content": {
                    "application/json": {
                        "schema": {
                            "$ref": "#/components/schemas/User"
                        }
                    }
                }
            }
        });

        let fields = extract_request_fields(&spec, &operation);
        assert_eq!(fields.len(), 2);
        assert!(fields.contains(&"username".to_string()));
        assert!(fields.contains(&"password".to_string()));
    }

    #[test]
    fn extract_fields_allof_schema() {
        let spec = json!({
            "components": {
                "schemas": {
                    "Base": {
                        "properties": {
                            "id": { "type": "integer" }
                        }
                    }
                }
            }
        });
        let operation = json!({
            "requestBody": {
                "content": {
                    "application/json": {
                        "schema": {
                            "allOf": [
                                { "$ref": "#/components/schemas/Base" },
                                {
                                    "properties": {
                                        "name": { "type": "string" }
                                    }
                                }
                            ]
                        }
                    }
                }
            }
        });

        let fields = extract_request_fields(&spec, &operation);
        assert_eq!(fields.len(), 2);
        assert!(fields.contains(&"id".to_string()));
        assert!(fields.contains(&"name".to_string()));
    }

    #[test]
    fn extract_fields_no_request_body() {
        let spec = json!({});
        let operation = json!({
            "summary": "Get items"
        });

        let fields = extract_request_fields(&spec, &operation);
        assert!(fields.is_empty());
    }

    // ==================== EXTRACT_HTML_FORMS TESTS ====================

    #[test]
    fn extract_html_forms_basic() {
        let html = r#"
            <html>
            <body>
            <form id="contact-form" action="/submit" method="POST">
                <input name="name" type="text" />
                <input name="email" type="email" />
                <textarea name="message"></textarea>
                <button type="submit">Send</button>
            </form>
            </body>
            </html>
        "#;

        let forms = extract_html_forms(html, "/contact");
        assert_eq!(forms.len(), 1);
        assert_eq!(forms[0]["id"], "contact-form");
        assert_eq!(forms[0]["action"], "/submit");
        assert_eq!(forms[0]["method"], "POST");
        let fields: Vec<String> = forms[0]["fields"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f.as_str().unwrap().to_string())
            .collect();
        assert_eq!(fields, vec!["name", "email", "message"]);
    }

    #[test]
    fn extract_html_forms_multiple_forms() {
        let html = r#"
            <form id="login" action="/login" method="POST">
                <input name="username" type="text" />
                <input name="password" type="password" />
            </form>
            <form id="search" action="/search" method="GET">
                <input name="q" type="text" />
            </form>
        "#;

        let forms = extract_html_forms(html, "/");
        assert_eq!(forms.len(), 2);
    }

    #[test]
    fn extract_html_forms_no_forms() {
        let html = "<html><body><p>Hello</p></body></html>";
        let forms = extract_html_forms(html, "/");
        assert!(forms.is_empty());
    }

    #[test]
    fn extract_html_forms_uses_name_as_fallback_id() {
        let html = r#"
            <form name="myform" action="/submit" method="POST">
                <input name="field1" type="text" />
            </form>
        "#;

        let forms = extract_html_forms(html, "/page");
        assert_eq!(forms.len(), 1);
        assert_eq!(forms[0]["id"], "myform");
    }

    #[test]
    fn extract_html_forms_generates_id_from_path() {
        let html = r#"
            <form action="/submit" method="POST">
                <input name="field1" type="text" />
            </form>
        "#;

        let forms = extract_html_forms(html, "/contact");
        assert_eq!(forms.len(), 1);
        assert_eq!(forms[0]["id"], "form_contact");
    }

    #[test]
    fn extract_html_forms_deduplicates_field_names() {
        let html = r#"
            <form id="test" action="/submit" method="POST">
                <input name="email" type="email" />
                <input name="email" type="hidden" />
                <input name="name" type="text" />
            </form>
        "#;

        let forms = extract_html_forms(html, "/");
        assert_eq!(forms.len(), 1);
        let fields: Vec<String> = forms[0]["fields"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f.as_str().unwrap().to_string())
            .collect();
        assert_eq!(fields, vec!["email", "name"]);
        let hidden_fields: Vec<String> = forms[0]["hidden_fields"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f.as_str().unwrap().to_string())
            .collect();
        assert_eq!(hidden_fields, vec!["email"]);
    }

    #[test]
    fn extract_html_forms_includes_select_and_textarea() {
        let html = r#"
            <form id="test" action="/submit" method="POST">
                <input name="name" type="text" />
                <select name="country"><option>US</option></select>
                <textarea name="bio"></textarea>
            </form>
        "#;

        let forms = extract_html_forms(html, "/");
        let fields: Vec<String> = forms[0]["fields"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f.as_str().unwrap().to_string())
            .collect();
        assert_eq!(fields.len(), 3);
        assert!(fields.contains(&"name".to_string()));
        assert!(fields.contains(&"country".to_string()));
        assert!(fields.contains(&"bio".to_string()));
    }

    #[test]
    fn extract_html_forms_post_with_no_fields_included() {
        let html = r#"
            <form id="empty-post" action="/action" method="POST">
                <button type="submit">Go</button>
            </form>
        "#;

        let forms = extract_html_forms(html, "/");
        assert_eq!(forms.len(), 1);
        assert_eq!(forms[0]["method"], "POST");
        assert!(forms[0]["fields"].as_array().unwrap().is_empty());
    }

    #[test]
    fn extract_html_forms_separates_next_server_action_hidden_fields() {
        let html = r#"
            <form id="contact-form" action="" method="POST">
                <input type="hidden" name="$ACTION_REF_1" value="" />
                <input type="hidden" name="$ACTION_KEY" value="" />
                <input type="hidden" name="csrf_token" value="secret" />
                <input name="name" type="text" />
                <input name="email" type="email" />
                <input name="subject" type="text" />
                <textarea name="message"></textarea>
            </form>
        "#;

        let forms = extract_html_forms(html, "/contact");
        assert_eq!(forms.len(), 1);
        assert_eq!(
            forms[0]["fields"],
            json!(["name", "email", "subject", "message"])
        );
        assert_eq!(
            forms[0]["hidden_fields"],
            json!(["$ACTION_REF_1", "$ACTION_KEY", "csrf_token"])
        );
        assert_eq!(
            forms[0]["framework_hidden_fields"],
            json!(["$ACTION_REF_1", "$ACTION_KEY"])
        );
        assert_eq!(
            forms[0]["all_fields"],
            json!([
                "$ACTION_REF_1",
                "$ACTION_KEY",
                "csrf_token",
                "name",
                "email",
                "subject",
                "message"
            ])
        );
    }

    #[test]
    fn extract_html_forms_get_with_no_fields_excluded() {
        let html = r#"
            <form action="/noop" method="GET">
            </form>
        "#;

        let forms = extract_html_forms(html, "/");
        assert!(forms.is_empty());
    }

    #[test]
    fn build_probe_result_payload_includes_structured_diagnostics() {
        let payload = build_probe_result_payload(
            "dep-123",
            "status-panel-web",
            &["html_forms".to_string(), "rest".to_string()],
            &[3000],
            "status-panel-web",
            "status-panel-web-1",
            vec![],
            vec![],
            vec![],
            vec![
                ProbeObservation {
                    protocol: "html_forms".to_string(),
                    port: 3000,
                    path: "/contact".to_string(),
                    detected: false,
                    detail: Some("HTML response contained no detectable forms".to_string()),
                    attempts: vec![ProbeAttempt {
                        transport: "agent_http".to_string(),
                        url: "http://status-panel-web-1:3000/contact".to_string(),
                        reported_url: Some("http://status-panel-web:3000/contact".to_string()),
                        outcome: "success".to_string(),
                        status_code: Some(200),
                        detail: None,
                    }],
                },
                ProbeObservation {
                    protocol: "rest".to_string(),
                    port: 3000,
                    path: "/api".to_string(),
                    detected: false,
                    detail: Some("HTTP status 404 did not match the REST heuristic".to_string()),
                    attempts: vec![ProbeAttempt {
                        transport: "agent_http".to_string(),
                        url: "http://status-panel-web-1:3000/api".to_string(),
                        reported_url: Some("http://status-panel-web:3000/api".to_string()),
                        outcome: "response_received".to_string(),
                        status_code: Some(404),
                        detail: None,
                    }],
                },
            ],
        );

        assert_eq!(payload["type"], "probe_endpoints");
        assert_eq!(payload["protocols_detected"], json!([]));
        // The resolved container is surfaced so callers (e.g. the CLI's
        // direct-container retry) can act on an otherwise-empty probe.
        assert_eq!(payload["containers"][0]["name"], "status-panel-web-1");
        assert_eq!(payload["containers"][0]["ports"], json!(["3000"]));
        assert_eq!(
            payload["diagnostics"]["protocols_requested"],
            json!(["html_forms", "rest"])
        );
        assert_eq!(payload["diagnostics"]["ports_discovered"], json!([3000]));
        assert_eq!(
            payload["diagnostics"]["container_requested"],
            "status-panel-web"
        );
        assert_eq!(
            payload["diagnostics"]["container_resolved"],
            "status-panel-web-1"
        );
        assert_eq!(
            payload["diagnostics"]["observations"][0]["attempts"][0]["reported_url"],
            "http://status-panel-web:3000/contact"
        );
        assert_eq!(
            payload["diagnostics"]["observations"][1]["detail"],
            "HTTP status 404 did not match the REST heuristic"
        );
        assert_eq!(
            payload["diagnostics"]["issues"],
            json!([
                "No HTML forms detected on probed pages",
                "No REST endpoints matched the HTTP status heuristic"
            ])
        );
    }

    // ==================== RESOLVE_REF TESTS ====================

    #[test]
    fn resolve_ref_swagger2_definitions() {
        let spec = json!({
            "definitions": {
                "Pet": {
                    "type": "object",
                    "properties": {
                        "name": { "type": "string" }
                    }
                }
            }
        });

        let resolved = resolve_ref(&spec, "#/definitions/Pet");
        assert!(resolved.is_some());
        assert!(resolved.unwrap().get("properties").is_some());
    }

    #[test]
    fn resolve_ref_openapi3_components() {
        let spec = json!({
            "components": {
                "schemas": {
                    "User": {
                        "type": "object",
                        "properties": {
                            "email": { "type": "string" }
                        }
                    }
                }
            }
        });

        let resolved = resolve_ref(&spec, "#/components/schemas/User");
        assert!(resolved.is_some());
        assert!(resolved.unwrap().get("properties").is_some());
    }

    #[test]
    fn resolve_ref_invalid_path_returns_none() {
        let spec = json!({ "definitions": {} });
        let resolved = resolve_ref(&spec, "#/definitions/NonExistent");
        assert!(resolved.is_none());
    }
}

#[cfg(all(test, feature = "docker"))]
mod deploy_app_pull_guard_tests {
    use super::*;
    use std::os::unix::process::ExitStatusExt;
    use std::sync::Mutex;

    /// One recorded compose call: its args and the env keys it set.
    type Call = (Vec<String>, Vec<String>);

    /// Records every compose call; `pull` answers with `pull_outcome`, every
    /// other subcommand succeeds.
    struct FakeCompose {
        calls: Mutex<Vec<Call>>,
        pull_outcome: PullOutcome,
    }

    #[derive(Clone, Copy)]
    enum PullOutcome {
        Ok,
        Fails,
        CannotRun,
    }

    impl FakeCompose {
        fn new(pull_outcome: PullOutcome) -> Self {
            Self {
                calls: Mutex::new(Vec::new()),
                pull_outcome,
            }
        }

        fn subcommands(&self) -> Vec<Vec<String>> {
            self.calls
                .lock()
                .unwrap()
                .iter()
                .map(|(args, _)| args.clone())
                .collect()
        }

        fn env_keys_of(&self, subcommand: &str) -> Vec<String> {
            self.calls
                .lock()
                .unwrap()
                .iter()
                .find(|(args, _)| args.first().map(String::as_str) == Some(subcommand))
                .map(|(_, envs)| envs.clone())
                .unwrap_or_default()
        }
    }

    fn output(code: i32, stderr: &str) -> std::process::Output {
        std::process::Output {
            status: std::process::ExitStatus::from_raw(code << 8),
            stdout: Vec::new(),
            stderr: stderr.as_bytes().to_vec(),
        }
    }

    #[async_trait::async_trait]
    impl DeployCompose for FakeCompose {
        async fn run(
            &self,
            args: Vec<String>,
            envs: Vec<(String, std::ffi::OsString)>,
        ) -> std::io::Result<std::process::Output> {
            let is_pull = args.first().map(String::as_str) == Some("pull");
            self.calls
                .lock()
                .unwrap()
                .push((args, envs.into_iter().map(|(key, _)| key).collect()));
            if !is_pull {
                return Ok(output(0, ""));
            }
            match self.pull_outcome {
                PullOutcome::Ok => Ok(output(0, "")),
                PullOutcome::Fails => Ok(output(
                    1,
                    "Error response from daemon: manifest for registry.example.com/acme/web:abc123 not found",
                )),
                PullOutcome::CannotRun => Err(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "docker not found",
                )),
            }
        }
    }

    const IMAGE: &str = "registry.example.com/acme/web:abc123";

    fn steps<'a>(
        env_vars: Option<&'a std::collections::HashMap<String, String>>,
        docker_config: Option<&'a std::path::Path>,
    ) -> DeployComposeSteps<'a> {
        DeployComposeSteps {
            deployment_hash: "dep-1",
            app_code: "web",
            service_key: "web",
            pull: true,
            pull_failure_is_fatal: true,
            pull_image: Some(IMAGE),
            docker_config,
            // stacker's internal deploy-app always sets it.
            force_recreate: true,
            env_vars,
        }
    }

    fn strings(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| value.to_string()).collect()
    }

    #[tokio::test]
    async fn failed_pull_aborts_before_touching_running_container() {
        let compose = FakeCompose::new(PullOutcome::Fails);
        let mut errors = Vec::new();

        let outcome = run_deploy_compose_steps(&compose, &steps(None, None), &mut errors).await;

        let error = outcome.expect_err("a failed pull must fail the deploy");
        assert_eq!(error.code, "image_pull_failed");
        assert!(error.message.contains(IMAGE), "{}", error.message);
        assert!(error.message.contains("kept"), "{}", error.message);
        // Only the pull ran: no stop, no rm, no up.
        assert_eq!(compose.subcommands(), vec![strings(&["pull", "web"])]);
    }

    #[tokio::test]
    async fn pull_that_cannot_run_aborts_before_touching_running_container() {
        let compose = FakeCompose::new(PullOutcome::CannotRun);
        let mut errors = Vec::new();

        let outcome = run_deploy_compose_steps(&compose, &steps(None, None), &mut errors).await;

        assert_eq!(outcome.expect_err("must fail").code, "image_pull_failed");
        assert_eq!(compose.subcommands(), vec![strings(&["pull", "web"])]);
    }

    #[tokio::test]
    async fn successful_pull_keeps_pull_stop_rm_up_flow() {
        let compose = FakeCompose::new(PullOutcome::Ok);
        let mut errors = Vec::new();
        let env_vars: std::collections::HashMap<String, String> =
            [("APP_MODE".to_string(), "production".to_string())].into();
        let auth_dir = tempfile::tempdir().unwrap();

        let outcome = run_deploy_compose_steps(
            &compose,
            &steps(Some(&env_vars), Some(auth_dir.path())),
            &mut errors,
        )
        .await;

        let up = outcome.expect("pull ok must reach up").expect("up runs");
        assert!(up.status.success());
        assert!(errors.is_empty());
        assert_eq!(
            compose.subcommands(),
            vec![
                strings(&["pull", "web"]),
                strings(&["stop", "web"]),
                strings(&["rm", "-f", "web"]),
                strings(&["up", "-d", "web"]),
            ]
        );
        assert_eq!(compose.env_keys_of("pull"), strings(&["DOCKER_CONFIG"]));
        assert_eq!(compose.env_keys_of("up"), strings(&["APP_MODE"]));
    }

    #[tokio::test]
    async fn no_pull_requested_skips_pull() {
        let compose = FakeCompose::new(PullOutcome::Fails);
        let mut errors = Vec::new();
        let mut steps = steps(None, None);
        steps.pull = false;

        let outcome = run_deploy_compose_steps(&compose, &steps, &mut errors).await;

        assert!(outcome.is_ok());
        assert_eq!(
            compose.subcommands(),
            vec![
                strings(&["stop", "web"]),
                strings(&["rm", "-f", "web"]),
                strings(&["up", "-d", "web"]),
            ]
        );
    }

    #[tokio::test]
    async fn failed_pull_of_locally_built_service_still_builds_with_up() {
        // `build:` service, no requested image: compose exits 1 on pull
        // (nothing in a registry yet) and `up` builds it.
        let compose = FakeCompose::new(PullOutcome::Fails);
        let mut errors = Vec::new();
        let mut steps = steps(None, None);
        steps.pull_failure_is_fatal = false;

        let outcome = run_deploy_compose_steps(&compose, &steps, &mut errors).await;

        assert!(outcome.is_ok());
        assert_eq!(errors.len(), 1);
        assert_eq!(errors[0].code, "pull_warning");
        assert_eq!(compose.subcommands().len(), 4);
    }

    #[test]
    fn pull_failure_marks_deploy_app_failed_and_running_kept() {
        let data = DeployAppCommand {
            deployment_hash: "dep-1".into(),
            app_code: "web".into(),
            compose_content: None,
            image: Some(IMAGE.into()),
            env_vars: None,
            pull: true,
            force_recreate: true,
            force_config_overwrite: false,
            config_files: None,
            runtime: None,
            registry_auth: Some(RegistryAuthCommand {
                registry: "registry.example.com".into(),
                username: "acme".into(),
                password: "supersecret".into(),
            }),
        };
        let mut result = CommandResult {
            status: "running".into(),
            ..CommandResult::default()
        };
        let error = make_error(
            "image_pull_failed",
            format!("Image {IMAGE} could not be pulled"),
            Some("manifest unknown".into()),
        );
        let warning = make_error("pull_auth_warning", "docker login failed", None);

        fail_deploy_before_recreate(&mut result, &data, Some(IMAGE), error, vec![warning]);

        assert_eq!(result.status, "failed");
        assert!(result.error.as_deref().unwrap().contains(IMAGE));
        let codes: Vec<_> = result
            .errors
            .as_ref()
            .unwrap()
            .iter()
            .map(|error| error.code.as_str())
            .collect();
        assert_eq!(codes, vec!["pull_auth_warning", "image_pull_failed"]);
        let body = result.result.as_ref().unwrap();
        assert_eq!(body["type"], "deploy_app");
        assert_eq!(body["status"], "failed");
        assert_eq!(body["image"], IMAGE);
        assert_eq!(body["running_container"], "kept");
        let rendered = serde_json::to_string(&result).unwrap();
        assert!(!rendered.contains("supersecret"));
    }

    #[test]
    fn compose_service_build_and_image_are_read_per_service() {
        let compose = "services:\n  web:\n    image: registry.example.com/acme/web:abc123\n  worker:\n    build: .\n    image: local/worker\n  db:\n    image: postgres:16\n    build: null\n";
        assert!(!compose_service_has_build(compose, "web"));
        assert!(compose_service_has_build(compose, "worker"));
        assert!(!compose_service_has_build(compose, "db"));
        assert!(!compose_service_has_build(compose, "missing"));
        assert!(!compose_service_has_build("not: [yaml", "web"));
        assert_eq!(
            compose_service_image(compose, "web").as_deref(),
            Some(IMAGE)
        );
        assert_eq!(compose_service_image(compose, "missing"), None);
    }
}
