use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use axum::extract::{Path, Request, State};
use axum::http::StatusCode;
use axum::middleware::{Next, from_fn_with_state};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::json;
use tracing::info;

use tavily_core::ProxyCore;
use tavily_core::config::Config;
use tavily_core::key_pool::mask_key;
use tavily_core::token_status::{
    AdminActionResponse, CreateTokenParams, TokenPenaltyInfo, TokenStatusItem, TokenStatusReport,
    apply_token_create_surgery, apply_token_delete_surgery, apply_token_update_surgery,
    format_filter_route, write_config_atomic,
};

#[derive(Clone)]
pub struct AdminState {
    pub core: Arc<ProxyCore>,
    pub config_path: PathBuf,
    pub admin_addr: SocketAddr,
    pub admin_key: Option<String>,
}

pub fn admin_router(
    core: Arc<ProxyCore>,
    config_path: PathBuf,
    admin_addr: SocketAddr,
    admin_key: Option<String>,
) -> Router {
    let state = AdminState {
        core,
        config_path,
        admin_addr,
        admin_key,
    };

    Router::new()
        .route("/admin", get(handle_admin_ui))
        .route(
            "/admin/tokens",
            get(handle_token_status).post(handle_create_token),
        )
        .route(
            "/admin/tokens/{target}",
            axum::routing::patch(handle_update_token).delete(handle_delete_token),
        )
        .route("/admin/tokens/{target}/unban", post(handle_unban_token))
        .route("/admin/token-status", get(handle_token_status))
        .route("/admin/reload", post(handle_reload))
        .layer(from_fn_with_state(state.clone(), admin_security_middleware))
        .with_state(state)
}

async fn admin_security_middleware(
    State(state): State<AdminState>,
    req: Request,
    next: Next,
) -> Response {
    let path = req.uri().path();
    let is_ui_path = path == "/admin" || path == "/admin/";

    if let Some(expected_key) = &state.admin_key {
        let auth_header = req
            .headers()
            .get("Authorization")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .map(|s| s.trim());

        let x_admin_key = req
            .headers()
            .get("X-Admin-Key")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.trim());

        let matched = match (auth_header, x_admin_key) {
            (Some(token), _) if token == expected_key => true,
            (_, Some(token)) if token == expected_key => true,
            _ => false,
        };

        if !matched && !is_ui_path {
            return (
                StatusCode::UNAUTHORIZED,
                Json(json!({
                    "version": 1,
                    "error": {
                        "code": "unauthorized",
                        "message": "missing or invalid admin key"
                    }
                })),
            )
                .into_response();
        }
    } else if !is_ui_path {
        let has_header = req
            .headers()
            .get("X-Tavily-Admin")
            .and_then(|v| v.to_str().ok())
            .map(|v| v.trim() == "1")
            .unwrap_or(false);

        if !has_header {
            return Response::builder()
                .status(StatusCode::BAD_REQUEST)
                .body(axum::body::Body::from(
                    "X-Tavily-Admin: 1 header is required",
                ))
                .unwrap();
        }
    }

    let mut resp = next.run(req).await;
    resp.headers_mut().remove("access-control-allow-origin");
    resp.headers_mut().remove("access-control-allow-methods");
    resp.headers_mut().remove("access-control-allow-headers");
    resp.headers_mut()
        .remove("access-control-allow-credentials");
    resp
}

async fn handle_admin_ui() -> impl IntoResponse {
    let html = include_str!("admin.html");
    (
        [
            (axum::http::header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (
                axum::http::header::CACHE_CONTROL,
                "no-cache, must-revalidate",
            ),
        ],
        html,
    )
}

async fn handle_token_status(State(state): State<AdminState>) -> impl IntoResponse {
    let (active_tokens, orphans_count) = state.core.auth.get_active_tokens_info();
    let (ledger_path, ledger_status, updated_at) = state.core.auth.ledger_info();

    let abs_config = std::fs::canonicalize(&state.config_path)
        .unwrap_or_else(|_| state.config_path.clone())
        .display()
        .to_string();

    let mut items = Vec::new();
    for t in active_tokens {
        let name = t.name.unwrap_or_else(|| "(unnamed)".to_string());
        let masked = mask_key(&t.key);
        let limit_30d = t.max_requests_per_month;
        let remaining_30d = limit_30d.map(|l| l.saturating_sub(t.settled_usage_30d));

        items.push(TokenStatusItem {
            name,
            token_key: masked,
            rpm: t.rpm,
            max_concurrency: t.max_concurrency,
            settled_usage_30d: t.settled_usage_30d,
            limit_30d,
            remaining_30d,
            filter_route: format_filter_route(t.filter.as_deref()),
            penalty: Some(TokenPenaltyInfo {
                status: t.penalty_status,
                escalation_level: t.escalation_level,
                unlock_in_secs: t.unlock_in_secs,
                consecutive_bad_requests: t.consecutive_bad_requests,
            }),
            categories: t.categories,
            recent_7d_daily: t.recent_7d_daily,
        });
    }

    let report = TokenStatusReport {
        version: 1,
        data_source: format!("service (admin {})", state.admin_addr),
        config_path: abs_config,
        ledger_path,
        ledger_status,
        updated_at,
        tokens: items,
        orphans_count,
        error: None,
    };

    Json(report)
}

async fn handle_create_token(
    State(state): State<AdminState>,
    Json(params): Json<CreateTokenParams>,
) -> Response {
    let content = match std::fs::read_to_string(&state.config_path) {
        Ok(c) => c,
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({
                    "version": 1,
                    "error": { "code": "io_error", "message": format!("failed to read config: {e}") }
                })),
            )
                .into_response();
        }
    };

    let (new_content, key) = match apply_token_create_surgery(&content, &params) {
        Ok(res) => res,
        Err(e) => {
            let msg = e.to_string();
            let code = if msg.starts_with("ambiguous_name") || msg.starts_with("duplicate_key") {
                StatusCode::CONFLICT
            } else {
                StatusCode::BAD_REQUEST
            };
            return (
                code,
                Json(json!({
                    "version": 1,
                    "error": { "code": "surgery_rejected", "message": msg }
                })),
            )
                .into_response();
        }
    };

    let new_config = match Config::from_str_strict(&new_content) {
        Ok(c) => c,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({
                    "version": 1,
                    "error": { "code": "config_rejected", "message": e.to_string() }
                })),
            )
                .into_response();
        }
    };

    if let Err(e) = write_config_atomic(&state.config_path, &new_content) {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({
                "version": 1,
                "error": { "code": "config_write_failed", "message": e.to_string() }
            })),
        )
            .into_response();
    }

    if let Err(e) = state.core.reload_config(&new_config) {
        let _ = write_config_atomic(&state.config_path, &content);
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "version": 1,
                "error": { "code": "reload_rejected", "message": e.to_string() }
            })),
        )
            .into_response();
    }

    info!(token = %params.name, key = %mask_key(&key), "admin created new token");

    (
        StatusCode::CREATED,
        Json(json!({
            "version": 1,
            "status": "created",
            "token": {
                "name": params.name,
                "key": key,
                "max_requests_per_month": params.max_requests_per_month,
                "rpm": params.rpm,
                "max_concurrency": params.max_concurrency,
                "filter": params.filter,
            }
        })),
    )
        .into_response()
}

async fn handle_update_token(
    State(state): State<AdminState>,
    Path(target): Path<String>,
    Json(updates): Json<serde_json::Value>,
) -> Response {
    let content = match std::fs::read_to_string(&state.config_path) {
        Ok(c) => c,
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({
                    "version": 1,
                    "error": { "code": "io_error", "message": format!("failed to read config: {e}") }
                })),
            )
                .into_response();
        }
    };

    let (new_content, applied) = match apply_token_update_surgery(&content, &target, &updates) {
        Ok(res) => res,
        Err(e) => {
            let msg = e.to_string();
            let code = if msg.starts_with("token_not_found") {
                StatusCode::NOT_FOUND
            } else if msg.starts_with("ambiguous_name") {
                StatusCode::CONFLICT
            } else {
                StatusCode::BAD_REQUEST
            };
            return (
                code,
                Json(json!({
                    "version": 1,
                    "error": { "code": "surgery_rejected", "message": msg }
                })),
            )
                .into_response();
        }
    };

    let new_config = match Config::from_str_strict(&new_content) {
        Ok(c) => c,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({
                    "version": 1,
                    "error": { "code": "config_rejected", "message": e.to_string() }
                })),
            )
                .into_response();
        }
    };

    if let Err(e) = write_config_atomic(&state.config_path, &new_content) {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({
                "version": 1,
                "error": { "code": "config_write_failed", "message": e.to_string() }
            })),
        )
            .into_response();
    }

    if let Err(e) = state.core.reload_config(&new_config) {
        let _ = write_config_atomic(&state.config_path, &content);
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "version": 1,
                "error": { "code": "reload_rejected", "message": e.to_string() }
            })),
        )
            .into_response();
    }

    info!(target = %target, "admin updated token");

    (
        StatusCode::OK,
        Json(json!({
            "version": 1,
            "status": "updated",
            "target": target,
            "updates": applied
        })),
    )
        .into_response()
}

async fn handle_delete_token(
    State(state): State<AdminState>,
    Path(target): Path<String>,
) -> Response {
    let content = match std::fs::read_to_string(&state.config_path) {
        Ok(c) => c,
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({
                    "version": 1,
                    "error": { "code": "io_error", "message": format!("failed to read config: {e}") }
                })),
            )
                .into_response();
        }
    };

    let (new_content, resolved_name) = match apply_token_delete_surgery(&content, &target) {
        Ok(res) => res,
        Err(e) => {
            let msg = e.to_string();
            let code = if msg.starts_with("token_not_found") {
                StatusCode::NOT_FOUND
            } else if msg.starts_with("ambiguous_name") {
                StatusCode::CONFLICT
            } else {
                StatusCode::BAD_REQUEST
            };
            return (
                code,
                Json(json!({
                    "version": 1,
                    "error": { "code": "surgery_rejected", "message": msg }
                })),
            )
                .into_response();
        }
    };

    let new_config = match Config::from_str_strict(&new_content) {
        Ok(c) => c,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({
                    "version": 1,
                    "error": { "code": "config_rejected", "message": e.to_string() }
                })),
            )
                .into_response();
        }
    };

    if let Err(e) = write_config_atomic(&state.config_path, &new_content) {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({
                "version": 1,
                "error": { "code": "config_write_failed", "message": e.to_string() }
            })),
        )
            .into_response();
    }

    if let Err(e) = state.core.reload_config(&new_config) {
        let _ = write_config_atomic(&state.config_path, &content);
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "version": 1,
                "error": { "code": "reload_rejected", "message": e.to_string() }
            })),
        )
            .into_response();
    }

    info!(token = %resolved_name, "admin deleted token");

    (
        StatusCode::OK,
        Json(json!({
            "version": 1,
            "status": "deleted",
            "name": resolved_name
        })),
    )
        .into_response()
}

async fn handle_unban_token(
    State(state): State<AdminState>,
    Path(target): Path<String>,
) -> Response {
    let (active_tokens, _) = state.core.auth.get_active_tokens_info();
    let matches: Vec<_> = active_tokens
        .into_iter()
        .filter(|t| t.name.as_deref() == Some(&target) || t.key == target)
        .collect();

    if matches.is_empty() {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({
                "version": 1,
                "error": { "code": "token_not_found", "message": format!("token '{target}' not found") }
            })),
        )
            .into_response();
    }

    if matches.len() > 1 {
        return (
            StatusCode::CONFLICT,
            Json(json!({
                "version": 1,
                "error": { "code": "ambiguous_name", "message": format!("multiple tokens match '{target}'") }
            })),
        )
            .into_response();
    }

    let target_token = &matches[0];
    let before_penalty = json!({
        "status": target_token.penalty_status,
        "escalation_level": target_token.escalation_level,
        "unlock_in_secs": target_token.unlock_in_secs,
    });

    state.core.auth.reset_penalty(&target_token.key);

    let name = target_token
        .name
        .clone()
        .unwrap_or_else(|| "(unnamed)".to_string());
    info!(
        action = "unban",
        name = %name,
        key = %mask_key(&target_token.key),
        before_status = %target_token.penalty_status,
        after_status = "cleared",
        "admin unbanned token"
    );

    let resp = AdminActionResponse {
        version: 1,
        action: "unban".to_string(),
        name,
        before: json!({ "penalty": before_penalty }),
        after: json!({ "penalty": { "status": "cleared" } }),
        applied: Some("hot_reload".to_string()),
        error: None,
    };

    (StatusCode::OK, Json(resp)).into_response()
}

async fn handle_reload(State(state): State<AdminState>) -> Response {
    let content = match std::fs::read_to_string(&state.config_path) {
        Ok(c) => c,
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({
                    "version": 1,
                    "error": { "code": "io_error", "message": format!("failed to read config: {e}") }
                })),
            )
                .into_response();
        }
    };

    let new_config = match Config::from_str_strict(&content) {
        Ok(c) => c,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({
                    "version": 1,
                    "error": { "code": "config_rejected", "message": e.to_string() }
                })),
            )
                .into_response();
        }
    };

    if let Err(e) = state.core.reload_config(&new_config) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "version": 1,
                "error": { "code": "config_rejected", "message": e.to_string() }
            })),
        )
            .into_response();
    }

    info!("admin hot-reload completed successfully");
    (
        StatusCode::OK,
        Json(json!({
            "version": 1,
            "status": "reloaded"
        })),
    )
        .into_response()
}
