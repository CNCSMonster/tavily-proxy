use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use axum::{
    Json,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use serde_json::Value;
use tracing::{Instrument, info, info_span};

use tavily_core::{ProxyCore, ProxyError};

static NEXT_REQUEST_ID: AtomicU64 = AtomicU64::new(1);

fn extract_bearer_token(headers: &HeaderMap) -> Option<&str> {
    headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
}

/// The caller's proxy key, or the error to return when it is missing.
///
/// Tavily's own wording on purpose: a client must not be able to tell this
/// service apart from the official API, nor probe which keys exist.
fn required_proxy_key(headers: &HeaderMap) -> Result<&str, ProxyError> {
    extract_bearer_token(headers)
        .ok_or_else(|| ProxyError::Unauthorized("Unauthorized: missing or invalid API key.".into()))
}

fn error_response(err: &ProxyError) -> Response {
    let (status, body) = err.client_response();
    let mut response = (
        StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_GATEWAY),
        Json(body),
    )
        .into_response();
    if let Some(retry_after) = err.client_retry_after()
        && let Ok(val) = retry_after.parse()
    {
        response
            .headers_mut()
            .insert(axum::http::header::RETRY_AFTER, val);
    }
    response
}

pub async fn handle_search(
    State(core): State<Arc<ProxyCore>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> impl IntoResponse {
    proxy(core, headers, body, "/search").await
}

pub async fn handle_extract(
    State(core): State<Arc<ProxyCore>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> impl IntoResponse {
    proxy(core, headers, body, "/extract").await
}

pub async fn handle_crawl(
    State(core): State<Arc<ProxyCore>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> impl IntoResponse {
    proxy(core, headers, body, "/crawl").await
}

pub async fn handle_map(
    State(core): State<Arc<ProxyCore>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> impl IntoResponse {
    proxy(core, headers, body, "/map").await
}

pub async fn handle_research(
    State(core): State<Arc<ProxyCore>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> impl IntoResponse {
    proxy(core, headers, body, "/research").await
}

pub async fn handle_get_research(
    State(core): State<Arc<ProxyCore>>,
    headers: HeaderMap,
    Path(request_id): Path<String>,
) -> impl IntoResponse {
    proxy_get(core, headers, request_id).await
}

pub async fn handle_usage(State(core): State<Arc<ProxyCore>>, headers: HeaderMap) -> Response {
    let proxy_key = match required_proxy_key(&headers) {
        Ok(k) => k,
        Err(err) => return error_response(&err),
    };

    let usage = match core.auth.query_usage(proxy_key) {
        Some(u) => u,
        None => {
            return error_response(&ProxyError::Unauthorized(
                "Unauthorized: missing or invalid API key.".into(),
            ));
        }
    };

    let plan_name = match &usage.name {
        Some(name) => format!("Proxy ({name})"),
        None => "Proxy".to_string(),
    };

    // 分类分账：search_usage 只含 /search，依此类推；
    // key 级与 account 级口径一致（本代理只有 token 级一个真源）。
    let cat = |category: tavily_core::quota::UsageCategory| {
        usage.categories.get(&category).copied().unwrap_or(0)
    };
    let (search_usage, extract_usage) = (
        cat(tavily_core::quota::UsageCategory::Search),
        cat(tavily_core::quota::UsageCategory::Extract),
    );
    let (crawl_usage, map_usage, research_usage) = (
        cat(tavily_core::quota::UsageCategory::Crawl),
        cat(tavily_core::quota::UsageCategory::Map),
        cat(tavily_core::quota::UsageCategory::Research),
    );

    let chain = core.chain_for(proxy_key);
    let (filter_mode, filter_rules): (&str, Vec<String>) = if chain.is_empty() {
        ("exempt", Vec::new())
    } else {
        (
            "active",
            chain.names().into_iter().map(String::from).collect(),
        )
    };

    let (penalty_status, jailed_until_iso) = if usage.penalty_locked {
        ("locked", None)
    } else if let Some(until) = usage.penalty_jailed_until {
        let now = std::time::Instant::now();
        if until > now {
            let remaining = until - now;
            let expiry_utc =
                chrono::Utc::now() + chrono::Duration::from_std(remaining).unwrap_or_default();
            ("jailed", Some(expiry_utc.to_rfc3339()))
        } else {
            ("normal", None)
        }
    } else {
        ("normal", None)
    };

    let next_rollover_at = (chrono::Utc::now().date_naive() + chrono::Days::new(1))
        .and_hms_opt(0, 0, 0)
        .unwrap()
        .and_utc()
        .to_rfc3339();

    let body = serde_json::json!({
        "key": {
            "usage": usage.used_requests,
            "limit": usage.max_requests_per_month,
            "search_usage": search_usage,
            "crawl_usage": crawl_usage,
            "extract_usage": extract_usage,
            "map_usage": map_usage,
            "research_usage": research_usage,
            "rpm": usage.rpm,
            "max_concurrency": usage.max_concurrency,
        },
        "account": {
            "current_plan": plan_name,
            "plan_usage": usage.used_requests,
            "plan_limit": usage.max_requests_per_month,
            "search_usage": search_usage,
            "crawl_usage": crawl_usage,
            "extract_usage": extract_usage,
            "map_usage": map_usage,
            "research_usage": research_usage,
            "paygo_usage": 0,
            "paygo_limit": serde_json::Value::Null,
        },
        "proxy": {
            "rpm": usage.rpm,
            "max_concurrency": usage.max_concurrency,
            "window_days": 30,
            "next_rollover_at": next_rollover_at,
            "filter": {
                "mode": filter_mode,
                "rules": filter_rules,
            },
            "penalty": {
                "status": penalty_status,
                "escalation_level": usage.penalty_escalation_level,
                "jailed_until": jailed_until_iso,
            }
        }
    });

    (StatusCode::OK, Json(body)).into_response()
}

pub async fn handle_health(State(core): State<Arc<ProxyCore>>) -> impl IntoResponse {
    use std::sync::atomic::Ordering::Relaxed;
    Json(serde_json::json!({
        "status": "ok",
        "stats": {
            "total_requests": core.stats.total_requests.load(Relaxed),
            "status_200": core.stats.status_200.load(Relaxed),
            "status_400_blocked": core.stats.status_400_blocked.load(Relaxed),
            "status_429": core.stats.status_429.load(Relaxed),
            "status_5xx": core.stats.status_5xx.load(Relaxed),
            "tavily_calls": core.stats.tavily_calls.load(Relaxed),
            "tavily_ms_total": core.stats.tavily_ms_total.load(Relaxed),
            "filter_calls": core.stats.filter_calls.load(Relaxed),
            "filter_ms_total": core.stats.filter_ms_total.load(Relaxed),
        }
    }))
}

/// Proxy one call, with the log lines to go with it.
///
/// Everything logged while handling this request — key rotation, filter verdicts,
/// upstream failures — happens inside one span, so the log stays readable per
/// request even when several are in flight. The span never includes the
/// credential: only the caller's configured name, or `-`.
async fn proxy(
    core: Arc<ProxyCore>,
    headers: HeaderMap,
    body: Value,
    endpoint: &'static str,
) -> Response {
    let request_id = NEXT_REQUEST_ID.fetch_add(1, Ordering::Relaxed);
    let span = info_span!("request", id = request_id, endpoint);

    async move {
        let started = Instant::now();

        let outcome = match required_proxy_key(&headers) {
            Err(err) => Outcome::Rejected {
                err,
                key_name: None,
            },
            Ok(proxy_key) => {
                // Resolve the caller's name here for the access log. The core
                // authenticates again — it must not trust its caller — but that
                // check has no side effects, so the second one costs a lookup.
                match core.authenticate(proxy_key) {
                    Err(err) => Outcome::Rejected {
                        err,
                        key_name: None,
                    },
                    Ok(key_name) => {
                        let response = match endpoint {
                            "/search" => core.search(proxy_key, body).await,
                            "/crawl" => core.crawl(proxy_key, body).await,
                            "/map" => core.map(proxy_key, body).await,
                            "/research" => core.research(proxy_key, body).await,
                            _ => core.extract(proxy_key, body).await,
                        };
                        match response {
                            Ok(proxied) => Outcome::Proxied {
                                body: proxied.body,
                                timing: proxied.timing,
                                key_name,
                            },
                            Err(err) => Outcome::Rejected { err, key_name },
                        }
                    }
                }
            }
        };

        // One summary line per request: status and latency for the access log,
        // plus which client key it was, so usage can be counted per client.
        let elapsed_ms = started.elapsed().as_millis() as u64;
        match outcome {
            Outcome::Proxied {
                body,
                timing,
                key_name,
            } => {
                info!(
                    status = 200,
                    elapsed_ms,
                    tavily_ms = timing.tavily_ms,
                    filter_input_ms = timing.filter_input_ms,
                    filter_output_ms = timing.filter_output_ms,
                    filter_calls = timing.filter_calls,
                    blocked_items = timing.blocked_items,
                    key = timing.upstream_key.as_deref().unwrap_or("-"),
                    key_name = key_name.as_deref().unwrap_or("-"),
                    "request served"
                );
                (StatusCode::OK, Json(body)).into_response()
            }
            Outcome::Rejected { err, key_name } => {
                let (status, body) = err.client_response();
                info!(
                    status,
                    elapsed_ms,
                    key_name = key_name.as_deref().unwrap_or("-"),
                    reason = %body["detail"]["error"].as_str().unwrap_or("-"),
                    "request rejected"
                );
                let mut response = (
                    StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_GATEWAY),
                    Json(body),
                )
                    .into_response();
                if let Some(retry_after) = err.client_retry_after()
                    && let Ok(val) = retry_after.parse()
                {
                    response
                        .headers_mut()
                        .insert(axum::http::header::RETRY_AFTER, val);
                }
                response
            }
        }
    }
    .instrument(span)
    .await
}

async fn proxy_get(core: Arc<ProxyCore>, headers: HeaderMap, request_id: String) -> Response {
    let request_id_num = NEXT_REQUEST_ID.fetch_add(1, Ordering::Relaxed);
    let span = info_span!("request", id = request_id_num, endpoint = "/research/{id}");

    async move {
        let started = Instant::now();

        let outcome = match required_proxy_key(&headers) {
            Err(err) => Outcome::Rejected {
                err,
                key_name: None,
            },
            Ok(proxy_key) => match core.authenticate(proxy_key) {
                Err(err) => Outcome::Rejected {
                    err,
                    key_name: None,
                },
                Ok(key_name) => {
                    let response = core.get_research(proxy_key, &request_id).await;
                    match response {
                        Ok(proxied) => Outcome::Proxied {
                            body: proxied.body,
                            timing: proxied.timing,
                            key_name,
                        },
                        Err(err) => Outcome::Rejected { err, key_name },
                    }
                }
            },
        };

        let elapsed_ms = started.elapsed().as_millis() as u64;
        match outcome {
            Outcome::Proxied {
                body,
                timing,
                key_name,
            } => {
                info!(
                    status = 200,
                    elapsed_ms,
                    tavily_ms = timing.tavily_ms,
                    filter_input_ms = timing.filter_input_ms,
                    filter_output_ms = timing.filter_output_ms,
                    filter_calls = timing.filter_calls,
                    blocked_items = timing.blocked_items,
                    key = timing.upstream_key.as_deref().unwrap_or("-"),
                    key_name = key_name.as_deref().unwrap_or("-"),
                    "request served"
                );
                (StatusCode::OK, Json(body)).into_response()
            }
            Outcome::Rejected { err, key_name } => {
                let (status, body) = err.client_response();
                info!(
                    status,
                    elapsed_ms,
                    key_name = key_name.as_deref().unwrap_or("-"),
                    reason = %body["detail"]["error"].as_str().unwrap_or("-"),
                    "request rejected"
                );
                let mut response = (
                    StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_GATEWAY),
                    Json(body),
                )
                    .into_response();
                if let Some(retry_after) = err.client_retry_after()
                    && let Ok(val) = retry_after.parse()
                {
                    response
                        .headers_mut()
                        .insert(axum::http::header::RETRY_AFTER, val);
                }
                response
            }
        }
    }
    .instrument(span)
    .await
}

/// The two ways a proxied call can end. Kept apart so the summary line is written
/// once, after whatever the inner calls logged.
enum Outcome {
    Proxied {
        body: Value,
        timing: tavily_core::RequestTiming,
        key_name: Option<String>,
    },
    Rejected {
        err: ProxyError,
        key_name: Option<String>,
    },
}
