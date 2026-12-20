use std::collections::{BTreeMap, HashSet};
use std::fmt::Write as _;
use std::path::Path;

use chrono::{DateTime, Days, Utc};
use serde::{Deserialize, Serialize};

use crate::config::Config;
use crate::key_pool::mask_key;
use crate::quota::{ReadonlyQuotaError, TokenUsageBucket, UsageCategory, load_quota_readonly};

/// 格式化整数为千分位逗号分隔（纯标准库实现，零外部依赖）
pub fn format_number(n: u64) -> String {
    let s = n.to_string();
    let mut result = String::with_capacity(s.len() + s.len() / 3);
    let bytes = s.as_bytes();
    let len = bytes.len();
    for (i, &b) in bytes.iter().enumerate() {
        if i > 0 && (len - i).is_multiple_of(3) {
            result.push(',');
        }
        result.push(b as char);
    }
    result
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TokenStatusReport {
    pub version: u32,
    pub data_source: String,
    pub config_path: String,
    pub ledger_path: String,
    pub ledger_status: String,
    pub updated_at: Option<DateTime<Utc>>,
    pub tokens: Vec<TokenStatusItem>,
    pub orphans_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<ReportError>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReportError {
    pub code: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TokenStatusItem {
    pub name: String,
    pub token_key: String,
    pub rpm: Option<u32>,
    pub max_concurrency: Option<usize>,
    pub settled_usage_30d: u64,
    pub limit_30d: Option<u64>,
    pub remaining_30d: Option<u64>,
    pub filter_route: String,
    pub penalty: Option<TokenPenaltyInfo>,
    pub categories: TokenCategoryUsage,
    pub recent_7d_daily: Vec<DailyUsageItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct TokenCategoryUsage {
    pub search: u64,
    pub extract: u64,
    pub crawl: u64,
    pub map: u64,
    pub research: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DailyUsageItem {
    pub date: String,
    pub count: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TokenPenaltyInfo {
    pub status: String,
    pub escalation_level: u8,
    pub unlock_in_secs: Option<u64>,
    pub consecutive_bad_requests: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminActionResponse {
    pub version: u32,
    pub action: String,
    pub name: String,
    pub before: serde_json::Value,
    pub after: serde_json::Value,
    pub applied: Option<String>,
    pub error: Option<AdminActionError>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminActionError {
    pub code: String,
    pub message: String,
}

#[derive(Debug, Clone)]
pub enum TokenSubcommand {
    List,
    Show(String),
    Unban(String),
    SetLimits {
        name: String,
        max_concurrency: Option<LimitValue>,
        max_requests_per_month: Option<LimitValue>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LimitValue {
    NoneLimit,
    Value(u64),
}

pub fn parse_limit_arg(s: &str) -> Result<LimitValue, String> {
    if s.eq_ignore_ascii_case("none") {
        return Ok(LimitValue::NoneLimit);
    }
    match s.parse::<u64>() {
        Ok(0) => Err("limit value must be greater than 0 (or 'none' for unlimited)".to_string()),
        Ok(n) => Ok(LimitValue::Value(n)),
        Err(_) => Err(format!(
            "invalid limit value '{s}', expected a positive integer or 'none'"
        )),
    }
}

/// 审查链标签显示
pub fn format_filter_route(filter: Option<&[String]>) -> String {
    match filter {
        None => "[inherit]".to_string(),
        Some([]) => "[exempt]".to_string(),
        Some(rules) if rules.len() == 1 && rules[0] == "jev" => "[jev]".to_string(),
        Some(rules) => format!("[{}]", rules.join(",")),
    }
}

/// 离线模式：构建只读报告
pub fn build_offline_report(
    config: &Config,
    config_path: &Path,
) -> Result<TokenStatusReport, (ReportError, i32)> {
    let ledger_path_buf = config.resolve_quota_path().ok_or_else(|| {
        (
            ReportError {
                code: "ledger_unresolved".to_string(),
                message: "failed to resolve ledger path".to_string(),
            },
            1,
        )
    })?;

    let (ledger_status, updated_at, tokens_data) = match load_quota_readonly(&ledger_path_buf) {
        Ok(Some(file)) => ("loaded".to_string(), Some(file.updated_at), file.tokens),
        Ok(None) => ("missing".to_string(), None, BTreeMap::new()),
        Err(ReadonlyQuotaError::PermissionDenied(e)) => {
            return Err((
                ReportError {
                    code: "ledger_permission_denied".to_string(),
                    message: format!("permission denied reading ledger: {e}"),
                },
                1,
            ));
        }
        Err(ReadonlyQuotaError::UnsupportedVersion(v)) => {
            return Err((
                ReportError {
                    code: "ledger_unsupported_version".to_string(),
                    message: format!("unsupported ledger schema version: {v}"),
                },
                1,
            ));
        }
        Err(ReadonlyQuotaError::Corrupt(e)) => {
            return Err((
                ReportError {
                    code: "ledger_corrupt".to_string(),
                    message: format!("corrupt ledger file: {e}"),
                },
                1,
            ));
        }
        Err(ReadonlyQuotaError::Io(e)) => {
            return Err((
                ReportError {
                    code: "ledger_io_error".to_string(),
                    message: format!("io error reading ledger: {e}"),
                },
                1,
            ));
        }
    };

    let today = Utc::now().date_naive();
    let configured_keys: HashSet<&str> = config.proxy_keys.iter().map(|k| k.key.as_str()).collect();
    let orphans_count = tokens_data
        .keys()
        .filter(|k| !configured_keys.contains(k.as_str()))
        .count();

    let mut items = Vec::new();
    for pk in &config.proxy_keys {
        let name = pk.name.clone().unwrap_or_else(|| "(unnamed)".to_string());
        let masked = mask_key(&pk.key);
        let data = tokens_data.get(&pk.key);

        let bucket = data.map(|d| TokenUsageBucket {
            daily: d.daily.clone(),
            daily_by_category: d.categories.clone(),
            in_flight: 0,
        });

        let settled_usage_30d = bucket
            .as_ref()
            .map(|b| b.settled_in_window(today))
            .unwrap_or(0);
        let limit_30d = pk.max_requests_per_month;
        let remaining_30d = limit_30d.map(|l| l.saturating_sub(settled_usage_30d));

        let categories = TokenCategoryUsage {
            search: bucket
                .as_ref()
                .map(|b| b.settled_in_window_by_category(today, UsageCategory::Search))
                .unwrap_or(0),
            extract: bucket
                .as_ref()
                .map(|b| b.settled_in_window_by_category(today, UsageCategory::Extract))
                .unwrap_or(0),
            crawl: bucket
                .as_ref()
                .map(|b| b.settled_in_window_by_category(today, UsageCategory::Crawl))
                .unwrap_or(0),
            map: bucket
                .as_ref()
                .map(|b| b.settled_in_window_by_category(today, UsageCategory::Map))
                .unwrap_or(0),
            research: bucket
                .as_ref()
                .map(|b| b.settled_in_window_by_category(today, UsageCategory::Research))
                .unwrap_or(0),
        };

        // 最近 7 天固定升序
        let mut recent_7d_daily = Vec::with_capacity(7);
        for d in (0..7).rev() {
            let day = today - Days::new(d);
            let count = bucket
                .as_ref()
                .and_then(|b| b.daily.get(&day).copied())
                .unwrap_or(0);
            recent_7d_daily.push(DailyUsageItem {
                date: day.format("%Y-%m-%d").to_string(),
                count,
            });
        }

        items.push(TokenStatusItem {
            name,
            token_key: masked,
            rpm: pk.rpm,
            max_concurrency: pk.max_concurrency,
            settled_usage_30d,
            limit_30d,
            remaining_30d,
            filter_route: format_filter_route(pk.filter.as_deref()),
            penalty: None, // 离线模式不可知
            categories,
            recent_7d_daily,
        });
    }

    let abs_config = std::fs::canonicalize(config_path)
        .unwrap_or_else(|_| config_path.to_path_buf())
        .display()
        .to_string();
    let abs_ledger = std::fs::canonicalize(&ledger_path_buf)
        .unwrap_or(ledger_path_buf)
        .display()
        .to_string();

    Ok(TokenStatusReport {
        version: 1,
        data_source: "ledger".to_string(),
        config_path: abs_config,
        ledger_path: abs_ledger,
        ledger_status,
        updated_at,
        tokens: items,
        orphans_count,
        error: None,
    })
}

/// 渲染汇总表格
pub fn render_table(report: &TokenStatusReport) -> String {
    let mut out = String::new();
    let updated_str = match report.updated_at {
        Some(ts) => format!(", updated {} UTC", ts.format("%Y-%m-%d %H:%M:%S")),
        None => String::new(),
    };

    let _ = writeln!(out, "Config: {}", report.config_path);
    let _ = writeln!(
        out,
        "Ledger: {} ({}{updated_str})",
        report.ledger_path, report.ledger_status
    );
    let _ = writeln!(out, "Source: {}", report.data_source);
    let _ = writeln!(out);

    let _ = writeln!(
        out,
        "{:<3} {:<10} {:<20} {:>5} {:>18} {:>12} {:>12} {:<10} {:<16}",
        "#",
        "NAME",
        "TOKEN KEY",
        "RPM",
        "30D SETTLED USAGE",
        "30D LIMIT",
        "REMAINING",
        "FILTER",
        "PENALTY"
    );

    let mut total_settled = 0u64;
    for (i, item) in report.tokens.iter().enumerate() {
        total_settled += item.settled_usage_30d;
        let rpm_str = item
            .rpm
            .map(|r| r.to_string())
            .unwrap_or_else(|| "-".to_string());
        let usage_str = format_number(item.settled_usage_30d);
        let limit_str = item
            .limit_30d
            .map(format_number)
            .unwrap_or_else(|| "-".to_string());
        let remain_str = item
            .remaining_30d
            .map(format_number)
            .unwrap_or_else(|| "unlimited".to_string());

        let penalty_str = match &item.penalty {
            None => "?".to_string(),
            Some(p) => match p.status.as_str() {
                "none" => "-".to_string(),
                "locked" => "locked".to_string(),
                "jailed" => {
                    let rem = p
                        .unlock_in_secs
                        .map(|s| {
                            if s >= 3600 {
                                format!("{}h", s / 3600)
                            } else if s >= 60 {
                                format!("{}m", s / 60)
                            } else {
                                format!("{s}s")
                            }
                        })
                        .unwrap_or_else(|| "-".to_string());
                    format!("jailed(L{}, {})", p.escalation_level, rem)
                }
                other => other.to_string(),
            },
        };

        let _ = writeln!(
            out,
            "{:<3} {:<10} {:<20} {:>5} {:>18} {:>12} {:>12} {:<10} {:<16}",
            i + 1,
            item.name,
            item.token_key,
            rpm_str,
            usage_str,
            limit_str,
            remain_str,
            item.filter_route,
            penalty_str
        );
    }

    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "Tokens: {} configured | 30d Settled Usage: {} requests | Orphans in ledger: {}",
        report.tokens.len(),
        format_number(total_settled),
        report.orphans_count
    );
    let _ = writeln!(
        out,
        "Note: Usages and remaining quotas are settled-only (in-flight reservations not included)."
    );

    out
}

/// 渲染单个 Token 详细视图
pub fn render_detail(item: &TokenStatusItem, report: &TokenStatusReport) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "Config: {}", report.config_path);
    let _ = writeln!(out, "Ledger: {}", report.ledger_path);
    let _ = writeln!(out, "Source: {}", report.data_source);
    let _ = writeln!(out);

    let _ = writeln!(out, "Token:            {}", item.name);
    let _ = writeln!(out, "Key:              {}", item.token_key);
    let _ = writeln!(
        out,
        "RPM:              {}",
        item.rpm
            .map(|r| r.to_string())
            .unwrap_or_else(|| "unlimited".to_string())
    );
    let _ = writeln!(
        out,
        "Max Concurrency:  {}",
        item.max_concurrency
            .map(|c| c.to_string())
            .unwrap_or_else(|| "unlimited".to_string())
    );
    let _ = writeln!(out, "Filter:           {}", item.filter_route);

    let penalty_str = match &item.penalty {
        None => "? (offline)".to_string(),
        Some(p) => match p.status.as_str() {
            "none" => format!(
                "- (consecutive bad requests: {})",
                p.consecutive_bad_requests
            ),
            "locked" => "locked (permanently locked)".to_string(),
            "jailed" => {
                let rem = p
                    .unlock_in_secs
                    .map(|s| format!("{s}s remaining"))
                    .unwrap_or_default();
                format!("jailed (Level {}, {rem})", p.escalation_level)
            }
            other => other.to_string(),
        },
    };
    let _ = writeln!(out, "Penalty:          {penalty_str}");

    let limit_str = item
        .limit_30d
        .map(format_number)
        .unwrap_or_else(|| "unlimited".to_string());
    let remain_str = item
        .remaining_30d
        .map(format_number)
        .unwrap_or_else(|| "unlimited".to_string());
    let _ = writeln!(
        out,
        "30-Day Settled:   {} requests (Limit: {}, Remaining: {})",
        format_number(item.settled_usage_30d),
        limit_str,
        remain_str
    );

    let _ = writeln!(out, "Categories:");
    let _ = writeln!(
        out,
        "  /search:        {} requests",
        format_number(item.categories.search)
    );
    let _ = writeln!(
        out,
        "  /extract:       {} requests",
        format_number(item.categories.extract)
    );
    let _ = writeln!(
        out,
        "  /crawl:         {} requests",
        format_number(item.categories.crawl)
    );
    let _ = writeln!(
        out,
        "  /map:           {} requests",
        format_number(item.categories.map)
    );
    let _ = writeln!(
        out,
        "  /research:      {} requests",
        format_number(item.categories.research)
    );

    let _ = writeln!(out, "Recent 7-Day History:");
    for day in &item.recent_7d_daily {
        let _ = writeln!(
            out,
            "  {}: {:>8} requests",
            day.date,
            format_number(day.count)
        );
    }

    out
}

/// 渲染 unban 结果
pub fn render_unban(resp: &AdminActionResponse) -> String {
    let mut out = String::new();
    let before_status = resp
        .before
        .get("penalty")
        .and_then(|p| p.get("status"))
        .and_then(|s| s.as_str())
        .unwrap_or("-");
    let after_status = resp
        .after
        .get("penalty")
        .and_then(|p| p.get("status"))
        .and_then(|s| s.as_str())
        .unwrap_or("cleared");
    let _ = writeln!(out, "Token '{}' unbanned successfully.", resp.name);
    let _ = writeln!(out, "Penalty: {before_status} -> {after_status}");
    out
}

/// 渲染 set-limits 结果
pub fn render_set_limits(resp: &AdminActionResponse) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "Limits updated for token '{}'.", resp.name);
    if let (Some(b_mc), Some(a_mc)) = (
        resp.before.get("max_concurrency"),
        resp.after.get("max_concurrency"),
    ) && b_mc != a_mc
    {
        let _ = writeln!(out, "  max_concurrency: {b_mc} -> {a_mc}");
    }
    if let (Some(b_lim), Some(a_lim)) = (
        resp.before.get("max_requests_per_month"),
        resp.after.get("max_requests_per_month"),
    ) && b_lim != a_lim
    {
        let _ = writeln!(out, "  max_requests_per_month: {b_lim} -> {a_lim}");
    }
    let applied_str = resp.applied.as_deref().unwrap_or("unknown");
    let _ = writeln!(out, "Applied mode: {applied_str}");
    out
}

/// 文本手术：对指定 token 修改 max_concurrency 与 max_requests_per_month
/// 严格保留原有注释、未知字段与未改动行的逐字节格式。
pub fn apply_text_surgery(
    content: &str,
    target_name: &str,
    new_max_concurrency: &Option<LimitValue>,
    new_max_requests_per_month: &Option<LimitValue>,
) -> anyhow::Result<(String, serde_json::Value, serde_json::Value)> {
    let mut before_values = serde_json::json!({
        "max_concurrency": null,
        "max_requests_per_month": null,
    });
    let mut after_values = serde_json::json!({
        "max_concurrency": null,
        "max_requests_per_month": null,
    });

    let lines: Vec<&str> = content.split('\n').collect();
    let mut blocks: Vec<(usize, usize, Option<String>, Option<String>)> = Vec::new();
    let mut current_block_start: Option<usize> = None;

    for (i, line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        if trimmed == "[[proxy_keys]]" {
            if let Some(start) = current_block_start {
                blocks.push((start, i, None, None));
            }
            current_block_start = Some(i);
        } else if trimmed.starts_with('[')
            && trimmed.ends_with(']')
            && let Some(start) = current_block_start
        {
            blocks.push((start, i, None, None));
            current_block_start = None;
        }
    }
    if let Some(start) = current_block_start {
        blocks.push((start, lines.len(), None, None));
    }

    let mut target_block_idx: Option<usize> = None;
    for (idx, (start, end, _, _)) in blocks.iter_mut().enumerate() {
        for line in &lines[*start..*end] {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("name") {
                let rest = rest.trim_start();
                if let Some(val) = rest.strip_prefix('=') {
                    let val = val.trim().trim_matches('"').trim_matches('\'');
                    if val == target_name {
                        if target_block_idx.is_some() {
                            anyhow::bail!(
                                "ambiguous_name: multiple proxy keys named '{target_name}'"
                            );
                        }
                        target_block_idx = Some(idx);
                    }
                }
            }
        }
    }

    let target_idx = target_block_idx.ok_or_else(|| {
        anyhow::anyhow!("token_not_found: proxy key named '{target_name}' not found")
    })?;

    let (start, end, _, _) = blocks[target_idx];
    let mut block_lines: Vec<String> = lines[start..end].iter().map(|&s| s.to_string()).collect();

    // 提取 before 值
    let mut mc_line_idx: Option<usize> = None;
    let mut mr_line_idx: Option<usize> = None;

    for (i, line) in block_lines.iter().enumerate() {
        let trimmed = line.trim();
        if trimmed.starts_with("max_concurrency") {
            if let Some(rest) = trimmed.strip_prefix("max_concurrency") {
                let rest = rest.trim_start();
                if let Some(val) = rest.strip_prefix('=') {
                    if let Ok(num) = val.trim().parse::<u64>() {
                        before_values["max_concurrency"] = serde_json::json!(num);
                    }
                    mc_line_idx = Some(i);
                }
            }
        } else if trimmed.starts_with("max_requests_per_month")
            && let Some(rest) = trimmed.strip_prefix("max_requests_per_month")
        {
            let rest = rest.trim_start();
            if let Some(val) = rest.strip_prefix('=') {
                if let Ok(num) = val.trim().parse::<u64>() {
                    before_values["max_requests_per_month"] = serde_json::json!(num);
                }
                mr_line_idx = Some(i);
            }
        }
    }

    // 变更 max_concurrency
    match new_max_concurrency {
        Some(LimitValue::NoneLimit) => {
            if let Some(idx) = mc_line_idx {
                block_lines.remove(idx);
                if let Some(r_idx) = mr_line_idx
                    && r_idx > idx
                {
                    mr_line_idx = Some(r_idx - 1);
                }
            }
            after_values["max_concurrency"] = serde_json::Value::Null;
        }
        Some(LimitValue::Value(v)) => {
            let new_line = format!("max_concurrency = {v}");
            if let Some(idx) = mc_line_idx {
                block_lines[idx] = new_line;
            } else {
                block_lines.push(new_line);
            }
            after_values["max_concurrency"] = serde_json::json!(v);
        }
        None => {
            after_values["max_concurrency"] = before_values["max_concurrency"].clone();
        }
    }

    // 变更 max_requests_per_month
    match new_max_requests_per_month {
        Some(LimitValue::NoneLimit) => {
            if let Some(idx) = mr_line_idx {
                block_lines.remove(idx);
            }
            after_values["max_requests_per_month"] = serde_json::Value::Null;
        }
        Some(LimitValue::Value(v)) => {
            let new_line = format!("max_requests_per_month = {v}");
            if let Some(idx) = mr_line_idx {
                block_lines[idx] = new_line;
            } else {
                block_lines.push(new_line);
            }
            after_values["max_requests_per_month"] = serde_json::json!(v);
        }
        None => {
            after_values["max_requests_per_month"] =
                before_values["max_requests_per_month"].clone();
        }
    }

    let mut result_lines = Vec::new();
    result_lines.extend_from_slice(&lines[..start]);
    for bl in &block_lines {
        result_lines.push(bl.as_str());
    }
    result_lines.extend_from_slice(&lines[end..]);

    let new_content = result_lines.join("\n");
    // 写前对修改后全文做 strict 解析校验
    let _ = Config::from_str_strict(&new_content)?;

    Ok((new_content, before_values, after_values))
}

#[derive(Debug, Clone, serde::Deserialize, serde::Serialize)]
pub struct CreateTokenParams {
    pub name: String,
    #[serde(default)]
    pub key: Option<String>,
    #[serde(default)]
    pub max_requests_per_month: Option<u64>,
    #[serde(default)]
    pub rpm: Option<u32>,
    #[serde(default)]
    pub max_concurrency: Option<usize>,
    #[serde(default)]
    pub filter: Option<Vec<String>>,
}

pub struct ProxyKeyBlock {
    pub start: usize,
    pub end: usize,
    pub key: Option<String>,
    pub name: Option<String>,
}

pub fn generate_random_token() -> String {
    let chars = b"abcdef0123456789";
    let mut rand_part = String::with_capacity(32);
    for _ in 0..32 {
        let idx = fastrand::usize(..chars.len());
        rand_part.push(chars[idx] as char);
    }
    format!("tvly-{rand_part}")
}

pub fn parse_proxy_key_blocks(lines: &[&str]) -> Vec<ProxyKeyBlock> {
    let mut block_spans: Vec<(usize, usize)> = Vec::new();
    let mut current_block_start: Option<usize> = None;

    for (i, line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        if trimmed == "[[proxy_keys]]" {
            if let Some(start) = current_block_start {
                block_spans.push((start, i));
            }
            current_block_start = Some(i);
        } else if trimmed.starts_with('[')
            && trimmed.ends_with(']')
            && let Some(start) = current_block_start
        {
            block_spans.push((start, i));
            current_block_start = None;
        }
    }
    if let Some(start) = current_block_start {
        block_spans.push((start, lines.len()));
    }

    let mut result = Vec::new();
    for (start, end) in block_spans {
        let mut key = None;
        let mut name = None;
        for line in &lines[start..end] {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("key") {
                let rest = rest.trim_start();
                if let Some(val) = rest.strip_prefix('=') {
                    key = Some(val.trim().trim_matches('"').trim_matches('\'').to_string());
                }
            } else if let Some(rest) = trimmed.strip_prefix("name") {
                let rest = rest.trim_start();
                if let Some(val) = rest.strip_prefix('=') {
                    name = Some(val.trim().trim_matches('"').trim_matches('\'').to_string());
                }
            }
        }
        result.push(ProxyKeyBlock {
            start,
            end,
            key,
            name,
        });
    }
    result
}

pub fn set_or_remove_key_value(lines: &mut Vec<String>, key_name: &str, new_value: Option<&str>) {
    let mut found_idx = None;
    for (i, line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        if trimmed.starts_with(key_name)
            && let Some(rest) = trimmed.strip_prefix(key_name)
        {
            let rest = rest.trim_start();
            if rest.starts_with('=') {
                found_idx = Some(i);
                break;
            }
        }
    }

    match (found_idx, new_value) {
        (Some(idx), Some(val)) => {
            lines[idx] = format!("{key_name} = {val}");
        }
        (Some(idx), None) => {
            lines.remove(idx);
        }
        (None, Some(val)) => {
            lines.push(format!("{key_name} = {val}"));
        }
        (None, None) => {}
    }
}

/// 文本手术：新增 token，保留原有注释和未改动格式
pub fn apply_token_create_surgery(
    content: &str,
    params: &CreateTokenParams,
) -> anyhow::Result<(String, String)> {
    let name = params.name.trim();
    if name.is_empty() {
        anyhow::bail!("invalid_name: token name cannot be empty");
    }

    let lines: Vec<&str> = content.split('\n').collect();
    let blocks = parse_proxy_key_blocks(&lines);

    if blocks.iter().any(|b| b.name.as_deref() == Some(name)) {
        anyhow::bail!("ambiguous_name: proxy key named '{name}' already exists");
    }

    let key = match &params.key {
        Some(k) if !k.trim().is_empty() => k.trim().to_string(),
        _ => generate_random_token(),
    };

    if blocks.iter().any(|b| b.key.as_deref() == Some(&key)) {
        anyhow::bail!("duplicate_key: proxy key already exists");
    }

    let mut new_block_lines = Vec::new();
    new_block_lines.push("[[proxy_keys]]".to_string());
    new_block_lines.push(format!("key = \"{key}\""));
    new_block_lines.push(format!("name = \"{name}\""));

    if let Some(limit) = params.max_requests_per_month {
        new_block_lines.push(format!("max_requests_per_month = {limit}"));
    }
    if let Some(rpm) = params.rpm {
        new_block_lines.push(format!("rpm = {rpm}"));
    }
    if let Some(concurrency) = params.max_concurrency {
        new_block_lines.push(format!("max_concurrency = {concurrency}"));
    }
    if let Some(filter) = &params.filter {
        let filter_json = serde_json::to_string(filter).unwrap_or_else(|_| "[]".to_string());
        new_block_lines.push(format!("filter = {filter_json}"));
    }

    let insert_pos = if let Some(last_block) = blocks.last() {
        last_block.end
    } else {
        lines.len()
    };

    let mut all_lines: Vec<String> = lines.iter().map(|&s| s.to_string()).collect();
    let mut block_to_insert = Vec::new();
    if insert_pos > 0 && !all_lines[insert_pos - 1].trim().is_empty() {
        block_to_insert.push(String::new());
    }
    block_to_insert.extend(new_block_lines);

    all_lines.splice(insert_pos..insert_pos, block_to_insert);
    let new_content = all_lines.join("\n");
    let _ = Config::from_str_strict(&new_content)?;
    Ok((new_content, key))
}

/// 文本手术：删除 token
pub fn apply_token_delete_surgery(
    content: &str,
    target_name_or_key: &str,
) -> anyhow::Result<(String, String)> {
    let lines: Vec<&str> = content.split('\n').collect();
    let blocks = parse_proxy_key_blocks(&lines);

    let matches: Vec<_> = blocks
        .iter()
        .filter(|b| {
            b.name.as_deref() == Some(target_name_or_key)
                || b.key.as_deref() == Some(target_name_or_key)
        })
        .collect();

    if matches.is_empty() {
        anyhow::bail!("token_not_found: proxy key '{target_name_or_key}' not found");
    }
    if matches.len() > 1 {
        anyhow::bail!("ambiguous_name: multiple proxy keys match '{target_name_or_key}'");
    }

    let target = matches[0];
    let resolved_name = target
        .name
        .clone()
        .unwrap_or_else(|| "(unnamed)".to_string());
    let mut start = target.start;
    let mut end = target.end;

    let mut all_lines: Vec<String> = lines.iter().map(|&s| s.to_string()).collect();
    if start > 0 && all_lines[start - 1].trim().is_empty() {
        start -= 1;
    } else if end < all_lines.len() && all_lines[end].trim().is_empty() {
        end += 1;
    }

    all_lines.drain(start..end);
    let new_content = all_lines.join("\n");
    let _ = Config::from_str_strict(&new_content)?;
    Ok((new_content, resolved_name))
}

/// 文本手术：更新 token
pub fn apply_token_update_surgery(
    content: &str,
    target_name_or_key: &str,
    updates: &serde_json::Value,
) -> anyhow::Result<(String, serde_json::Value)> {
    let lines: Vec<&str> = content.split('\n').collect();
    let blocks = parse_proxy_key_blocks(&lines);

    let matches: Vec<_> = blocks
        .iter()
        .filter(|b| {
            b.name.as_deref() == Some(target_name_or_key)
                || b.key.as_deref() == Some(target_name_or_key)
        })
        .collect();

    if matches.is_empty() {
        anyhow::bail!("token_not_found: proxy key '{target_name_or_key}' not found");
    }
    if matches.len() > 1 {
        anyhow::bail!("ambiguous_name: multiple proxy keys match '{target_name_or_key}'");
    }

    let target = matches[0];
    let mut block_lines: Vec<String> = lines[target.start..target.end]
        .iter()
        .map(|&s| s.to_string())
        .collect();

    if let Some(name_val) = updates.get("name")
        && let Some(new_name) = name_val.as_str()
    {
        let trimmed = new_name.trim();
        if trimmed.is_empty() {
            anyhow::bail!("invalid_name: token name cannot be empty");
        }
        if blocks
            .iter()
            .any(|b| b.name.as_deref() == Some(trimmed) && b.key != target.key)
        {
            anyhow::bail!("ambiguous_name: proxy key named '{trimmed}' already exists");
        }
        set_or_remove_key_value(&mut block_lines, "name", Some(&format!("\"{trimmed}\"")));
    }

    if let Some(limit_val) = updates.get("max_requests_per_month") {
        if limit_val.is_null() {
            set_or_remove_key_value(&mut block_lines, "max_requests_per_month", None);
        } else if let Some(n) = limit_val.as_u64() {
            set_or_remove_key_value(
                &mut block_lines,
                "max_requests_per_month",
                Some(&n.to_string()),
            );
        }
    }

    if let Some(rpm_val) = updates.get("rpm") {
        if rpm_val.is_null() {
            set_or_remove_key_value(&mut block_lines, "rpm", None);
        } else if let Some(n) = rpm_val.as_u64() {
            set_or_remove_key_value(&mut block_lines, "rpm", Some(&n.to_string()));
        }
    }

    if let Some(mc_val) = updates.get("max_concurrency") {
        if mc_val.is_null() {
            set_or_remove_key_value(&mut block_lines, "max_concurrency", None);
        } else if let Some(n) = mc_val.as_u64() {
            set_or_remove_key_value(&mut block_lines, "max_concurrency", Some(&n.to_string()));
        }
    }

    if let Some(filter_val) = updates.get("filter") {
        if filter_val.is_null() {
            set_or_remove_key_value(&mut block_lines, "filter", None);
        } else if filter_val.is_array() {
            let filter_str = serde_json::to_string(filter_val).unwrap_or_else(|_| "[]".to_string());
            set_or_remove_key_value(&mut block_lines, "filter", Some(&filter_str));
        }
    }

    let mut all_lines: Vec<String> = lines.iter().map(|&s| s.to_string()).collect();
    all_lines.splice(target.start..target.end, block_lines);
    let new_content = all_lines.join("\n");
    let _ = Config::from_str_strict(&new_content)?;
    Ok((new_content, updates.clone()))
}

/// 原子写 config 文件（唯一写原语）
pub fn write_config_atomic(path: &Path, new_content: &str) -> anyhow::Result<()> {
    let real_path = std::fs::canonicalize(path).map_err(|e| {
        anyhow::anyhow!("failed to canonicalize config path {}: {e}", path.display())
    })?;
    let parent_dir = real_path.parent().ok_or_else(|| {
        anyhow::anyhow!(
            "config path has no parent directory: {}",
            real_path.display()
        )
    })?;

    let original_bytes = std::fs::read(&real_path)
        .map_err(|e| anyhow::anyhow!("failed to read original config file: {e}"))?;

    // 写入同目录 .pre 备份文件（0600 原子写入）
    let pre_path = parent_dir.join(format!(
        "{}.pre",
        real_path.file_name().unwrap().to_string_lossy()
    ));
    write_atomic_direct(&pre_path, &original_bytes, Some(0o600))?;

    // 并发防覆盖比对：重读并逐字节比对
    let disk_bytes = std::fs::read(&real_path)?;
    if disk_bytes != original_bytes {
        anyhow::bail!("concurrent modification detected on config file, aborting write");
    }

    #[cfg(unix)]
    let original_mode = {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata(&real_path).ok().map(|m| m.mode() & 0o777)
    };
    #[cfg(not(unix))]
    let original_mode: Option<u32> = None;

    write_atomic_direct(&real_path, new_content.as_bytes(), original_mode)?;
    Ok(())
}

fn write_atomic_direct(path: &Path, content: &[u8], mode: Option<u32>) -> anyhow::Result<()> {
    let parent = path.parent().unwrap();
    let temp_file_name = format!(
        ".tmp.{}.{}.{}",
        path.file_name().unwrap().to_string_lossy(),
        std::process::id(),
        fastrand::u64(..)
    );
    let temp_path = parent.join(temp_file_name);

    let res = (|| -> anyhow::Result<()> {
        let mut file = std::fs::File::create(&temp_path)?;
        #[cfg(unix)]
        if let Some(m) = mode {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&temp_path, std::fs::Permissions::from_mode(m));
        }
        std::io::Write::write_all(&mut file, content)?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&temp_path, path)?;
        Ok(())
    })();

    if res.is_err() {
        let _ = std::fs::remove_file(&temp_path);
    }
    res
}

/// 执行 CLI token 命令
pub fn execute(
    subcmd: TokenSubcommand,
    config_path: &Path,
    json_mode: bool,
) -> anyhow::Result<i32> {
    let config = match Config::load(config_path) {
        Ok(c) => c,
        Err(e) => {
            if json_mode {
                let err_obj = serde_json::json!({
                    "version": 1,
                    "error": { "code": "config_error", "message": e.to_string() }
                });
                eprintln!("{err_obj}");
            } else {
                eprintln!("Error: config_error: {e}");
            }
            return Ok(1);
        }
    };

    let admin_addr = config
        .server
        .resolve_admin_listen()
        .unwrap_or_else(|_| "127.0.0.1:3457".parse().unwrap());

    match subcmd {
        TokenSubcommand::List => {
            match fetch_service_report(admin_addr) {
                Ok(mut report) => {
                    report.config_path = std::fs::canonicalize(config_path)
                        .unwrap_or_else(|_| config_path.to_path_buf())
                        .display()
                        .to_string();
                    if json_mode {
                        println!("{}", serde_json::to_string_pretty(&report)?);
                    } else {
                        print!("{}", render_table(&report));
                    }
                    Ok(0)
                }
                Err(AdminClientError::ConnectionRefused) => {
                    // 离线单源模式
                    match build_offline_report(&config, config_path) {
                        Ok(report) => {
                            if json_mode {
                                println!("{}", serde_json::to_string_pretty(&report)?);
                            } else {
                                print!("{}", render_table(&report));
                            }
                            Ok(0)
                        }
                        Err((err, code)) => {
                            if json_mode {
                                let err_obj = serde_json::json!({
                                    "version": 1,
                                    "error": err
                                });
                                eprintln!("{err_obj}");
                            } else {
                                eprintln!("Error: {}: {}", err.code, err.message);
                            }
                            Ok(code)
                        }
                    }
                }
                Err(AdminClientError::Unreachable(msg)) => {
                    if json_mode {
                        let err_obj = serde_json::json!({
                            "version": 1,
                            "error": { "code": "service_unreachable", "message": msg }
                        });
                        eprintln!("{err_obj}");
                    } else {
                        eprintln!(
                            "Error: service_unreachable: {msg} (未执行任何变更，请复核服务状态)"
                        );
                    }
                    Ok(1)
                }
                Err(AdminClientError::Rejected(msg)) | Err(AdminClientError::Other(msg)) => {
                    if json_mode {
                        let err_obj = serde_json::json!({
                            "version": 1,
                            "error": { "code": "service_unreachable", "message": msg }
                        });
                        eprintln!("{err_obj}");
                    } else {
                        eprintln!("Error: service_unreachable: {msg}");
                    }
                    Ok(1)
                }
            }
        }
        TokenSubcommand::Show(name) => {
            let report_res = match fetch_service_report(admin_addr) {
                Ok(mut report) => {
                    report.config_path = std::fs::canonicalize(config_path)
                        .unwrap_or_else(|_| config_path.to_path_buf())
                        .display()
                        .to_string();
                    Ok(report)
                }
                Err(AdminClientError::ConnectionRefused) => {
                    build_offline_report(&config, config_path).map_err(|(e, _)| e.message)
                }
                Err(AdminClientError::Unreachable(msg))
                | Err(AdminClientError::Rejected(msg))
                | Err(AdminClientError::Other(msg)) => {
                    if json_mode {
                        let err_obj = serde_json::json!({
                            "version": 1,
                            "error": { "code": "service_unreachable", "message": msg }
                        });
                        eprintln!("{err_obj}");
                    } else {
                        eprintln!("Error: service_unreachable: {msg}");
                    }
                    return Ok(1);
                }
            };

            let report = match report_res {
                Ok(r) => r,
                Err(e) => {
                    if json_mode {
                        let err_obj = serde_json::json!({
                            "version": 1,
                            "error": { "code": "ledger_error", "message": e }
                        });
                        eprintln!("{err_obj}");
                    } else {
                        eprintln!("Error: {e}");
                    }
                    return Ok(1);
                }
            };

            let matching: Vec<&TokenStatusItem> =
                report.tokens.iter().filter(|t| t.name == name).collect();
            if matching.is_empty() {
                if json_mode {
                    let err_obj = serde_json::json!({
                        "version": 1,
                        "error": { "code": "token_not_found", "message": format!("token '{name}' not found") }
                    });
                    eprintln!("{err_obj}");
                } else {
                    eprintln!("Error: token_not_found: token '{name}' not found");
                }
                return Ok(1);
            }
            if matching.len() > 1 {
                if json_mode {
                    let err_obj = serde_json::json!({
                        "version": 1,
                        "error": { "code": "ambiguous_name", "message": format!("multiple tokens named '{name}'") }
                    });
                    eprintln!("{err_obj}");
                } else {
                    eprintln!("Error: ambiguous_name: multiple tokens named '{name}'");
                }
                return Ok(1);
            }

            let item = matching[0];
            if json_mode {
                let single_json = serde_json::json!({
                    "version": 1,
                    "data_source": report.data_source,
                    "config_path": report.config_path,
                    "ledger_path": report.ledger_path,
                    "token": item
                });
                println!("{}", serde_json::to_string_pretty(&single_json)?);
            } else {
                print!("{}", render_detail(item, &report));
            }
            Ok(0)
        }
        TokenSubcommand::Unban(name) => {
            if name == "(unnamed)" {
                eprintln!("Error: ambiguous_name: unban requires a named token");
                return Ok(2);
            }
            match call_service_unban(admin_addr, &name) {
                Ok(resp) => {
                    if json_mode {
                        println!("{}", serde_json::to_string_pretty(&resp)?);
                    } else {
                        print!("{}", render_unban(&resp));
                    }
                    Ok(0)
                }
                Err(AdminClientError::ConnectionRefused) => {
                    if json_mode {
                        let err_obj = serde_json::json!({
                            "version": 1,
                            "action": "unban",
                            "name": name,
                            "applied": null,
                            "error": { "code": "service_offline", "message": "unban requires running service (penalty state is in-memory only)" }
                        });
                        eprintln!("{err_obj}");
                    } else {
                        eprintln!(
                            "Error: service_offline: unban requires running service (penalty state is in-memory only)"
                        );
                    }
                    Ok(1)
                }
                Err(AdminClientError::Unreachable(msg)) => {
                    if json_mode {
                        let err_obj = serde_json::json!({
                            "version": 1,
                            "action": "unban",
                            "name": name,
                            "applied": null,
                            "error": { "code": "service_unreachable", "message": msg }
                        });
                        eprintln!("{err_obj}");
                    } else {
                        eprintln!("Error: service_unreachable: {msg} (未执行任何变更)");
                    }
                    Ok(1)
                }
                Err(AdminClientError::Rejected(msg)) | Err(AdminClientError::Other(msg)) => {
                    if json_mode {
                        let err_obj = serde_json::json!({
                            "version": 1,
                            "action": "unban",
                            "name": name,
                            "applied": null,
                            "error": { "code": "token_not_found", "message": msg }
                        });
                        eprintln!("{err_obj}");
                    } else {
                        eprintln!("Error: {msg}");
                    }
                    Ok(1)
                }
            }
        }
        TokenSubcommand::SetLimits {
            name,
            max_concurrency,
            max_requests_per_month,
        } => {
            if name == "(unnamed)" {
                eprintln!("Error: ambiguous_name: set-limits requires a named token");
                return Ok(2);
            }
            if max_concurrency.is_none() && max_requests_per_month.is_none() {
                eprintln!(
                    "Error: at least one limit flag (--max-concurrency or --max-requests-per-month) must be specified"
                );
                return Ok(2);
            }
            let original_content = std::fs::read_to_string(config_path)?;
            let (new_content, before_val, after_val) = match apply_text_surgery(
                &original_content,
                &name,
                &max_concurrency,
                &max_requests_per_month,
            ) {
                Ok(res) => res,
                Err(e) => {
                    let code = if e.to_string().contains("ambiguous_name") {
                        "ambiguous_name"
                    } else if e.to_string().contains("token_not_found") {
                        "token_not_found"
                    } else {
                        "config_write_failed"
                    };
                    if json_mode {
                        let err_obj = serde_json::json!({
                            "version": 1,
                            "action": "set_limits",
                            "name": name,
                            "applied": null,
                            "error": { "code": code, "message": e.to_string() }
                        });
                        eprintln!("{err_obj}");
                    } else {
                        eprintln!("Error: {code}: {e}");
                    }
                    return Ok(1);
                }
            };

            if let Err(e) = write_config_atomic(config_path, &new_content) {
                if json_mode {
                    let err_obj = serde_json::json!({
                        "version": 1,
                        "action": "set_limits",
                        "name": name,
                        "applied": null,
                        "error": { "code": "config_write_failed", "message": e.to_string() }
                    });
                    eprintln!("{err_obj}");
                } else {
                    eprintln!("Error: config_write_failed: {e}");
                }
                return Ok(1);
            }

            // 尝试热重载
            match call_service_reload(admin_addr) {
                Ok(()) => {
                    // 回读复核
                    let verified = match fetch_service_report(admin_addr) {
                        Ok(rep) => rep.tokens.iter().any(|t| {
                            t.name == name
                                && t.max_concurrency
                                    == after_val
                                        .get("max_concurrency")
                                        .and_then(|v| v.as_u64())
                                        .map(|v| v as usize)
                                && t.limit_30d
                                    == after_val
                                        .get("max_requests_per_month")
                                        .and_then(|v| v.as_u64())
                        }),
                        Err(_) => false,
                    };

                    let resp = AdminActionResponse {
                        version: 1,
                        action: "set_limits".to_string(),
                        name: name.clone(),
                        before: before_val,
                        after: after_val,
                        applied: if verified {
                            Some("hot_reload".to_string())
                        } else {
                            None
                        },
                        error: if !verified {
                            Some(AdminActionError {
                                code: "reload_unknown".to_string(),
                                message:
                                    "配置已写入，但服务生效份额与预期不符，请用 token show 复核"
                                        .to_string(),
                            })
                        } else {
                            None
                        },
                    };
                    if json_mode {
                        println!("{}", serde_json::to_string_pretty(&resp)?);
                    } else {
                        print!("{}", render_set_limits(&resp));
                    }
                    Ok(if verified { 0 } else { 1 })
                }
                Err(AdminClientError::ConnectionRefused) => {
                    // 离线生效分支
                    let resp = AdminActionResponse {
                        version: 1,
                        action: "set_limits".to_string(),
                        name,
                        before: before_val,
                        after: after_val,
                        applied: Some("next_start".to_string()),
                        error: None,
                    };
                    if json_mode {
                        println!("{}", serde_json::to_string_pretty(&resp)?);
                    } else {
                        print!("{}", render_set_limits(&resp));
                    }
                    Ok(0)
                }
                Err(AdminClientError::Rejected(msg)) => {
                    // 服务拒收：同一原语还原
                    let restore_res = write_config_atomic(config_path, &original_content);
                    let (code, msg_text) = if restore_res.is_ok() {
                        (
                            "config_rejected",
                            format!("配置无效，未生效，已还原: {msg}"),
                        )
                    } else {
                        ("config_write_failed", "未还原，config 当前为服务不接受的新值，服务重启将失败，请用 config.toml.pre 恢复".to_string())
                    };

                    let resp = AdminActionResponse {
                        version: 1,
                        action: "set_limits".to_string(),
                        name,
                        before: before_val.clone(),
                        after: if restore_res.is_ok() {
                            before_val
                        } else {
                            after_val
                        },
                        applied: None,
                        error: Some(AdminActionError {
                            code: code.to_string(),
                            message: msg_text,
                        }),
                    };
                    if json_mode {
                        eprintln!("{}", serde_json::to_string_pretty(&resp)?);
                    } else {
                        eprintln!("Error: {code}: {}", resp.error.as_ref().unwrap().message);
                    }
                    Ok(1)
                }
                Err(AdminClientError::Unreachable(msg)) | Err(AdminClientError::Other(msg)) => {
                    let resp = AdminActionResponse {
                        version: 1,
                        action: "set_limits".to_string(),
                        name,
                        before: before_val,
                        after: after_val,
                        applied: None,
                        error: Some(AdminActionError {
                            code: "reload_unknown".to_string(),
                            message: format!(
                                "配置已写入，生效状态未知 ({msg})，请用 token show 复核"
                            ),
                        }),
                    };
                    if json_mode {
                        eprintln!("{}", serde_json::to_string_pretty(&resp)?);
                    } else {
                        eprintln!(
                            "Error: reload_unknown: {}",
                            resp.error.as_ref().unwrap().message
                        );
                    }
                    Ok(1)
                }
            }
        }
    }
}

pub enum AdminClientError {
    ConnectionRefused,
    Unreachable(String),
    Rejected(String),
    Other(String),
}

fn block_on<F: std::future::Future + Send + 'static>(f: F) -> F::Output
where
    F::Output: Send + 'static,
{
    match tokio::runtime::Handle::try_current() {
        Ok(_) => std::thread::scope(|s| {
            s.spawn(|| {
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap()
                    .block_on(f)
            })
            .join()
            .unwrap()
        }),
        Err(_) => tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(f),
    }
}

fn fetch_service_report(addr: std::net::SocketAddr) -> Result<TokenStatusReport, AdminClientError> {
    block_on(async move {
        let url = format!("http://{addr}/admin/token-status");
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(2))
            .build()
            .map_err(|e| AdminClientError::Other(e.to_string()))?;

        let resp = match client.get(&url).header("X-Tavily-Admin", "1").send().await {
            Ok(r) => r,
            Err(e) => {
                if is_conn_refused(&e) {
                    return Err(AdminClientError::ConnectionRefused);
                }
                return Err(AdminClientError::Unreachable(e.to_string()));
            }
        };

        if !resp.status().is_success() {
            return Err(AdminClientError::Unreachable(format!(
                "HTTP {}",
                resp.status()
            )));
        }

        resp.json::<TokenStatusReport>()
            .await
            .map_err(|e| AdminClientError::Unreachable(format!("invalid JSON from service: {e}")))
    })
}

fn call_service_unban(
    addr: std::net::SocketAddr,
    name: &str,
) -> Result<AdminActionResponse, AdminClientError> {
    let encoded_name: String =
        percent_encoding::utf8_percent_encode(name, percent_encoding::NON_ALPHANUMERIC).to_string();
    block_on(async move {
        let url = format!("http://{addr}/admin/tokens/{encoded_name}/unban");
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(2))
            .build()
            .map_err(|e| AdminClientError::Other(e.to_string()))?;

        let resp = match client.post(&url).header("X-Tavily-Admin", "1").send().await {
            Ok(r) => r,
            Err(e) => {
                if is_conn_refused(&e) {
                    return Err(AdminClientError::ConnectionRefused);
                }
                return Err(AdminClientError::Unreachable(e.to_string()));
            }
        };

        if !resp.status().is_success() {
            let text = resp.text().await.unwrap_or_default();
            return Err(AdminClientError::Other(text));
        }

        resp.json::<AdminActionResponse>()
            .await
            .map_err(|e| AdminClientError::Other(e.to_string()))
    })
}

fn call_service_reload(addr: std::net::SocketAddr) -> Result<(), AdminClientError> {
    block_on(async move {
        let url = format!("http://{addr}/admin/reload");
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(3))
            .build()
            .map_err(|e| AdminClientError::Other(e.to_string()))?;

        let resp = match client.post(&url).header("X-Tavily-Admin", "1").send().await {
            Ok(r) => r,
            Err(e) => {
                if is_conn_refused(&e) {
                    return Err(AdminClientError::ConnectionRefused);
                }
                return Err(AdminClientError::Unreachable(e.to_string()));
            }
        };

        if resp.status().is_client_error() || resp.status().is_server_error() {
            let msg = resp.text().await.unwrap_or_default();
            return Err(AdminClientError::Rejected(msg));
        }

        Ok(())
    })
}

fn is_conn_refused(err: &reqwest::Error) -> bool {
    let mut cur: Option<&(dyn std::error::Error + 'static)> = Some(err);
    while let Some(e) = cur {
        if let Some(io_err) = e.downcast_ref::<std::io::Error>()
            && io_err.kind() == std::io::ErrorKind::ConnectionRefused
        {
            return true;
        }
        cur = e.source();
    }
    false
}

mod percent_encoding {
    pub const NON_ALPHANUMERIC: &[u8] = b" !\"#$%&'()*+,/:;<=>?@[\\]^`{|}~";
    pub fn utf8_percent_encode(input: &str, ascii_set: &[u8]) -> String {
        let mut out = String::with_capacity(input.len());
        for &b in input.as_bytes() {
            if ascii_set.contains(&b) || b >= 0x80 || b <= 0x1f {
                use std::fmt::Write;
                let _ = write!(out, "%{b:02X}");
            } else {
                out.push(b as char);
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_format_number() {
        assert_eq!(format_number(0), "0");
        assert_eq!(format_number(88), "88");
        assert_eq!(format_number(1000), "1,000");
        assert_eq!(format_number(30000), "30,000");
        assert_eq!(format_number(1234567), "1,234,567");
    }

    #[test]
    fn test_text_surgery_preserves_unknown_fields_and_comments() {
        let original = r#"
# 顶部全局注释
[server]
listen = "127.0.0.1:3456"

[[tavily_keys]]
key = "tvly-upstream-test-12345678"

[[proxy_keys]]
key = "tvly-client-1111111111111111"
name = "alice"
rpm = 60
# 用户配额注释
max_requests_per_month = 10000
max_concurrency = 5

[[proxy_keys]]
key = "tvly-client-2222222222222222"
name = "bob"
"#;

        // 1. 修改 alice: max_concurrency 5 -> 10, max_requests_per_month 10000 -> 20000
        let (res1, before1, after1) = apply_text_surgery(
            original,
            "alice",
            &Some(LimitValue::Value(10)),
            &Some(LimitValue::Value(20000)),
        )
        .unwrap();

        assert_eq!(before1["max_concurrency"], 5);
        assert_eq!(before1["max_requests_per_month"], 10000);
        assert_eq!(after1["max_concurrency"], 10);
        assert_eq!(after1["max_requests_per_month"], 20000);
        assert!(res1.contains("# 用户配额注释"));
        assert!(res1.contains("max_concurrency = 10"));
        assert!(res1.contains("max_requests_per_month = 20000"));

        // 2. 将 alice 的上限移除 (NoneLimit)
        let (res2, _, after2) = apply_text_surgery(
            &res1,
            "alice",
            &Some(LimitValue::NoneLimit),
            &Some(LimitValue::NoneLimit),
        )
        .unwrap();
        assert!(after2["max_concurrency"].is_null());
        assert!(after2["max_requests_per_month"].is_null());
        assert!(!res2.contains("max_concurrency = "));
        assert!(!res2.contains("max_requests_per_month = "));
        assert!(res2.contains("# 用户配额注释"));
    }

    #[test]
    fn test_token_create_update_delete_surgery() {
        let base_toml = r#"
[server]
listen = "127.0.0.1:3456"

[[tavily_keys]]
key = "tvly-upstream-1111"

[[proxy_keys]]
key = "tvly-alice-00000000"
name = "alice"
max_requests_per_month = 10000
"#;

        // 1. Create token Charlie
        let create_params = CreateTokenParams {
            name: "charlie".to_string(),
            key: None,
            max_requests_per_month: Some(30000),
            rpm: Some(100),
            max_concurrency: Some(4),
            filter: Some(vec![]),
        };
        let (toml_after_create, created_key) =
            apply_token_create_surgery(base_toml, &create_params).unwrap();
        assert!(created_key.starts_with("tvly-"));
        assert!(toml_after_create.contains("name = \"charlie\""));
        assert!(toml_after_create.contains("rpm = 100"));
        assert!(toml_after_create.contains("max_concurrency = 4"));
        assert!(toml_after_create.contains("filter = []"));

        // 重复创建同名应报错
        assert!(apply_token_create_surgery(&toml_after_create, &create_params).is_err());

        // 2. Update Charlie: rpm 100 -> 200, max_requests_per_month -> None (不限)
        let updates = serde_json::json!({
            "rpm": 200,
            "max_requests_per_month": serde_json::Value::Null,
        });
        let (toml_after_update, _) =
            apply_token_update_surgery(&toml_after_create, "charlie", &updates).unwrap();
        assert!(toml_after_update.contains("rpm = 200"));
        // charlie 的 max_requests_per_month 被移除了，但 alice 的还在
        assert!(toml_after_update.contains("name = \"alice\"\nmax_requests_per_month = 10000"));

        // 3. Delete Charlie
        let (toml_after_delete, deleted_name) =
            apply_token_delete_surgery(&toml_after_update, "charlie").unwrap();
        assert_eq!(deleted_name, "charlie");
        assert!(!toml_after_delete.contains("charlie"));
        // alice 依然完好
        assert!(toml_after_delete.contains("name = \"alice\""));
    }
}
