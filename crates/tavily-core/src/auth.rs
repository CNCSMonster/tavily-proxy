use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use chrono::{DateTime, Days, NaiveDate, Utc};
use parking_lot::Mutex;
use tracing::warn;

use crate::config::ProxyKeyConfig;
use crate::quota::{
    TokenUsageBucket, UsageCategory, load_quota_or_recover, load_quota_readonly, save_quota_atomic,
};
use crate::rate_limiter::TokenBucket;

pub const PENALTY_CONSECUTIVE_THRESHOLD: u32 = 60;
pub const PENALTY_LEVEL_1_DURATION: Duration = Duration::from_secs(5 * 60);
pub const PENALTY_LEVEL_2_DURATION: Duration = Duration::from_secs(60 * 60);
pub const PENALTY_LEVEL_3_DURATION: Duration = Duration::from_secs(24 * 60 * 60);

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PenaltyBox {
    pub consecutive_bad_requests: u32,
    pub escalation_level: u8,
    pub jailed_until: Option<Instant>,
    pub permanently_locked: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyUsage {
    pub name: Option<String>,
    pub used_requests: u64,
    pub max_requests_per_month: Option<u64>,
    /// 按操作类型分类的 30 天滚动用量：
    /// `search_usage` 只含 /search，依此类推；总账 = 各类之和（历史无分类数据除外）。
    pub categories: BTreeMap<UsageCategory, u64>,
    pub rpm: Option<u32>,
    pub max_concurrency: Option<usize>,
    pub penalty_escalation_level: u8,
    pub penalty_jailed_until: Option<Instant>,
    pub penalty_locked: bool,
}

struct ProxyKeyState {
    name: Option<String>,
    max_requests_per_month: Option<u64>,
    bucket: TokenUsageBucket,
    rate_limiter: Option<Arc<TokenBucket>>,
    max_concurrency: Option<usize>,
    active_concurrency: usize,
    penalty: PenaltyBox,
    retired: bool,
    filter: Option<Vec<String>>,
}

pub struct Auth {
    keys: Arc<Mutex<HashMap<String, ProxyKeyState>>>,
    storage_path: Option<PathBuf>,
    retention_days: u32,
    max_file_size_bytes: usize,
    dirty: Arc<AtomicBool>,
    ledger_status: Arc<Mutex<String>>,
    ledger_updated_at: Arc<Mutex<Option<DateTime<Utc>>>>,
}

pub enum AuthResult {
    Ok {
        name: Option<String>,
    },
    InvalidKey,
    QuotaExceeded {
        name: Option<String>,
    },
    Jailed {
        escalation_level: u8,
        unlock_in_secs: Option<u64>,
    },
}

#[derive(Debug)]
pub enum SlotAcquireResult {
    Ok,
    InvalidKey,
    QuotaExceeded {
        name: Option<String>,
    },
    ConcurrencyLimitReached {
        name: Option<String>,
    },
    RateLimitExceeded {
        name: Option<String>,
        wait_needed: Duration,
    },
    Jailed {
        escalation_level: u8,
        unlock_in_secs: Option<u64>,
    },
}

/// RAII Slot Guard: manages in-flight concurrency count and quota reservation.
///
/// On explicit `commit()`, the reservation is settled into today's bucket and in_flight is decremented.
/// On drop without commit, reservation is automatically aborted (in_flight decremented without billing).
/// In either case, the concurrency slot is released on drop.
pub struct SlotGuard {
    auth: Arc<Auth>,
    key: String,
    committed: bool,
    /// 本请求的操作类型，结算时归入对应分类账。
    category: UsageCategory,
}

impl Drop for SlotGuard {
    fn drop(&mut self) {
        if !self.committed {
            self.auth.abort_quota_reservation(&self.key);
        }
        self.auth.release_concurrency(&self.key);
    }
}

impl SlotGuard {
    /// Explicitly commit the reservation: record usage to today's daily bucket and decrement in_flight.
    pub fn commit(&mut self) {
        if !self.committed {
            self.committed = true;
            self.auth.commit_quota_reservation(&self.key, self.category);
        }
    }
}

pub type ConcurrencyGuard = SlotGuard;
pub type QuotaSlotGuard = SlotGuard;

impl Auth {
    pub fn new(configs: &[ProxyKeyConfig]) -> Self {
        Self::new_with_options(
            configs,
            None,
            crate::config::DEFAULT_RETENTION_DAYS,
            (crate::config::DEFAULT_MAX_FILE_SIZE_MB as usize) * 1024 * 1024,
        )
    }

    pub fn new_with_path(configs: &[ProxyKeyConfig], storage_path: Option<PathBuf>) -> Self {
        Self::new_with_options(
            configs,
            storage_path,
            crate::config::DEFAULT_RETENTION_DAYS,
            (crate::config::DEFAULT_MAX_FILE_SIZE_MB as usize) * 1024 * 1024,
        )
    }

    pub fn new_with_options(
        configs: &[ProxyKeyConfig],
        storage_path: Option<PathBuf>,
        retention_days: u32,
        max_file_size_bytes: usize,
    ) -> Self {
        let (ledger_status, ledger_updated_at, mut initial_buckets) = if let Some(ref p) =
            storage_path
        {
            if !p.exists() {
                ("missing".to_string(), None, BTreeMap::new())
            } else {
                match load_quota_readonly(p) {
                    Ok(Some(file)) => {
                        let today = Utc::now().date_naive();
                        let mut buckets = BTreeMap::new();
                        for (k, v) in file.tokens {
                            let mut b = TokenUsageBucket {
                                daily: v.daily,
                                daily_by_category: v.categories,
                                in_flight: 0,
                            };
                            b.prune_retention(today, retention_days);
                            buckets.insert(k, b);
                        }
                        ("loaded".to_string(), Some(file.updated_at), buckets)
                    }
                    Ok(None) => ("missing".to_string(), None, BTreeMap::new()),
                    Err(e) => {
                        warn!(path = %p.display(), error = %e, "Corrupt or invalid quota file on start, recovering");
                        let recovered = load_quota_or_recover(p, retention_days);
                        ("corrupt".to_string(), None, recovered)
                    }
                }
            }
        } else {
            ("unconfigured".to_string(), None, BTreeMap::new())
        };

        let today = Utc::now().date_naive();
        let mut keys = HashMap::new();
        for c in configs {
            let rate_limiter = c.rpm.map(|rpm| Arc::new(TokenBucket::new(rpm)));
            let mut bucket = initial_buckets.remove(&c.key).unwrap_or_default();
            bucket.prune_retention(today, retention_days);
            keys.insert(
                c.key.clone(),
                ProxyKeyState {
                    name: c.name.clone(),
                    max_requests_per_month: c.max_requests_per_month,
                    bucket,
                    rate_limiter,
                    max_concurrency: c.max_concurrency,
                    active_concurrency: 0,
                    penalty: PenaltyBox::default(),
                    retired: false,
                    filter: c.filter.clone(),
                },
            );
        }

        for (orphan_key, mut bucket) in initial_buckets {
            bucket.prune_retention(today, retention_days);
            keys.insert(
                orphan_key,
                ProxyKeyState {
                    name: None,
                    max_requests_per_month: None,
                    bucket,
                    rate_limiter: None,
                    max_concurrency: None,
                    active_concurrency: 0,
                    penalty: PenaltyBox::default(),
                    retired: true,
                    filter: None,
                },
            );
        }

        Self {
            keys: Arc::new(Mutex::new(keys)),
            storage_path,
            retention_days,
            max_file_size_bytes,
            dirty: Arc::new(AtomicBool::new(false)),
            ledger_status: Arc::new(Mutex::new(ledger_status)),
            ledger_updated_at: Arc::new(Mutex::new(ledger_updated_at)),
        }
    }

    pub fn authenticate(&self, key: &str) -> AuthResult {
        let today = Utc::now().date_naive();
        let mut keys = self.keys.lock();
        match keys.get_mut(key) {
            None => AuthResult::InvalidKey,
            Some(state) => {
                if state.retired {
                    return AuthResult::InvalidKey;
                }
                if state.penalty.permanently_locked {
                    return AuthResult::Jailed {
                        escalation_level: state.penalty.escalation_level,
                        unlock_in_secs: None,
                    };
                }
                if let Some(until) = state.penalty.jailed_until {
                    let now = Instant::now();
                    if now < until {
                        let remaining = (until - now).as_secs().max(1);
                        return AuthResult::Jailed {
                            escalation_level: state.penalty.escalation_level,
                            unlock_in_secs: Some(remaining),
                        };
                    } else {
                        state.penalty.jailed_until = None;
                    }
                }

                if let Some(max) = state.max_requests_per_month {
                    let settled = state.bucket.settled_in_window(today);
                    if settled + state.bucket.in_flight >= max {
                        warn!(
                            proxy_key_name = state.name.as_deref().unwrap_or("unnamed"),
                            settled,
                            in_flight = state.bucket.in_flight,
                            max,
                            "proxy key quota exceeded"
                        );
                        return AuthResult::QuotaExceeded {
                            name: state.name.clone(),
                        };
                    }
                }
                AuthResult::Ok {
                    name: state.name.clone(),
                }
            }
        }
    }

    /// Acquire in-flight concurrency slot, rate-limiter token, and reserve quota for a proxy key.
    pub async fn acquire_slot(
        self: &Arc<Self>,
        key: &str,
        category: UsageCategory,
        max_wait: Duration,
    ) -> Result<SlotGuard, SlotAcquireResult> {
        let today = Utc::now().date_naive();
        let (name, rate_limiter) = {
            let mut keys = self.keys.lock();
            let Some(state) = keys.get_mut(key) else {
                return Err(SlotAcquireResult::InvalidKey);
            };

            if state.retired {
                return Err(SlotAcquireResult::InvalidKey);
            }

            if state.penalty.permanently_locked {
                return Err(SlotAcquireResult::Jailed {
                    escalation_level: state.penalty.escalation_level,
                    unlock_in_secs: None,
                });
            }
            if let Some(until) = state.penalty.jailed_until {
                let now = Instant::now();
                if now < until {
                    let remaining = (until - now).as_secs().max(1);
                    return Err(SlotAcquireResult::Jailed {
                        escalation_level: state.penalty.escalation_level,
                        unlock_in_secs: Some(remaining),
                    });
                } else {
                    state.penalty.jailed_until = None;
                }
            }

            if let Some(max) = state.max_requests_per_month {
                let settled = state.bucket.settled_in_window(today);
                if settled + state.bucket.in_flight >= max {
                    return Err(SlotAcquireResult::QuotaExceeded {
                        name: state.name.clone(),
                    });
                }
            }

            if let Some(max_c) = state.max_concurrency
                && state.active_concurrency >= max_c
            {
                warn!(
                    proxy_key_name = state.name.as_deref().unwrap_or("unnamed"),
                    active = state.active_concurrency,
                    max = max_c,
                    "proxy key concurrency limit reached"
                );
                return Err(SlotAcquireResult::ConcurrencyLimitReached {
                    name: state.name.clone(),
                });
            }

            state.bucket.in_flight += 1;
            state.active_concurrency += 1;
            (state.name.clone(), state.rate_limiter.clone())
        };

        let guard = SlotGuard {
            auth: Arc::clone(self),
            key: key.to_string(),
            committed: false,
            category,
        };

        if let Some(limiter) = rate_limiter
            && let Err(wait_needed) = limiter.acquire(max_wait).await
        {
            warn!(
                proxy_key_name = name.as_deref().unwrap_or("unnamed"),
                wait_secs = wait_needed.as_secs_f64(),
                "proxy key rate limit exceeded"
            );
            return Err(SlotAcquireResult::RateLimitExceeded { name, wait_needed });
        }

        Ok(guard)
    }

    pub fn commit_quota_reservation(&self, key: &str, category: UsageCategory) {
        let today = Utc::now().date_naive();
        let mut keys = self.keys.lock();
        if let Some(state) = keys.get_mut(key) {
            state.bucket.in_flight = state.bucket.in_flight.saturating_sub(1);
            state.bucket.record_settled(today, category);
            self.dirty.store(true, Ordering::Release);
        }
    }

    pub fn abort_quota_reservation(&self, key: &str) {
        let mut keys = self.keys.lock();
        if let Some(state) = keys.get_mut(key) {
            state.bucket.in_flight = state.bucket.in_flight.saturating_sub(1);
        }
    }

    pub fn release_concurrency(&self, key: &str) {
        let mut keys = self.keys.lock();
        if let Some(state) = keys.get_mut(key) {
            state.active_concurrency = state.active_concurrency.saturating_sub(1);
        }
    }

    pub fn record_usage(&self, key: &str, category: UsageCategory) {
        let today = Utc::now().date_naive();
        let mut keys = self.keys.lock();
        if let Some(state) = keys.get_mut(key) {
            state.bucket.record_settled(today, category);
            self.dirty.store(true, Ordering::Release);
        }
    }

    pub fn query_usage(&self, key: &str) -> Option<KeyUsage> {
        let today = Utc::now().date_naive();
        self.query_rolling_usage(key, today)
    }

    pub fn query_rolling_usage(&self, key: &str, today: NaiveDate) -> Option<KeyUsage> {
        let keys = self.keys.lock();
        keys.get(key).and_then(|state| {
            if state.retired {
                return None;
            }
            Some(KeyUsage {
                name: state.name.clone(),
                used_requests: state.bucket.settled_in_window(today),
                max_requests_per_month: state.max_requests_per_month,
                categories: crate::quota::USAGE_CATEGORIES
                    .iter()
                    .map(|&category| {
                        (
                            category,
                            state.bucket.settled_in_window_by_category(today, category),
                        )
                    })
                    .collect(),
                rpm: state.rate_limiter.as_ref().map(|l| l.rpm()),
                max_concurrency: state.max_concurrency,
                penalty_escalation_level: state.penalty.escalation_level,
                penalty_jailed_until: state.penalty.jailed_until,
                penalty_locked: state.penalty.permanently_locked,
            })
        })
    }

    pub fn flush_quota_sync(&self) {
        if let Some(path) = &self.storage_path {
            let mut buckets = BTreeMap::new();
            {
                let keys = self.keys.lock();
                for (k, state) in keys.iter() {
                    buckets.insert(k.clone(), state.bucket.clone());
                }
            }
            if let Err(e) = save_quota_atomic(
                path,
                &buckets,
                self.retention_days,
                self.max_file_size_bytes,
            ) {
                warn!(path = %path.display(), error = %e, "Failed to flush quota file synchronously");
            } else {
                self.dirty.store(false, Ordering::Release);
                *self.ledger_status.lock() = "loaded".to_string();
                *self.ledger_updated_at.lock() = Some(Utc::now());
            }
        }
    }

    pub fn start_persistence_worker(&self) {
        if let Some(path) = &self.storage_path {
            let dirty = Arc::clone(&self.dirty);
            let keys = Arc::clone(&self.keys);
            let path = path.clone();
            let retention_days = self.retention_days;
            let max_file_size_bytes = self.max_file_size_bytes;
            let ledger_status = Arc::clone(&self.ledger_status);
            let ledger_updated_at = Arc::clone(&self.ledger_updated_at);
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn(async move {
                    let mut interval = tokio::time::interval(Duration::from_secs(2));
                    loop {
                        interval.tick().await;
                        if dirty.swap(false, Ordering::AcqRel) {
                            let mut buckets = BTreeMap::new();
                            {
                                let lock = keys.lock();
                                for (k, state) in lock.iter() {
                                    buckets.insert(k.clone(), state.bucket.clone());
                                }
                            }
                            if let Err(e) = save_quota_atomic(
                                &path,
                                &buckets,
                                retention_days,
                                max_file_size_bytes,
                            ) {
                                warn!(path = %path.display(), error = %e, "Failed to save debounced quota file");
                            } else {
                                *ledger_status.lock() = "loaded".to_string();
                                *ledger_updated_at.lock() = Some(Utc::now());
                            }
                        }
                    }
                });
            }
        }
    }

    pub fn ledger_info(&self) -> (String, String, Option<DateTime<Utc>>) {
        let path = self
            .storage_path
            .as_ref()
            .map(|p| {
                std::fs::canonicalize(p)
                    .unwrap_or_else(|_| p.clone())
                    .display()
                    .to_string()
            })
            .unwrap_or_else(|| "none".to_string());
        let status = self.ledger_status.lock().clone();
        let updated_at = *self.ledger_updated_at.lock();
        (path, status, updated_at)
    }

    /// Record a client-side bad request (4xx).
    ///
    /// Escalates through progressive penalty levels (5m -> 1h -> 24h -> permanent)
    /// if consecutive bad requests hit `PENALTY_CONSECUTIVE_THRESHOLD`.
    pub fn record_bad_request(&self, key: &str) {
        let mut keys = self.keys.lock();
        if let Some(state) = keys.get_mut(key) {
            state.penalty.consecutive_bad_requests += 1;
            if state.penalty.consecutive_bad_requests >= PENALTY_CONSECUTIVE_THRESHOLD {
                state.penalty.consecutive_bad_requests = 0;
                state.penalty.escalation_level = (state.penalty.escalation_level + 1).min(4);
                match state.penalty.escalation_level {
                    1 => {
                        state.penalty.jailed_until =
                            Some(Instant::now() + PENALTY_LEVEL_1_DURATION);
                    }
                    2 => {
                        state.penalty.jailed_until =
                            Some(Instant::now() + PENALTY_LEVEL_2_DURATION);
                    }
                    3 => {
                        state.penalty.jailed_until =
                            Some(Instant::now() + PENALTY_LEVEL_3_DURATION);
                    }
                    _ => {
                        state.penalty.permanently_locked = true;
                        state.penalty.jailed_until = None;
                    }
                }
                warn!(
                    proxy_key = %crate::key_pool::mask_key(key),
                    level = state.penalty.escalation_level,
                    permanently_locked = state.penalty.permanently_locked,
                    "proxy key jailed due to excessive consecutive bad requests"
                );
            }
        }
    }

    /// Record a successful request (200), resetting consecutive bad requests counter.
    pub fn record_success(&self, key: &str) {
        let mut keys = self.keys.lock();
        if let Some(state) = keys.get_mut(key) {
            state.penalty.consecutive_bad_requests = 0;
        }
    }

    /// Reset penalty state for a given proxy key (administrator / testing unjail).
    pub fn reset_penalty(&self, key: &str) {
        let mut keys = self.keys.lock();
        if let Some(state) = keys.get_mut(key) {
            state.penalty = PenaltyBox::default();
        }
    }

    /// Inspect penalty box state for observation and testing.
    pub fn get_penalty_box(&self, key: &str) -> Option<PenaltyBox> {
        let keys = self.keys.lock();
        keys.get(key).map(|s| s.penalty.clone())
    }

    /// 热重载更新 Proxy Token 配置（就地更新 + upsert + 退役语义 + 桶保留）
    pub fn apply_config_update(&self, new_configs: &[ProxyKeyConfig]) {
        let mut keys = self.keys.lock();
        let new_keys_set: HashSet<&str> = new_configs.iter().map(|c| c.key.as_str()).collect();

        // 1. 标记从配置中移除的为 retired（退役语义：停用路由，但保留桶和历史）
        for (key, state) in keys.iter_mut() {
            if !new_keys_set.contains(key.as_str()) {
                state.retired = true;
            }
        }

        // 2. upsert 新配置条目
        for c in new_configs {
            if let Some(state) = keys.get_mut(&c.key) {
                state.name = c.name.clone();
                state.max_requests_per_month = c.max_requests_per_month;
                state.max_concurrency = c.max_concurrency;
                state.filter = c.filter.clone();
                state.retired = false;

                // 限速器：None 与 Some(0) 归一化为无限制
                let old_rpm = state.rate_limiter.as_ref().map(|l| l.rpm());
                let new_rpm = c.rpm.filter(|&r| r > 0);
                if old_rpm != new_rpm {
                    state.rate_limiter = new_rpm.map(|rpm| Arc::new(TokenBucket::new(rpm)));
                }
            } else {
                let rate_limiter = c
                    .rpm
                    .filter(|&r| r > 0)
                    .map(|rpm| Arc::new(TokenBucket::new(rpm)));
                keys.insert(
                    c.key.clone(),
                    ProxyKeyState {
                        name: c.name.clone(),
                        max_requests_per_month: c.max_requests_per_month,
                        bucket: TokenUsageBucket::default(),
                        rate_limiter,
                        max_concurrency: c.max_concurrency,
                        active_concurrency: 0,
                        penalty: PenaltyBox::default(),
                        retired: false,
                        filter: c.filter.clone(),
                    },
                );
            }
        }
    }

    /// 查询所有活跃 Token 信息（在线模式投影）
    pub fn get_active_tokens_info(&self) -> (Vec<ActiveTokenInfo>, usize) {
        let today = Utc::now().date_naive();
        let now = Instant::now();
        let keys = self.keys.lock();

        let mut active = Vec::new();
        let mut retired_count = 0;

        for (key, state) in keys.iter() {
            if state.retired {
                retired_count += 1;
                continue;
            }

            let settled_usage_30d = state.bucket.settled_in_window(today);
            let rpm = state.rate_limiter.as_ref().map(|l| l.rpm());

            let (status, unlock_in_secs) = if state.penalty.permanently_locked {
                ("locked".to_string(), None)
            } else if let Some(until) = state.penalty.jailed_until {
                if now < until {
                    let secs = (until - now).as_secs();
                    ("jailed".to_string(), Some(secs))
                } else {
                    ("none".to_string(), None)
                }
            } else {
                ("none".to_string(), None)
            };

            let categories = crate::token_status::TokenCategoryUsage {
                search: state
                    .bucket
                    .settled_in_window_by_category(today, UsageCategory::Search),
                extract: state
                    .bucket
                    .settled_in_window_by_category(today, UsageCategory::Extract),
                crawl: state
                    .bucket
                    .settled_in_window_by_category(today, UsageCategory::Crawl),
                map: state
                    .bucket
                    .settled_in_window_by_category(today, UsageCategory::Map),
                research: state
                    .bucket
                    .settled_in_window_by_category(today, UsageCategory::Research),
            };

            let mut recent_7d_daily = Vec::with_capacity(7);
            for d in (0..7).rev() {
                let day = today - Days::new(d);
                let count = state.bucket.daily.get(&day).copied().unwrap_or(0);
                recent_7d_daily.push(crate::token_status::DailyUsageItem {
                    date: day.format("%Y-%m-%d").to_string(),
                    count,
                });
            }

            active.push(ActiveTokenInfo {
                key: key.clone(),
                name: state.name.clone(),
                max_requests_per_month: state.max_requests_per_month,
                max_concurrency: state.max_concurrency,
                rpm,
                settled_usage_30d,
                filter: state.filter.clone(),
                penalty_status: status,
                escalation_level: state.penalty.escalation_level,
                unlock_in_secs,
                consecutive_bad_requests: state.penalty.consecutive_bad_requests,
                categories,
                recent_7d_daily,
            });
        }

        (active, retired_count)
    }
}

pub struct ActiveTokenInfo {
    pub key: String,
    pub name: Option<String>,
    pub max_requests_per_month: Option<u64>,
    pub max_concurrency: Option<usize>,
    pub rpm: Option<u32>,
    pub settled_usage_30d: u64,
    pub filter: Option<Vec<String>>,
    pub penalty_status: String,
    pub escalation_level: u8,
    pub unlock_in_secs: Option<u64>,
    pub consecutive_bad_requests: u32,
    pub categories: crate::token_status::TokenCategoryUsage,
    pub recent_7d_daily: Vec<crate::token_status::DailyUsageItem>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_penalty_box_escalation_ladder() {
        let cfg = ProxyKeyConfig {
            key: "test-client-key".to_string(),
            name: Some("test-client".to_string()),
            max_requests_per_month: None,
            rpm: None,
            max_concurrency: None,
            filter: None,
        };
        let auth = Arc::new(Auth::new(&[cfg]));

        // Normal authentication should succeed
        assert!(matches!(
            auth.authenticate("test-client-key"),
            AuthResult::Ok { .. }
        ));

        // Trigger Level 1 penalty: 60 bad requests
        for _ in 0..PENALTY_CONSECUTIVE_THRESHOLD {
            auth.record_bad_request("test-client-key");
        }
        match auth.authenticate("test-client-key") {
            AuthResult::Jailed {
                escalation_level,
                unlock_in_secs,
            } => {
                assert_eq!(escalation_level, 1);
                assert!(unlock_in_secs.is_some());
            }
            _ => panic!("expected Level 1 jail"),
        }

        // Fast-forward or trigger Level 2
        for _ in 0..PENALTY_CONSECUTIVE_THRESHOLD {
            auth.record_bad_request("test-client-key");
        }
        match auth.authenticate("test-client-key") {
            AuthResult::Jailed {
                escalation_level, ..
            } => {
                assert_eq!(escalation_level, 2);
            }
            _ => panic!("expected Level 2 jail"),
        }

        // Trigger Level 3
        for _ in 0..PENALTY_CONSECUTIVE_THRESHOLD {
            auth.record_bad_request("test-client-key");
        }
        assert!(matches!(
            auth.authenticate("test-client-key"),
            AuthResult::Jailed {
                escalation_level: 3,
                ..
            }
        ));

        // Trigger Level 4: permanent lock
        for _ in 0..PENALTY_CONSECUTIVE_THRESHOLD {
            auth.record_bad_request("test-client-key");
        }
        match auth.authenticate("test-client-key") {
            AuthResult::Jailed {
                escalation_level,
                unlock_in_secs,
            } => {
                assert_eq!(escalation_level, 4);
                assert_eq!(unlock_in_secs, None); // permanent!
            }
            _ => panic!("expected permanent lock"),
        }

        // Reset penalty unjails the client
        auth.reset_penalty("test-client-key");
        assert!(matches!(
            auth.authenticate("test-client-key"),
            AuthResult::Ok { .. }
        ));
    }

    #[test]
    fn test_hot_reload_upsert_and_retirement_and_peer_invariance() {
        let key1 = ProxyKeyConfig {
            key: "key-1".to_string(),
            name: Some("user1".to_string()),
            max_requests_per_month: Some(100),
            rpm: Some(60),
            max_concurrency: Some(2),
            filter: None,
        };
        let key2 = ProxyKeyConfig {
            key: "key-2".to_string(),
            name: Some("user2".to_string()),
            max_requests_per_month: Some(200),
            rpm: Some(60),
            max_concurrency: Some(2),
            filter: None,
        };
        let auth = Arc::new(Auth::new(&[key1, key2]));

        // 模拟 key1 消耗用量并触发惩罚
        let today = Utc::now().date_naive();
        {
            let mut keys = auth.keys.lock();
            let state1 = keys.get_mut("key-1").unwrap();
            state1.bucket.record_settled(today, UsageCategory::Search);
        }
        for _ in 0..PENALTY_CONSECUTIVE_THRESHOLD {
            auth.record_bad_request("key-1");
            auth.record_bad_request("key-2");
        }
        assert!(matches!(
            auth.authenticate("key-1"),
            AuthResult::Jailed { .. }
        ));
        assert!(matches!(
            auth.authenticate("key-2"),
            AuthResult::Jailed { .. }
        ));

        // 邻位不变性断言：unban key-1，key-2 的惩罚状态保持不变！
        auth.reset_penalty("key-1");
        assert!(matches!(auth.authenticate("key-1"), AuthResult::Ok { .. }));
        assert!(matches!(
            auth.authenticate("key-2"),
            AuthResult::Jailed { .. }
        ));

        // 热重载：key-1 调额度，key-2 移除（退役），增加 key-3
        let key1_new = ProxyKeyConfig {
            key: "key-1".to_string(),
            name: Some("user1-renamed".to_string()),
            max_requests_per_month: Some(500),
            rpm: Some(60), // RPM 保持不变
            max_concurrency: Some(4),
            filter: None,
        };
        let key3 = ProxyKeyConfig {
            key: "key-3".to_string(),
            name: Some("user3".to_string()),
            max_requests_per_month: None,
            rpm: None,
            max_concurrency: None,
            filter: None,
        };

        auth.apply_config_update(&[key1_new, key3]);

        // 验证 key-1：保留既有用量 (1)，额度提升到 500
        let usage1 = auth.query_usage("key-1").unwrap();
        assert_eq!(usage1.used_requests, 1);
        assert_eq!(usage1.max_requests_per_month, Some(500));
        assert_eq!(usage1.name.as_deref(), Some("user1-renamed"));

        // 验证 key-2：已被退役，认证与查询均返回失败
        assert!(matches!(auth.authenticate("key-2"), AuthResult::InvalidKey));
        assert!(auth.query_usage("key-2").is_none());

        // 验证 key-3：认证正常
        assert!(matches!(auth.authenticate("key-3"), AuthResult::Ok { .. }));

        // 验证重新将 key-2 加回：upsert 恢复既有桶和惩罚状态
        let key2_back = ProxyKeyConfig {
            key: "key-2".to_string(),
            name: Some("user2-back".to_string()),
            max_requests_per_month: Some(200),
            rpm: Some(60),
            max_concurrency: Some(2),
            filter: None,
        };
        auth.apply_config_update(&[key2_back]);
        // key-2 重新激活，且其之前的 Jailed 惩罚未被悄悄清除
        assert!(matches!(
            auth.authenticate("key-2"),
            AuthResult::Jailed { .. }
        ));
    }
}
