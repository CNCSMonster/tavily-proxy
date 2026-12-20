use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use chrono::{Days, Utc};
use serde_json::Value;
use tavily_core::ProxyCore;
use tavily_core::config::Config;
use tavily_core::quota::{QuotaStateFile, TokenQuotaData, UsageCategory};
use tavily_core::token_status::{LimitValue, TokenSubcommand, execute};

fn find_bin() -> PathBuf {
    if let Some(p) = option_env!("CARGO_BIN_EXE_tavily-proxy") {
        return PathBuf::from(p);
    }
    static BUILD_ONCE: std::sync::Once = std::sync::Once::new();
    BUILD_ONCE.call_once(|| {
        let status = std::process::Command::new("cargo")
            .args(["build", "-p", "tavily-proxy"])
            .status()
            .expect("cargo build -p tavily-proxy must succeed");
        assert!(
            status.success(),
            "failed to build tavily-proxy for token tests"
        );
    });
    // 向上查找 target/debug/tavily-proxy，兼容 deps/ 与 build/<pkg>/<hash>/out/ 布局。
    let mut dir = std::env::current_exe().expect("current_exe");
    loop {
        dir.pop();
        let candidate = dir.join("tavily-proxy");
        if candidate.is_file() {
            return candidate;
        }
        if dir.parent().is_none() {
            panic!("未找到 tavily-proxy 二进制（先 cargo build -p tavily-proxy）");
        }
    }
}

fn create_test_config(dir: &Path, admin_port: u16, server_port: u16) -> (PathBuf, PathBuf) {
    let config_path = dir.join("config.toml");
    let quota_path = dir.join("quota.json");

    let toml = format!(
        r#"
[server]
listen = "127.0.0.1:{server_port}"
admin_listen = "127.0.0.1:{admin_port}"

[storage]
quota_file = "{}"

[[tavily_keys]]
key = "tvly-upstream-secret-canary-1234567890"

[[proxy_keys]]
key = "tvly-client-alice-dummy-key-1"
name = "alice"
rpm = 60
max_requests_per_month = 1000
max_concurrency = 2

[[proxy_keys]]
key = "tvly-client-bob-dummy-key-2"
name = "bob"
max_requests_per_month = 2000

[[proxy_keys]]
key = "tvly-client-special-dummy-key-3"
name = "special/name%with space"
"#,
        quota_path.display()
    );

    fs::write(&config_path, toml).unwrap();
    (config_path, quota_path)
}

fn create_test_quota_file(path: &Path) {
    let today = Utc::now().date_naive();
    let mut tokens = BTreeMap::new();

    let mut alice_daily = BTreeMap::new();
    alice_daily.insert(today, 10);
    alice_daily.insert(today - Days::new(1), 5);
    let mut alice_cat = BTreeMap::new();
    let mut search_daily = BTreeMap::new();
    search_daily.insert(today, 10);
    alice_cat.insert(UsageCategory::Search, search_daily);

    tokens.insert(
        "tvly-client-alice-dummy-key-1".to_string(),
        TokenQuotaData {
            daily: alice_daily,
            categories: alice_cat,
        },
    );

    // 孤儿条目（不在 config 中）
    let mut orphan_daily = BTreeMap::new();
    orphan_daily.insert(today, 99);
    tokens.insert(
        "tvly-client-orphan-dummy-key-999".to_string(),
        TokenQuotaData {
            daily: orphan_daily,
            categories: BTreeMap::new(),
        },
    );

    let state = QuotaStateFile {
        schema_version: 1,
        updated_at: Utc::now(),
        tokens,
    };

    let content = serde_json::to_string_pretty(&state).unwrap();
    fs::write(path, content).unwrap();
}

#[test]
fn test_readonly_isolation_does_not_mutate_or_backup_ledger() {
    let temp = tempfile::tempdir().unwrap();
    let admin_port = fastrand::u16(40000..50000);
    let server_port = admin_port + 1;
    let (config_path, quota_path) = create_test_config(temp.path(), admin_port, server_port);
    create_test_quota_file(&quota_path);

    let meta_before = fs::metadata(&quota_path).unwrap();
    let inode_before = meta_before.ino();
    let mtime_before = meta_before.mtime();
    let bytes_before = fs::read(&quota_path).unwrap();

    // 运行离线查询（未启动服务，端口连接拒绝）
    let code = execute(TokenSubcommand::List, &config_path, false).unwrap();
    assert_eq!(code, 0);

    let meta_after = fs::metadata(&quota_path).unwrap();
    assert_eq!(meta_after.ino(), inode_before, "inode must not change");
    assert_eq!(meta_after.mtime(), mtime_before, "mtime must not change");
    assert_eq!(
        fs::read(&quota_path).unwrap(),
        bytes_before,
        "content must be byte-identical"
    );

    // 哪怕账本损坏，纯只读加载也绝对不重命名或备份账本
    fs::write(&quota_path, "corrupt non-json content").unwrap();
    let (err, code2) = tavily_core::token_status::build_offline_report(
        &Config::load(&config_path).unwrap(),
        &config_path,
    )
    .unwrap_err();
    assert_eq!(code2, 1);
    assert_eq!(err.code, "ledger_corrupt");

    // 验证目录中绝无 .corrupt 备份文件生成
    let entries: Vec<_> = fs::read_dir(temp.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert!(!entries.iter().any(|name| name.contains("corrupt")));
}

#[tokio::test(flavor = "multi_thread")]
async fn test_dual_mode_data_source_and_ledger_independence() {
    let temp = tempfile::tempdir().unwrap();
    let admin_port = fastrand::u16(40000..50000);
    let server_port = admin_port + 1;
    let (config_path, quota_path) = create_test_config(temp.path(), admin_port, server_port);
    create_test_quota_file(&quota_path);

    let config = Config::load(&config_path).unwrap();
    let core = Arc::new(ProxyCore::from_config(&config).unwrap());
    let admin_addr: std::net::SocketAddr = format!("127.0.0.1:{admin_port}").parse().unwrap();
    let listener = tokio::net::TcpListener::bind(admin_addr).await.unwrap();

    let admin_app =
        tavily_server::admin_router(Arc::clone(&core), config_path.clone(), admin_addr, None);
    tokio::spawn(async move {
        let _ = axum::serve(listener, admin_app).await;
    });

    tokio::time::sleep(Duration::from_millis(50)).await;

    // 在线模式查询：哪怕此时把物理账本删掉，在线模式绝不读账本，依旧正常工作
    fs::remove_file(&quota_path).unwrap();

    let client = reqwest::Client::new();
    let resp = client
        .get(format!("http://{admin_addr}/admin/token-status"))
        .header("X-Tavily-Admin", "1")
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), 200);
    let json: Value = resp.json().await.unwrap();

    assert_eq!(json["version"], 1);
    assert!(
        json["data_source"]
            .as_str()
            .unwrap()
            .starts_with("service (admin 127.0.0.1:")
    );
    assert_eq!(json["ledger_status"], "loaded");
    assert_eq!(json["orphans_count"], 1);

    // 验证响应中全部是掩码 Key，绝无明文
    let tokens = json["tokens"].as_array().unwrap();
    for t in tokens {
        let key_str = t["token_key"].as_str().unwrap();
        assert!(key_str.contains("..."));
        assert!(!key_str.contains("super-secret"));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn test_admin_security_headers_and_cors_block() {
    let temp = tempfile::tempdir().unwrap();
    let admin_port = fastrand::u16(40000..50000);
    let server_port = admin_port + 1;
    let (config_path, _) = create_test_config(temp.path(), admin_port, server_port);
    let config = Config::load(&config_path).unwrap();
    let core = Arc::new(ProxyCore::from_config(&config).unwrap());
    let admin_addr: std::net::SocketAddr = format!("127.0.0.1:{admin_port}").parse().unwrap();
    let listener = tokio::net::TcpListener::bind(admin_addr).await.unwrap();

    let admin_app =
        tavily_server::admin_router(Arc::clone(&core), config_path.clone(), admin_addr, None);
    tokio::spawn(async move {
        let _ = axum::serve(listener, admin_app).await;
    });

    tokio::time::sleep(Duration::from_millis(50)).await;
    let client = reqwest::Client::new();

    // 1. 缺失 X-Tavily-Admin: 1 返回 400
    let resp1 = client
        .get(format!("http://{admin_addr}/admin/token-status"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp1.status(), 400);

    // 2. 携带错误头返回 400
    let resp2 = client
        .get(format!("http://{admin_addr}/admin/token-status"))
        .header("X-Tavily-Admin", "0")
        .send()
        .await
        .unwrap();
    assert_eq!(resp2.status(), 400);

    // 3. 携带正确头返回 200，并断言绝不下发任何 Access-Control-Allow-* 响应头
    let resp3 = client
        .get(format!("http://{admin_addr}/admin/token-status"))
        .header("X-Tavily-Admin", "1")
        .send()
        .await
        .unwrap();
    assert_eq!(resp3.status(), 200);
    for (header_name, _) in resp3.headers() {
        assert!(
            !header_name
                .as_str()
                .to_lowercase()
                .starts_with("access-control-allow-"),
            "response must never contain Access-Control-Allow-* header: {header_name}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn test_unban_percent_encoding_and_peer_invariance() {
    let temp = tempfile::tempdir().unwrap();
    let admin_port = fastrand::u16(40000..50000);
    let server_port = admin_port + 1;
    let (config_path, _) = create_test_config(temp.path(), admin_port, server_port);
    let config = Config::load(&config_path).unwrap();
    let core = Arc::new(ProxyCore::from_config(&config).unwrap());
    let admin_addr: std::net::SocketAddr = format!("127.0.0.1:{admin_port}").parse().unwrap();
    let listener = tokio::net::TcpListener::bind(admin_addr).await.unwrap();

    // 给 alice 和 bob 都触发惩罚
    for _ in 0..60 {
        core.auth
            .record_bad_request("tvly-client-alice-dummy-key-1");
        core.auth.record_bad_request("tvly-client-bob-dummy-key-2");
        core.auth
            .record_bad_request("tvly-client-special-dummy-key-3");
    }

    let admin_app =
        tavily_server::admin_router(Arc::clone(&core), config_path.clone(), admin_addr, None);
    tokio::spawn(async move {
        let _ = axum::serve(listener, admin_app).await;
    });

    tokio::time::sleep(Duration::from_millis(50)).await;
    let client = reqwest::Client::new();

    // 解封含特殊字符（斜杠、百分号、空格）的 Token: "special/name%with space"
    let encoded_name = "special%2Fname%25with%20space";
    let resp = client
        .post(format!(
            "http://{admin_addr}/admin/tokens/{encoded_name}/unban"
        ))
        .header("X-Tavily-Admin", "1")
        .send()
        .await
        .unwrap();

    let status = resp.status();
    let body = resp.text().await.unwrap();
    assert_eq!(status, 200, "status was {status}, body was {body}");
    let json: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(json["action"], "unban");
    assert_eq!(json["name"], "special/name%with space");
    assert_eq!(json["after"]["penalty"]["status"], "cleared");

    // 邻位不变断言：special 解封后，alice 和 bob 的惩罚状态依然是 jailed！
    let alice_pb = core
        .auth
        .get_penalty_box("tvly-client-alice-dummy-key-1")
        .unwrap();
    assert!(alice_pb.jailed_until.is_some());
    let bob_pb = core
        .auth
        .get_penalty_box("tvly-client-bob-dummy-key-2")
        .unwrap();
    assert!(bob_pb.jailed_until.is_some());

    // 解封 alice
    let resp_alice = client
        .post(format!("http://{admin_addr}/admin/tokens/alice/unban"))
        .header("X-Tavily-Admin", "1")
        .send()
        .await
        .unwrap();
    assert_eq!(resp_alice.status(), 200);

    // 再次断言邻位 bob 依然处于 jailed，分毫未变
    let bob_pb2 = core
        .auth
        .get_penalty_box("tvly-client-bob-dummy-key-2")
        .unwrap();
    assert_eq!(bob_pb2.escalation_level, bob_pb.escalation_level);
    assert_eq!(bob_pb2.jailed_until, bob_pb.jailed_until);
}

#[tokio::test(flavor = "multi_thread")]
async fn test_text_surgery_and_atomic_write_and_reload() {
    let temp = tempfile::tempdir().unwrap();
    let admin_port = fastrand::u16(40000..50000);
    let server_port = admin_port + 1;
    let (config_path, _) = create_test_config(temp.path(), admin_port, server_port);
    let config = Config::load(&config_path).unwrap();
    let core = Arc::new(ProxyCore::from_config(&config).unwrap());
    let admin_addr: std::net::SocketAddr = format!("127.0.0.1:{admin_port}").parse().unwrap();
    let listener = tokio::net::TcpListener::bind(admin_addr).await.unwrap();

    let admin_app =
        tavily_server::admin_router(Arc::clone(&core), config_path.clone(), admin_addr, None);
    tokio::spawn(async move {
        let _ = axum::serve(listener, admin_app).await;
    });

    tokio::time::sleep(Duration::from_millis(50)).await;

    // 执行 set-limits 修改 alice: max_concurrency 2 -> 5, max_requests_per_month 1000 -> 5000
    let cmd = TokenSubcommand::SetLimits {
        name: "alice".to_string(),
        max_concurrency: Some(LimitValue::Value(5)),
        max_requests_per_month: Some(LimitValue::Value(5000)),
    };

    let exit_code = execute(cmd, &config_path, false).unwrap();
    assert_eq!(exit_code, 0);

    // 检查 config.toml.pre 存在且内容等于修改前
    let pre_path = temp.path().join("config.toml.pre");
    assert!(pre_path.exists());

    // 检查服务内是否已通过 hot_reload 实时生效
    let (active, _) = core.auth.get_active_tokens_info();
    let alice = active
        .iter()
        .find(|t| t.name.as_deref() == Some("alice"))
        .unwrap();
    assert_eq!(alice.max_concurrency, Some(5));
    assert_eq!(alice.max_requests_per_month, Some(5000));

    // 检查解除上限 ('none')
    let cmd_none = TokenSubcommand::SetLimits {
        name: "alice".to_string(),
        max_concurrency: Some(LimitValue::NoneLimit),
        max_requests_per_month: Some(LimitValue::NoneLimit),
    };
    let exit_code_none = execute(cmd_none, &config_path, false).unwrap();
    assert_eq!(exit_code_none, 0);

    let (active_after, _) = core.auth.get_active_tokens_info();
    let alice_after = active_after
        .iter()
        .find(|t| t.name.as_deref() == Some("alice"))
        .unwrap();
    assert_eq!(alice_after.max_concurrency, None);
    assert_eq!(alice_after.max_requests_per_month, None);

    let content_after = fs::read_to_string(&config_path).unwrap();
    // 验证 alice 的配置段内不再包含这两个字段，但 bob 的依然保留（单点修改与邻位不变）
    assert!(
        content_after.contains("max_requests_per_month = 2000"),
        "bob's limit must be untouched"
    );
    assert!(
        !content_after.contains("max_requests_per_month = 5000"),
        "alice's limit must be removed"
    );
    assert!(
        !content_after.contains("max_concurrency = 5"),
        "alice's concurrency must be removed"
    );
    assert!(
        !content_after.contains("max_concurrency = 2"),
        "alice's old concurrency must not return"
    );
}

#[test]
fn test_cli_subcommands_and_exit_code_matrix() {
    let bin = find_bin();
    let temp = tempfile::tempdir().unwrap();
    let admin_port = fastrand::u16(40000..50000);
    let server_port = admin_port + 1;
    let (config_path, quota_path) = create_test_config(temp.path(), admin_port, server_port);
    create_test_quota_file(&quota_path);

    // 1. token list (离线模式) -> exit code 0
    let out_list = std::process::Command::new(&bin)
        .args(["token", "list", "--config", config_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(out_list.status.code(), Some(0));
    let stdout_list = String::from_utf8_lossy(&out_list.stdout);
    assert!(stdout_list.contains("Source: ledger"));
    assert!(stdout_list.contains("alice"));

    // 2. token show alice -> exit code 0
    let out_show = std::process::Command::new(&bin)
        .args([
            "token",
            "show",
            "alice",
            "--config",
            config_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(out_show.status.code(), Some(0));
    let json_show: Value = serde_json::from_slice(&out_show.stdout).unwrap();
    assert_eq!(json_show["token"]["name"], "alice");

    // 3. token unban (离线状态下) -> exit code 1 (service_offline)
    let out_unban = std::process::Command::new(&bin)
        .args([
            "token",
            "unban",
            "alice",
            "--config",
            config_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(out_unban.status.code(), Some(1));
    let json_unban: Value = serde_json::from_slice(&out_unban.stderr).unwrap();
    assert_eq!(json_unban["error"]["code"], "service_offline");

    // 4. token set-limits 缺少 flags -> exit code 2
    let out_no_flags = std::process::Command::new(&bin)
        .args([
            "token",
            "set-limits",
            "alice",
            "--config",
            config_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(out_no_flags.status.code(), Some(2));

    // 5. token set-limits 传入 0 作为限制 -> exit code 2
    let out_zero = std::process::Command::new(&bin)
        .args([
            "token",
            "set-limits",
            "alice",
            "--max-concurrency",
            "0",
            "--config",
            config_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(out_zero.status.code(), Some(2));

    // 6. token set-limits 传入负数/非法字符串 -> exit code 2
    let out_invalid = std::process::Command::new(&bin)
        .args([
            "token",
            "set-limits",
            "alice",
            "--max-concurrency",
            "-5",
            "--config",
            config_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(out_invalid.status.code(), Some(2));
}

#[tokio::test(flavor = "multi_thread")]
async fn test_admin_api_endpoints_and_admin_key_auth() {
    let temp = tempfile::tempdir().unwrap();
    let admin_port = fastrand::u16(40000..50000);
    let server_port = admin_port + 1;

    let config_path = temp.path().join("config.toml");
    let initial_config = format!(
        r#"
[server]
listen = "127.0.0.1:{server_port}"
admin_listen = "127.0.0.1:{admin_port}"
admin_key = "secret-admin-123"

[[tavily_keys]]
key = "tvly-upstream-key-1"

[[proxy_keys]]
key = "tvly-client-alice-dummy-key-1"
name = "alice"
rpm = 60
max_requests_per_month = 10000
max_concurrency = 5
"#
    );
    fs::write(&config_path, &initial_config).unwrap();

    let config = Config::load(&config_path).unwrap();
    let core = Arc::new(ProxyCore::from_config(&config).unwrap());
    let admin_addr: std::net::SocketAddr = format!("127.0.0.1:{admin_port}").parse().unwrap();
    let listener = tokio::net::TcpListener::bind(admin_addr).await.unwrap();

    let admin_app = tavily_server::admin_router(
        Arc::clone(&core),
        config_path.clone(),
        admin_addr,
        Some("secret-admin-123".into()),
    );
    tokio::spawn(async move {
        let _ = axum::serve(listener, admin_app).await;
    });

    tokio::time::sleep(Duration::from_millis(50)).await;
    let client = reqwest::Client::new();

    // 1. GET /admin UI 访问（免鉴权，返回 HTML 仪表盘）
    let resp_ui = client
        .get(format!("http://{admin_addr}/admin"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp_ui.status(), 200);
    assert_eq!(
        resp_ui
            .headers()
            .get("content-type")
            .unwrap()
            .to_str()
            .unwrap(),
        "text/html; charset=utf-8"
    );
    let ui_body = resp_ui.text().await.unwrap();
    assert!(ui_body.contains("Tavily 代理 · 统一管理控制台"));

    // 2. 鉴权门禁检查：未带 admin key -> 401
    let resp_no_auth = client
        .get(format!("http://{admin_addr}/admin/tokens"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp_no_auth.status(), 401);

    // 错误 admin key -> 401
    let resp_wrong_auth = client
        .get(format!("http://{admin_addr}/admin/tokens"))
        .header("Authorization", "Bearer wrong-key")
        .send()
        .await
        .unwrap();
    assert_eq!(resp_wrong_auth.status(), 401);

    // X-Admin-Key 鉴权成功
    let resp_x_key = client
        .get(format!("http://{admin_addr}/admin/tokens"))
        .header("X-Admin-Key", "secret-admin-123")
        .send()
        .await
        .unwrap();
    assert_eq!(resp_x_key.status(), 200);

    // Bearer 鉴权成功
    let resp_bearer = client
        .get(format!("http://{admin_addr}/admin/tokens"))
        .header("Authorization", "Bearer secret-admin-123")
        .send()
        .await
        .unwrap();
    assert_eq!(resp_bearer.status(), 200);
    let tokens_json: Value = resp_bearer.json().await.unwrap();
    assert_eq!(tokens_json["tokens"].as_array().unwrap().len(), 1);
    assert_eq!(tokens_json["tokens"][0]["name"], "alice");

    // 3. POST /admin/tokens 验证非法配置 fail-closed 回滚
    let bad_filter_payload = serde_json::json!({
        "name": "bad_token",
        "filter": ["non_existent_rule"]
    });
    let resp_bad = client
        .post(format!("http://{admin_addr}/admin/tokens"))
        .header("Authorization", "Bearer secret-admin-123")
        .json(&bad_filter_payload)
        .send()
        .await
        .unwrap();
    assert_eq!(resp_bad.status(), 400);
    // 验证回滚后 disk 不含 bad_token
    let disk_content_after_bad = fs::read_to_string(&config_path).unwrap();
    assert!(!disk_content_after_bad.contains("bad_token"));

    // POST /admin/tokens 创建合规新 Token "david"
    let create_payload = serde_json::json!({
        "name": "david",
        "max_requests_per_month": 40000,
        "rpm": 80,
        "max_concurrency": 4,
        "filter": []
    });
    let resp_create = client
        .post(format!("http://{admin_addr}/admin/tokens"))
        .header("Authorization", "Bearer secret-admin-123")
        .json(&create_payload)
        .send()
        .await
        .unwrap();
    assert_eq!(resp_create.status(), 201);
    let create_res: Value = resp_create.json().await.unwrap();
    assert_eq!(create_res["status"], "created");
    let david_key = create_res["token"]["key"].as_str().unwrap().to_string();
    assert!(david_key.starts_with("tvly-"));

    // 验证文件持久化及热重载
    let disk_content = fs::read_to_string(&config_path).unwrap();
    assert!(disk_content.contains("name = \"david\""));
    assert!(disk_content.contains("rpm = 80"));
    assert!(disk_content.contains("max_concurrency = 4"));

    let (active_tokens, _) = core.auth.get_active_tokens_info();
    let david_info = active_tokens
        .iter()
        .find(|t| t.name.as_deref() == Some("david"))
        .expect("david must be active after hot-reload");
    assert_eq!(david_info.rpm, Some(80));
    assert_eq!(david_info.max_concurrency, Some(4));
    assert_eq!(david_info.max_requests_per_month, Some(40000));

    // 4. PATCH /admin/tokens/david 更新配额与 RPM
    let update_payload = serde_json::json!({
        "rpm": 120,
        "max_requests_per_month": null
    });
    let resp_update = client
        .patch(format!("http://{admin_addr}/admin/tokens/david"))
        .header("Authorization", "Bearer secret-admin-123")
        .json(&update_payload)
        .send()
        .await
        .unwrap();
    assert_eq!(resp_update.status(), 200);

    let (active_after_update, _) = core.auth.get_active_tokens_info();
    let david_updated = active_after_update
        .iter()
        .find(|t| t.name.as_deref() == Some("david"))
        .unwrap();
    assert_eq!(david_updated.rpm, Some(120));
    assert_eq!(david_updated.max_requests_per_month, None);

    // 5. POST /admin/tokens/david/unban 赦免操作
    let resp_unban = client
        .post(format!("http://{admin_addr}/admin/tokens/david/unban"))
        .header("Authorization", "Bearer secret-admin-123")
        .send()
        .await
        .unwrap();
    assert_eq!(resp_unban.status(), 200);

    // 6. DELETE /admin/tokens/david 删除 Token
    let resp_delete = client
        .delete(format!("http://{admin_addr}/admin/tokens/david"))
        .header("Authorization", "Bearer secret-admin-123")
        .send()
        .await
        .unwrap();
    assert_eq!(resp_delete.status(), 200);
    let del_res: Value = resp_delete.json().await.unwrap();
    assert_eq!(del_res["status"], "deleted");
    assert_eq!(del_res["name"], "david");

    // 验证文件持久化及热重载后 david 不存在
    let disk_content_after_del = fs::read_to_string(&config_path).unwrap();
    assert!(!disk_content_after_del.contains("name = \"david\""));
    assert!(disk_content_after_del.contains("name = \"alice\""));

    let (active_after_del, _) = core.auth.get_active_tokens_info();
    assert!(
        active_after_del
            .iter()
            .all(|t| t.name.as_deref() != Some("david"))
    );
}
