use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, bail};
use tokio::net::TcpListener;
use tracing::{info, warn};
use tracing_subscriber::EnvFilter;

use tavily_core::config::Config;
use tavily_core::core::ProxyCore;
use tavily_core::key_pool::mask_key;
use tavily_core::token_status::{self, LimitValue, TokenSubcommand, parse_limit_arg};
use tavily_server::service;

const USAGE: &str = "\
tavily-proxy — Tavily API 中转服务

USAGE:
    tavily-proxy [serve] [--foreground|--background] [--config <path>]
    tavily-proxy check [--config <path>]
    tavily-proxy status  [--config <path>]
    tavily-proxy stop    [--config <path>]
    tavily-proxy restart [--config <path>]
    tavily-proxy token list [--config <path>] [--json]
    tavily-proxy token show <NAME> [--config <path>] [--json]
    tavily-proxy token unban <NAME> [--config <path>] [--json]
    tavily-proxy token set-limits <NAME> [--max-concurrency <N|none>] [--max-requests-per-month <N|none>] [--config <path>] [--json]

COMMANDS:
    serve               运行代理服务（默认前台）
    check               预检配置：只加载校验，不监听、不联网、不碰 pid（重启前先跑这个）
    status              查看后台服务状态
    stop                停止后台服务
    restart             重启后台服务（= stop + serve --background）
    token list          列出配置中所有 Proxy Token 的用量与配额状态
    token show          查看指定 Token 名称的细分端点用量与最近日明细
    token unban         解封惩罚箱中的 Token（清空关押/永久锁与连续失败计数）
    token set-limits    修改 Token 的并发或月请求上限（支持热重载，'none' 为解除上限）

OPTIONS:
    -f, --foreground     前台运行（默认）
    -b, --background     后台运行（setsid 脱离终端；不是 systemd 服务）
    -c, --config <path>  配置文件路径（默认 $TAVILY_PROXY_CONFIG 或 ./config.toml）
    --json               以结构化 JSON 格式输出（仅适用于 token 命令）
    -h, --help           显示本帮助

退出码：0=成功；1=配置/账本/业务错误；2=参数用法错误。

服务只往 stdout 写日志；落哪个文件、要不要轮转，由运行环境决定（见 README「日志」）。
";

enum Command {
    Serve { background: bool },
    Check,
    Status,
    Stop,
    Restart,
    Token(TokenSubcommand, bool),
}

struct Cli {
    command: Command,
    config: PathBuf,
}

fn main() -> anyhow::Result<()> {
    let cli = match parse_args(std::env::args().skip(1)) {
        Ok(Some(cli)) => cli,
        Ok(None) => {
            print!("{USAGE}");
            return Ok(());
        }
        Err(err) => {
            eprint!("{USAGE}\nerror: {err}\n");
            std::process::exit(2);
        }
    };

    if !matches!(cli.command, Command::Token(..)) {
        init_tracing();
    }

    match cli.command {
        Command::Check => check_config(&cli.config),
        Command::Status => service::status(&cli.config),
        Command::Stop => service::shutdown_background(&cli.config),
        Command::Restart => {
            let config = load_config(&cli.config)?;
            service::restart_background(&cli.config, &config)
        }
        Command::Serve { background: true } => {
            let config = load_config(&cli.config)?;
            service::start_background(&cli.config, &config)
        }
        Command::Serve { background: false } => {
            let config = load_config(&cli.config)?;
            serve_foreground(&cli.config, &config)
        }
        Command::Token(subcmd, json_mode) => {
            let exit_code = token_status::execute(subcmd, &cli.config, json_mode)?;
            if exit_code != 0 {
                std::process::exit(exit_code);
            }
            Ok(())
        }
    }
}

fn load_config(path: &Path) -> anyhow::Result<Config> {
    Config::load(path)
}

/// Log to stdout. The background launcher redirects it to the state dir.
fn init_tracing() {
    let filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("tavily_proxy=info"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_ansi(std::io::stdout().is_terminal())
        .init();
}

/// Parse `args`; `Ok(None)` means help was requested.
///
/// A bare invocation (`tavily-proxy --config x.toml`) is treated as
/// `serve --foreground`, which is what this binary did before it grew commands.
fn parse_args(args: impl Iterator<Item = String>) -> anyhow::Result<Option<Cli>> {
    let mut args = args.peekable();
    let mut command: Option<String> = None;
    let mut token_action: Option<String> = None;
    let mut token_name: Option<String> = None;
    let mut max_concurrency: Option<LimitValue> = None;
    let mut max_requests_per_month: Option<LimitValue> = None;
    let mut background = false;
    let mut foreground = false;
    let mut json_mode = false;
    let mut config: Option<PathBuf> = None;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => return Ok(None),
            "-c" | "--config" => {
                let value = args.next().context("--config requires a path")?;
                config = Some(PathBuf::from(value));
            }
            "-f" | "--foreground" => foreground = true,
            "-b" | "--background" => background = true,
            "--json" => json_mode = true,
            "--max-concurrency" => {
                let val_str = args
                    .next()
                    .context("--max-concurrency requires a value (positive integer or 'none')")?;
                let val = parse_limit_arg(&val_str).map_err(|e| anyhow::anyhow!("{e}"))?;
                max_concurrency = Some(val);
            }
            "--max-requests-per-month" => {
                let val_str = args.next().context(
                    "--max-requests-per-month requires a value (positive integer or 'none')",
                )?;
                let val = parse_limit_arg(&val_str).map_err(|e| anyhow::anyhow!("{e}"))?;
                max_requests_per_month = Some(val);
            }
            "token" if command.is_none() => {
                command = Some("token".to_string());
                let sub = match args.next() {
                    Some(s) if !s.starts_with('-') => s,
                    _ => bail!(
                        "missing token subcommand (expected 'list', 'show <NAME>', 'unban <NAME>', or 'set-limits <NAME>')"
                    ),
                };
                match sub.as_str() {
                    "list" => {
                        token_action = Some("list".to_string());
                    }
                    "show" | "unban" | "set-limits" => {
                        let name = match args.peek() {
                            Some(s) if !s.starts_with('-') => args.next().unwrap(),
                            _ => bail!("token {sub} requires a <NAME> argument"),
                        };
                        token_action = Some(sub);
                        token_name = Some(name);
                    }
                    other => bail!(
                        "unknown token subcommand '{other}' (expected 'list', 'show <NAME>', 'unban <NAME>', or 'set-limits <NAME>')"
                    ),
                }
            }
            "serve" | "check" | "status" | "stop" | "restart" if command.is_none() => {
                command = Some(arg)
            }
            other if other.starts_with('-') => bail!("unknown option {other}"),
            other => bail!("unknown command {other}"),
        }
    }

    if foreground && background {
        bail!("--foreground and --background are mutually exclusive");
    }

    let command = match command.as_deref() {
        Some("check") => Command::Check,
        Some("status") => Command::Status,
        Some("stop") => Command::Stop,
        Some("restart") => Command::Restart,
        Some("token") => {
            let action = token_action.context("missing token subcommand")?;
            let subcmd = match action.as_str() {
                "list" => TokenSubcommand::List,
                "show" => TokenSubcommand::Show(token_name.unwrap()),
                "unban" => TokenSubcommand::Unban(token_name.unwrap()),
                "set-limits" => {
                    let name = token_name.unwrap();
                    if max_concurrency.is_none() && max_requests_per_month.is_none() {
                        bail!(
                            "at least one limit flag (--max-concurrency or --max-requests-per-month) must be specified"
                        );
                    }
                    TokenSubcommand::SetLimits {
                        name,
                        max_concurrency,
                        max_requests_per_month,
                    }
                }
                _ => unreachable!(),
            };
            Command::Token(subcmd, json_mode)
        }
        Some("serve") | None => Command::Serve { background },
        Some(other) => bail!("unknown command {other}"),
    };

    let config = config
        .or_else(|| std::env::var("TAVILY_PROXY_CONFIG").ok().map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from("config.toml"));

    Ok(Some(Cli { command, config }))
}

fn serve_foreground(config_path: &Path, config: &Config) -> anyhow::Result<()> {
    let listen = config.server.listen.clone();
    let core = Arc::new(ProxyCore::from_config(config)?);
    warn_deprecations(config);
    info!(
        tavily_keys = core.key_pool.total_keys(),
        available = core.key_pool.available_keys(),
        upstream_rpm = core.key_pool.rpm(),
        "key pool initialized"
    );
    log_filter_chain(&core);

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("failed to build tokio runtime")?;

    runtime.block_on(async move {
        core.auth.start_persistence_worker();

        // Bind before publishing the pid: a port clash must not leave a pid file
        // pointing at a process that never served.
        let listener = TcpListener::bind(&listen)
            .await
            .with_context(|| format!("failed to bind {listen}"))?;

        let pid = std::process::id();
        service::claim_pid(pid, config_path)?;
        info!(%listen, pid, "tavily-proxy listening");

        let admin_addr = config.server.resolve_admin_listen()?;
        let admin_listener = TcpListener::bind(admin_addr)
            .await
            .with_context(|| format!("failed to bind admin_listen {admin_addr}"))?;
        info!(admin_listen = %admin_addr, "tavily-proxy admin endpoint listening");

        let admin_app = tavily_server::admin_router(
            Arc::clone(&core),
            config_path.to_path_buf(),
            admin_addr,
            config.server.admin_key.clone(),
        );
        tokio::spawn(async move {
            let _ = axum::serve(admin_listener, admin_app).await;
        });

        let app = tavily_server::router(Arc::clone(&core));
        let result = axum::serve(listener, app)
            .with_graceful_shutdown(shutdown_signal())
            .await;

        core.auth.flush_quota_sync();
        service::revoke_pid_file_if_owned(pid);
        result.with_context(|| format!("server stopped with an error on {listen}"))
    })
}

/// Warn about deprecated fields the config still uses. Shared by `serve` and
/// `check`: one release of warnings before the fields are refused outright.
fn warn_deprecations(config: &Config) {
    for warning in config.deprecations() {
        warn!("{warning}");
    }
}

/// `check`: run exactly what `serve` runs before it binds — strict parse,
/// validation, filter-chain and key-pool construction — then report and stop.
///
/// No socket, no pid file, no request to Tavily. It exists because a config with
/// a typo in it now refuses to start, so "restart and hope" is no longer a safe
/// upgrade step: run this first (README「升级」).
fn check_config(path: &Path) -> anyhow::Result<()> {
    let built = Config::load(path)
        .and_then(|config| ProxyCore::from_config(&config).map(|core| (config, core)));
    let (config, core) = match built {
        Ok(pair) => pair,
        Err(err) => {
            // `Config::load` scrubs credential-shaped text out of parse errors,
            // so this line is safe to print and safe to leave in a journal.
            eprintln!("error: {err}");
            std::process::exit(1);
        }
    };

    let (rpm, rpm_source) = config.upstream_budget();
    println!("config: {}", path.display());
    println!("listen: {}", config.server.listen);
    println!("upstream rpm: {rpm}（{rpm_source}；0 = 不限速）");
    println!(
        "tavily keys: {} 把（当前可用 {}）",
        core.key_pool.total_keys(),
        core.key_pool.available_keys()
    );
    for key in config.flatten_keys() {
        let limit = match key.max_requests {
            Some(max) => format!("实例累计上限 {max}"),
            None => "实例累计上限 无".to_string(),
        };
        println!("  - {} {limit}", mask_key(&key.key));
    }
    println!("proxy keys: {} 个调用方", config.proxy_keys.len());
    for (index, caller) in config.proxy_keys.iter().enumerate() {
        let label = caller
            .name
            .clone()
            .unwrap_or_else(|| format!("unnamed#{}", index + 1));
        let month = match caller.max_requests_per_month {
            Some(max) => max.to_string(),
            None => "无".to_string(),
        };
        let rpm = match caller.rpm {
            Some(value) => value.to_string(),
            None => "无".to_string(),
        };
        let concurrency = match caller.max_concurrency {
            Some(value) => value.to_string(),
            None => "无".to_string(),
        };
        println!("  - {label}: 月度配额 {month}, rpm {rpm}, 并发 {concurrency}");
    }
    if core.filters.is_empty() {
        println!("filter: 未启用（无 enabled [[filter.rules]]）");
    } else {
        println!("filter: 规则 {:?}", core.filters.names());
    }
    for (label, rules) in &core.filter_routes() {
        println!("  - 审查路由 {label}: {rules}");
    }
    for warning in config.deprecations() {
        println!("弃用告警: {warning}");
    }
    println!("check: 通过（未监听、未联网）");
    Ok(())
}

/// Say plainly whether filtering is on: an absent `[filter]` section is easy to
/// mistake for "checks are running" when reading a config file.
fn log_filter_chain(core: &ProxyCore) {
    if core.filters.is_empty() {
        info!("content safety checks are disabled (no enabled [[filter.rules]])");
    } else {
        info!(
            rules = ?core.filters.names(),
            stages = ?core
                .filters
                .stages()
                .iter()
                .map(|stage| stage.as_str())
                .collect::<Vec<_>>(),
            capabilities = ?core
                .filters
                .capabilities()
                .iter()
                .map(|(name, support)| format!("{name}({})", support.describe()))
                .collect::<Vec<_>>(),
            block_threshold = core.filters.block_threshold(),
            input_block_threshold = core.filters.input_block_threshold(),
            output_block_threshold = core.filters.output_block_threshold(),
            output_block = ?core.filters.output_block(),
            scan_raw_content = core.filters.scan_raw_content(),
            "content safety chain initialized"
        );
    }
    // Per-token routes: which token judges with which rules.
    // `key_name` is a label (config name or position) — never the key itself.
    for (label, rules) in &core.filter_routes() {
        info!(key_name = %label, rules = %rules, "filter route configured");
    }
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut signal) => {
                signal.recv().await;
            }
            Err(err) => {
                tracing::warn!(%err, "failed to install SIGTERM handler");
                std::future::pending::<()>().await;
            }
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {}
        _ = terminate => {}
    }
}
