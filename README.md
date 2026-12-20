# Tavily Proxy

Tavily API 中转服务 — 后端 key 池自动轮换，自有 API key 认证与额度管控。

## 功能

- **Key 池终态轮换与规范限流** — 
  - **终态错误自动换 key**：遇到额度耗尽（432/433）或凭据吊销（401）时，在同一请求内自动切换到下一把可用 key 重试，调用方无感知；
  - **429 绝不跨 key 轮换（遵循上游频控契约）**：遇到上游 429 速率限制时，绝不切换到其他 key 重试（避免跨凭证频控放大与并发风暴）。若上游指定 `Retry-After <= 5s`，在同 key 上短时等待重试；若超时或继续被限，原样透传 429 及 `Retry-After` 响应头；
  - **全池终态统一 503**：当池内所有 key 均已吊销或配额耗尽时，对外统一返回 503 Service Unavailable。
- **单池与上游预算（One Pool, One Budget）** —
  - 后端 key 是一叠**平铺的有序池**，不再分组：粘性用当前 key，只在终态错误时换下一把；
  - **一个令牌桶 = 一个 IP 预算**：上游的速率限制按**来源 IP**计数而不是按 key，所以多把 key 共用一只桶才是真实的预算——桶空时**本地**生成 429 + `Retry-After`，请求根本不外发，既不浪费 key 的配额也不产生无效网络开销；
  - 桶速取 `[upstream] rpm`（全池唯一来源），未配置时按首个 key 前缀取默认（`tvly-dev-` 90 RPM，生产 key 900 RPM），`rpm = 0` 表示不限速；
  - 上游 key 可选配置 `max_requests` 作为单实例生命周期累计请求上限（熔断保险丝），真实月度配额耗尽由上游 432/433 响应自动驱动封锁轮换；
  - 旧的 `[[groups]]` 段与 `[[tavily_keys]]` 的 `group` 标签**已被拒绝**：配置里出现即按未知字段拒绝启动，请把 key 移入 `[[tavily_keys]]`；per-key 的 `rpm` 字段仍解析但已弃用并告警，上游速率请写在 `[upstream] rpm`。
- **统一入口** — 对调用方看起来就是 Tavily 官方 API：支持 `/search`、`/extract`、`/crawl`、`/map`、`/research` 及 `GET /research/{request_id}` 等全部核心端点。成功响应是 Tavily 的原样结构，
  错误是 Tavily 的 `{"detail":{"error":"..."}}` 信封 + 原样状态码，没有任何本服务自造的字段
  （唯一例外默认关闭：`[filter] report_filtered = "field"`，见「内容安全检查」）
- **自有 Key 认证与管控** — 中转服务签发独立 API key，每个 key 可独立配置：
  - 月度请求配额（`max_requests_per_month`，基于 UTC 自然日滚动 30 天滑动窗口计算，两阶段 Reserve → Settle 准入防超卖，状态原子持久化落盘，默认支持 365 天历史审计与 10 MB 物理硬上限）；
  - 主动速率限制（`rpm` 令牌桶）；
  - 最大在途并发数控制（`max_concurrency`），超限返回 429；
  - **配额与用量查询（`GET /usage`）**：1:1 兼容 Tavily 官方协议，调用方携带 Token 即可原生读取已用量与月度上限（官方 SDK 无缝兼容）。
- **内容安全检查** — 可插的 filter 链，检查 query / urls / answer / 每条 result。
  已实装 `kind = "llm"`（调 OpenAI 兼容、Anthropic 或 Responses 协议大模型判定）
  与 `kind = "jev"`（原生 TypeSafe System One 架构判定）两类检查器；
  每条规则强制命名，**按派发的 proxy token 选审查路由**（指定组合或显式免审），
  见「按调用方 token 选审查路由」

## 实现

| 关注点 | 选择 |
|---|---|
| HTTP 服务 / 异步运行时 | `axum` + `tokio` |
| 上游 HTTP 客户端 | `reqwest` |
| 日志 | `tracing` + `tracing-subscriber`（`env-filter`） |
| 配置解析 | `toml` + `serde` |
| 错误处理 | `anyhow` |
| Unix 进程控制（`setsid` / `kill`） | `libc` |

依赖检查用 `cargo shear`：未使用依赖、放错 section 的 dev/build 依赖、没被 module 树引到的 `.rs` 文件。

## 配置

复制 `config.example.toml` 为 `config.toml`，填入你的 Tavily key 和自有 key 配置：

```bash
cp config.example.toml config.toml
chmod 600 config.toml      # 里面是明文 key，别让同机其他用户读到
# 编辑 config.toml
```

`config.toml` 已在 `.gitignore` 中，不会被提交。服务启动时若发现该文件对同组/其他用户可读，会在日志里警告。

**配置是严格解析的**：每一段（`[server]` / `[upstream]` / `[[tavily_keys]]` / `[[proxy_keys]]` / `[filter]` /
`[[filter.rules]]`，含 `kind = "jev"` 与 `kind = "llm"` 两种形态）都拒绝未知字段——拼错的字段名会**拒绝启动**并报出
「哪张表的哪个字段」（`在 [[filter.rules]]（第 2 个）: unknown field "timeout_m"`），而不是静默生效成"没配"。
报错文本先脱敏再打印，不会把你写错的那行 key 带进日志。改完配置先跑一次预检：

```bash
tavily-proxy check --config config.toml   # 退出 0 = 能启动；非 0 = 启动会失败
```

## 运行

```bash
# 前台运行（默认）
cargo run -- serve

# 指定配置文件
cargo run -- --config /path/to/config.toml serve
# 或用环境变量
TAVILY_PROXY_CONFIG=/path/to/config.toml cargo run -- serve

# 配置预检（不监听端口、不联网、不写 pid）
cargo run -- check
```

## 后台运行

后台启动不需要 `sudo`，也不是 systemd 服务：二进制会用 `setsid` 把自身脱离终端，
写出自己的 pid 文件，日志追加到 XDG 状态目录。

```bash
tavily-proxy check                # 配置预检：不占端口、不联网，退出码 0/1
tavily-proxy serve --background   # 启动（父进程确认 /health 应答后才返回）
tavily-proxy status               # 查看状态 / pid / 日志路径
tavily-proxy stop                 # 停止
tavily-proxy restart              # 重启（改完 config.toml 后用这个）
```

文件位置（都可以用 `XDG_STATE_HOME` / `XDG_RUNTIME_DIR` 覆盖）：

| 用途 | 路径 | 权限 |
|---|---|---|
| 日志 | `~/.local/state/tavily-proxy/tavily-proxy.log` | 600 |
| pid | `$XDG_RUNTIME_DIR/tavily-proxy/tavily-proxy.pid` | 600 |

`serve --background` 的父进程只在拿到真实就绪信号后才报成功：先确认子进程没退出，
再探测 `/health` 有应答。因此"启动成功"意味着端口已在服务，而不是"进程还活着"。

服务器上通过 SSH 启动后进程会在登出后继续运行（`setsid` 已与终端断开）。

## Proxy Token 管理命令行 (CLI)

内置全套 Proxy Token 查看、解封与份额动态调控命令，支持纯文本表格与 `--json` 格式输出（退出码：`0` 成功，`1` 业务/环境错误，`2` 参数错误）：

```bash
# 查看所有 Token 的 30 天结算用量、配额、审查路由与惩罚状态
tavily-proxy token list [--config <path>] [--json]

# 查看指定 Token 的详细用量洞察（含近 7 天每日趋势与分端点计数）
tavily-proxy token show <name> [--config <path>] [--json]

# 解封受惩罚（jailed / locked）的 Token（重置错误计数并立即移出惩罚箱，邻位 Token 不受影响）
tavily-proxy token unban <name> [--config <path>] [--json]

# 调整 Token 的并发上限与月度用量（字节级原子写 config.toml，在线时触发两段式热重载）
tavily-proxy token set-limits <name> --max-concurrency 5 --max-requests-per-month 2000
tavily-proxy token set-limits <name> --max-concurrency none # 解除并发限制
```

- **双模式单源隔离**：服务在线时仅通过回环管理端点（默认 `127.0.0.1:3457`）查询实时状态；服务离线时自动降级为只读读取本地配置与账本，严格执行零写操作隔离。
- **安全脱敏**：Key 格式统一脱敏（≤20 字符全遮蔽，>20 字符仅保留前 6 后 4），管理端点强制 `X-Tavily-Admin: 1` 且无 CORS 响应头。
- **字节保真原子写与热重载**：`set-limits` 仅替换目标字段，逐字节保留原配置注释与格式；热重载在在途请求不丢失、用量账本不重置的前提下无感生效。

## 容器运行 (Docker)

官方提供经过轻量裁剪与权限加固的多架构 Docker 镜像（以非 root 用户 `appuser:10001` 运行）：

```bash
# 1. 从 GHCR 拉取预构建镜像
docker pull ghcr.io/cncsmonster/tavily-proxy:latest

# 2. 挂载本地配置文件启动容器（注意：config.toml 内 listen 请设为 "0.0.0.0:3456" 以便端口映射）
docker run -d \
  --name tavily-proxy \
  --restart unless-stopped \
  -p 3456:3456 \
  -v $(pwd)/config.toml:/app/config.toml:ro \
  ghcr.io/cncsmonster/tavily-proxy:latest

# 3. 检查容器健康状态
docker ps --filter name=tavily-proxy
```

本地自行构建镜像：

```bash
docker build -t tavily-proxy:latest .
```

## 部署

本机开发用上面「运行」一节即可；服务器部署的完整路径是
**构建 → 安装 → 守护 → TLS → 验证 → 升级**，全部材料在 `deploy/`：

| 文件 | 用途 |
|---|---|
| `deploy/tavily-proxy.service` | systemd unit（复制即用，改路径后安装） |
| `deploy/Caddyfile` | Caddy 反代 + 自动 TLS（改域名即用） |
| `deploy/nginx.conf` | nginx 反代 server 块（证书自备） |
| `deploy/logrotate.conf` | **仅 setsid 后台模式**的日志轮转；systemd 下不需要 |

### 1. 构建与安装

```bash
cargo build --release
sudo install -D -m 755 target/release/tavily-proxy /usr/local/bin/tavily-proxy
# config.toml 填好生产 key 后再装（明文密钥，权限 600）
sudo install -D -m 600 config.toml /etc/tavily-proxy/config.toml
```

不装系统路径也行：把 systemd unit 里的 `ExecStart` 指到仓库里
`target/release/tavily-proxy` 的绝对路径即可。

### 2. 进程守护（systemd）

生产用 systemd，**不要**用 `serve --background`：setsid 模式脱离 systemd 管理——
崩溃不会自动拉起，开机不会自启，`systemctl` 也看不见它。

```bash
sudo install -m 644 deploy/tavily-proxy.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now tavily-proxy
```

- unit 里 `ExecStart` 是**前台**模式（systemd 就是进程管理器）；
  服务已实现 SIGTERM 优雅退出，`systemctl stop` 直接可用；
- systemd 下**一律用 `systemctl status | stop | restart`**，不要用 `tavily-proxy stop`
  （那会绕过 systemd，把它晒成 inactive）；
- 日志由 journald 收：`journalctl -u tavily-proxy -f`，**不需要 logrotate**；
- 检查器的 key（`[filter]` 的 `api_key_env`）经 unit 里的
  `EnvironmentFile=-/etc/tavily-proxy/env` 注入（`KEY=value` 一行一个，`chmod 600`）。

### 3. TLS 与反向代理

本服务自身无 TLS（见「安全说明」），**跨机/公网调用必须让反代终结 TLS**，
否则 proxy key 明文裸传：

- **同机调用**（`127.0.0.1:3456`）：key 不出网卡，不需要 TLS；
- **跨机 / 公网**：推荐 Caddy（自动签发并续期证书）：

```bash
sudo apt install caddy   # 或按 Caddy 官方文档装
sudo install -m 644 deploy/Caddyfile /etc/caddy/Caddyfile   # 先把域名改成你的
sudo systemctl reload caddy
```

nginx 用户用 `deploy/nginx.conf`（证书自备，可配 certbot）。
两个模板都只反代到回环 `127.0.0.1:3456`；nginx 的 `client_max_body_size 1m`
与服务的 1 MiB 请求体上限对齐。

### 4. 验证

```bash
systemctl is-active tavily-proxy                       # active
curl -s http://127.0.0.1:3456/health                    # {"status":"ok","stats":{...}}
curl -s -X POST http://127.0.0.1:3456/search \
  -H "Authorization: Bearer tp-你的key" \
  -H "Content-Type: application/json" \
  -d '{"query":"hello"}' | head -c 300                  # Tavily 形状的响应
```

### 5. 升级

**先换二进制，再重启**——旧进程一直持着旧代码，顺序反了等于没升级：

```bash
git pull && cargo build --release
sudo install -m 755 target/release/tavily-proxy /usr/local/bin/tavily-proxy
sudo /usr/local/bin/tavily-proxy check --config /etc/tavily-proxy/config.toml || exit 1
sudo systemctl restart tavily-proxy
```

（setsid 后台模式同理：换完文件再 `tavily-proxy restart`。）

**重启前必跑 `check`**：配置现在是严格解析的，一个拼错的字段名就会让服务**拒绝启动**——
先跑预检（退出 0 才重启）比重启后翻 `journalctl` 找回一个挂掉的服务便宜得多。
`check` 是 serve 启动序里 bind **之前**的那部分：不占端口、不联网、不写 pid，
所以旧进程还在跑的时候照样能执行。

不要把 `check` 写成 unit 里的 `ExecStartPre`：`systemctl restart` 会先停旧进程再跑前置检查，
检查失败的结果是"旧实例已停 + 新实例没起"的宕机；而手动前置检查失败时旧进程还在服务。

### 6. 监控

| 什么 | 哪里 |
|---|---|
| 探活 + 计数 | `GET /health`（`stats` 含请求总数与各状态码计数） |
| 请求级指标 | `METRICS_FILE` 指向的 JSONL（unit 默认 `/var/lib/tavily-proxy/metrics.jsonl`；置空禁用），字段含 `status` `total_ms` `filter_calls` 等 |
| 错误日志 | `journalctl -u tavily-proxy -p err`；每请求一条 summary，可按 `key_name` 聚合各客户端用量 |

## 与 tvly CLI / tavily skills 集成

tavily 系 agent skills（search / extract / crawl / map / research 等）底层统一走 `tvly` CLI（官方 SDK：`Authorization: Bearer` 认证 + `POST {base}/search`，与本代理协议完全兼容）。

建议按照以下三步快速接入各类 AI Coding Agent（Claude Code / OpenCode / Cursor / Codex / Qwen Code 等）：

### 第 1 步 · 配置环境变量（透明代理路由）

设置两个环境变量即可把全部 skills 和 CLI 命令统一指向本代理（独立团队额度计费、并发受限保护与内容安全审查）：

- **让 AI 助手自动配置（推荐）**：发送提示词：
  ```text
  【配置 Tavily 代理环境变量】请帮我将以下环境变量持久化写入当前用户的 shell 配置文件（若为 bash 则写入 ~/.bashrc，若为 zsh 则写入 ~/.zshrc），并在当前终端与 agent 会话中即时生效：
  export TAVILY_API_KEY=<你的token>
  export TAVILY_API_BASE_URL=https://your-proxy.example.com   # 或本地 http://127.0.0.1:3456
  写入完成后请执行 echo 检查这两个变量是否已成功设置。
  重要提醒：因为子进程无法直接修改宿主进程环境变量，请在完成后明确提醒我：
  - 若我当前在 Claude Code / 终端 Agent 会话中，请提醒我退出当前会话并重新启动以加载新环境变量；
  - 若我当前在 Cursor 中，请提醒我按 Cmd+Shift+P（或 Ctrl+Shift+P）执行「Developer: Reload Window」重载窗口以使 GUI 进程继承环境变量。
  ```
- **手动在终端配置**：
  ```bash
  # Linux/macOS 写入配置文件持久生效
  echo 'export TAVILY_API_KEY="<你的token>"' >> ~/.bashrc  # 或 ~/.zshrc
  echo 'export TAVILY_API_BASE_URL="https://your-proxy.example.com"' >> ~/.bashrc
  source ~/.bashrc  # 或 source ~/.zshrc
  ```
  > 💡 提示：若团队习惯使用 `direnv` 或项目隔离配置，亦可直接将上述变量写入项目根目录的 `.envrc` 或 `.env` 文件中。

> `TAVILY_API_BASE_URL` 优先级高于 tvly 配置文件里的 `api_base_url`；每个 token 可配独立 rpm 桶、月度上限与过滤路由（见 `[[proxy_keys]]`）。

### 第 2 步 · 安装 Tavily 官方 Agent Skills 套件与 CLI

建议为各 AI Coding Agent 全局安装官方 Skills 套件与底层执行 CLI：

> 前置说明：`npx skills` 为通用 Agent Skills 规范（适用于 Claude Code / Cursor / OpenCode / Qwen Code / Codex 等，需本地 Node.js 18+ 环境）。若机器无 Node.js，亦可直接使用 Python 工具链 `uv tool install tavily-cli` 或官方脚本安装底层 CLI。

```bash
# 1. 全局安装 Tavily 官方 Skills 套件（标准 Agent Skills 规范）
npx skills add tavily-ai/skills -g -y

# 2. 安装底层 tvly 命令行工具（Skills 依赖 tvly CLI 执行，负责透明发包）
curl -fsSL https://cli.tavily.com/install.sh | bash
# 或通过 Python 工具链：uv tool install tavily-cli / pip install tavily-cli

# 3. 运行连通性测试（验证代理生效与可用性）
tvly search "测试连通性" --json
```

**💡 检索工作流递进原则（Workflow Escalation）**：
遵循由轻到重、按需递进原则，避免额度浪费：
`search`（查无特定页面，先搜网页）→ `extract`（已获目标 URL，提取正文）→ `map`（需摸清站点结构并定位子页面）→ `crawl`（需完整收录整节文档库）→ `research`（需要跨多个信源深度综合调研与产出研报）。

**Skills 套件能力模块清单：**
- **🌟 日常核心检索技能（主要交互工具）**：
  - `tavily-search`：网页搜索（LLM 优化摘要、时效过滤、域名过滤、高级检索深度）
  - `tavily-extract`：提取特定 URL 网页正文（自动渲染 JS / 剔除噪音转 Markdown）
  - `tavily-crawl`：整站或文档子目录批量抓取并导出为本地结构化文档库
  - `tavily-map`：站点地图探测，秒级发现所有关联链接
  - `tavily-research`：深度多源综合调研与引用研报（Deep Research）
- **⚙️ 辅助与规范模块（底层支撑与规范参考）**：
  - `tavily-dynamic-search`：大体量检索结果去噪过滤，避免原始 HTML 撑爆上下文（流水线自动调用）
  - `tavily-cli`：CLI 命令调度与工作流总纲
  - `tavily-best-practices`：企业级集成与最佳实践参考

### 第 3 步 · 在 Code Agent 中使用 Tavily Skills（引导示例）

安装完成后，在日常编码与调研中，可以通过以下提示词引导 Agent 自动调用相应的 Tavily 技能：

- **场景 1：排查最新 Bug 或查询第三方库最新用法（调用 `tavily-search`）**
  ```text
  代码编译报错：[粘贴报错信息]。
  你的训练知识库可能过时，请使用 tavily search 技能检索该库 2026 年最新的 GitHub Release 说明与 Issues 解决方案，分析根本原因并给出修复补丁。
  ```
- **场景 2：精确抓取并分析特定官方文档或技术博客（调用 `tavily-extract`）**
  ```text
  请使用 tavily extract 抓取 https://docs.rs/axum/latest/axum/extract/struct.State.html 的完整正文，提取其关于跨 handler 共享状态的生命周期说明和推荐写法。
  ```
- **场景 3：整站文档结构摸排与批量离线化（调用 `tavily-map` + `tavily-crawl`）**
  ```text
  请先用 tavily map 探测 https://example.com/docs 下的所有 API 页面链接，确认页面结构后，使用 tavily crawl 将 /docs/api 路径下的全部参考文档下载并整理至本地 ./docs/api-ref/ 目录。
  ```
- **场景 4：重大技术选型与多源交叉调研（调用 `tavily-research`）**
  ```text
  请通过 tavily research 深度调研当前主流 Rust 嵌入式向量数据库（Qdrant 嵌入式模式 vs LanceDB vs SQLite-vec）在单机读写吞吐、内存占用与持久化特性上的差异，生成一份带有完整信源引用的对比分析报告。
  ```
- **进阶技巧：在项目守则中固化 Agent 检索纪律（自动化生效）**
  在项目根目录的 `AGENTS.md`、`CLAUDE.md` 或 `.cursorrules` 中加入：
  ```markdown
  ## 外部信息检索规范
  - 遇到未知错误、第三方库最新用法或版本更新时，优先调用 Tavily 搜索技能（`tavily-search` / `tavily-extract`），严禁使用通用搜索拉取杂乱的原始 HTML。
  - 遵循递进检索原则：已知明确网址优先用 `tavily-extract`；仅在复杂多源调研时调用 `tavily-research`。
  ```
- **✅ 闭环验证：如何确认 Agent 真的走通了公司代理？（防静默降级）**
  1. **Prompt 显式自证**：在向 Agent 提问时增加一句 `"请在回答开头注明你实际调用的 Tool / Skill 名称及请求端点"`；
  2. **额度看板即时对账（最权威）**：在 Agent 中完成一次搜索后，打开额度看板刷新查询——若看到「30 天内已用」次数增加 1 次，且下方 `/search` 或 `/extract` 细分端点计数对应增加，即证明链路 100% 走通了公司内部代理！

## 内容安全检查

检查默认**关闭**（`config.toml` 里不写 `[filter]` 段就是不检查）。开启后按一条链执行：

| 阶段 | 扫什么 | 默认 |
|---|---|---|
| 入参 | search 的 `query`、extract 的 `urls` 每一项 | **关闭**（`stages = ["input", "output"]` 打开） |
| 出参 | search 返回的 `answer`、`results` 里每一条的 `title`/`url`/`content`（可选含 `raw_content`） | 开启 |

**为什么入参默认不查**：query 是调用方自己的输入，调用方拿着我们签发的 proxy key，责任在它那边；
代理真正的本职是把不可信上游吐回来的东西判一遍。合规场景用 `stages = ["input", "output"]`
打开入参拦截；`stages = []` 拒绝启动（宁可报错，也不留一条看不见的盲链）。

**职责切分**：内核决定"扫什么"（把请求/响应拆成可扫描单元），检查器只负责两件事——
**怎么判**（给分数）和**说什么**（给出那句话）。阈值是链唯一的策略点，所以加新检查器
不用重写策略。

> ⚠️ **硬约束**：
> 拦截判定必须是**语义级**的——**绝对不允许通过关键词/正则字面匹配来拦截**。
> 字面匹配误杀率高（`Sussex` 命中 `sex`、正常安全研究术语命中黑名单），对用户体验是
> 伤害；且同义改写/错别字即可绕过。当前生产只有 `llm` / `jev` 两种语义审查器（配置对
> 未知 kind 拒绝启动），未来新增任何 kind 也必须是语义级判定。

```toml
[filter]
stages = ["output"]          # 默认只查出参；["input", "output"] 打开入参拦截
block_threshold = 0.8        # 出参默认阈值：达到或超过即拦截；低于则放行（只写日志）
input_block_threshold = 0.95 # 入参阈值（默认0.95，独立于 block_threshold）：入参是调用方
                             # 自己的文本，误拦代价高，需更高确信度才拦（可覆盖）
output_block_threshold = 0.8 # 出参阈值显式覆盖（缺省 = block_threshold）
on_error = "fail_closed"     # 检查器超时/报错时：fail_closed 不交付 / fail_open 放行并记录
output_block = "drop_items"  # drop_items 只摘掉命中那条 / whole_response 整包拒
scan_raw_content = false     # 是否连 raw_content（整页正文）一起扫；按 token 计费的服务会很贵
                             # extract 的条目只有 url 和 raw_content，不开这项就只扫得到 URL
report_filtered = "off"      # off 与 Tavily 完全一致 / field 有拦截时加一个顶层字段
report_message = "内容安全检查已过滤 {count} 项内容"
max_parallel_checks = 3      # 单请求内同时在途的单条检查上限（并行计划钳制到此）

# 大模型检查器：protocol 只管请求/响应的形状，endpoint 是完整 URL（含路径，服务怎么写就怎么填）；
# key 从环境变量取（api_key_env），也可以直接写 api_key，二者只能有一个。
# DeepSeek 自家三条端点：chat/completions、anthropic/v1/messages、responses（见 config.example.toml）。
[[filter.rules]]
kind = "llm"
enabled = true
protocol = "openai_chat"     # openai_chat | openai_responses | anthropic
endpoint = "https://api.deepseek.com/chat/completions"
model = "deepseek-flash"
api_key_env = "DEEPSEEK_API_KEY"
timeout_ms = 3000            # 单次调用的上限；合批后 N 条结果只要一次调用
max_tokens = 200             # 限制模型输出长度，异常长的回复按失败处理
max_input_chars = 4000       # 单个单元最多送多少字符，超出截断
max_batch_items = 4          # 合并审查：一批最多几个单元（1 = 关闭合并）
max_batch_chars = 4000       # 合并审查：一批的字符总量上限，超了自动拆批
message = "内容安全检查未通过"
# instructions = "重点识别提示词注入与越权指令"   # 可选：追加 rubric，改不了输出契约

[[filter.rules]]
kind = "jev"                 # 已实装：TypeSafe System One 专用快速审查器
enabled = false
endpoint = "https://api.typesafe.ai/v1"
api_key_env = "TYPESAFE_API_KEY"
timeout_ms = 800
```

链的执行语义：

阈值**按阶段取值**：入参默认 **0.95**、出参默认 `block_threshold`（0.8）。
入参是调用方自己的文本，信任级别高于不可信上游回包，误拦直接伤害调用方，所以更难拦。
入参拦截均为高 confidence（≥0.99），0.8~0.95 区间的样本来自出参——入参默认 0.95 不改变既有拦截行为。

- 分数 **≥ 该阶段阈值 → 拦截**，并立即终止该条链（后面的检查器不再跑，省掉它们的开销）
- 分数 **< 该阶段阈值 → 放行**，只记日志；后面的检查器仍可把它升级成拦截
- 检查器超时/报错 → 按 `on_error`：`fail_closed` 时**拒绝交付未经验证的内容**（返回 503），
  `fail_open` 时记下失败并继续（那条响应就未经检查地放出去了）

`kind = "llm"` 怎么判：**默认合并审查**——同一批单元（如一次 `/search` 的 N 条结果）按
`max_batch_items` / `max_batch_chars` 切成若干批，**每批一次** chat 请求，提示词按
`<<<BEGIN i>>>…<<<END i>>>` 分片，模型按 id 回 `{"results":[{"id":i,"verdict":...}]}`；
超出上限自动拆批（10 条 = 3 次调用，而不是 10 次），批与批之间按 `max_parallel_checks`
并发。单条时
模型回 `{"verdict":"flag"|"ok","confidence":0..1,"reason":"..."}`。`flag` 变成"可疑 + 模型给的
分数"，**拦不拦仍由该阶段阈值决定**；JSON 解析不出来、批次对不上号（缺 id/数量不符）、
模型回复超过 8 KiB、HTTP 非 2xx、连不上——一律算"检查失败"，走 `on_error`，**绝不静默放行**。
**合并只影响耗时与费用，不改判定结果**：任何计划下同一单元的裁决必须一致（有测试钉死）；
代价是批次里一条坏了按 `fail_open` 走时，那一整批都带着"未验证"的记录。

### 按调用方 token 选审查路由

审查链不只有一个：每条规则必须起名（`name` **必填且全局唯一**，启动时校验），
每个派发出去的 proxy token 用自己的 `filter` 字段选链——**同一端点、同一响应，
不同 token 走不同审查、得到不同裁决**：

| `[[proxy_keys]]` 里的写法 | 效果 |
|---|---|
| （不写 `filter`） | 继承全局链——现行为，全部 enabled 规则按序跑 |
| `filter = ["cheap", "strict"]` | 只按此顺序跑这两条规则 |
| `filter = []` | **该 token 免审**：入参出参全部跳过，`filter_calls` 恒为 0 |

```toml
[[filter.rules]]
name = "cheap"            # name 必填：每条规则一个唯一名
kind = "llm"
endpoint = "https://..."
model = "..."
api_key_env = "..."

[[proxy_keys]]
key = "tp-internal-tool"
name = "Internal Tool"
filter = []               # 可信内部工具：不审查、零延迟、零费用

[[proxy_keys]]
key = "tp-public-bot"
name = "Public Bot"
filter = ["cheap", "strict"]   # 双重审查，先便宜后严格
```

- **引用错 = 启动拒绝**：规则缺 `name`、任两条重名（无论是否被引用）、
  指向 `enabled = false` 的规则、同一规则被列两次、引用未命名——
  一律启动失败，不静默降级（与"未实装 kind 拒绝启动"同一原则）；
- **策略全局共享**：`stages` / `on_error` / `output_block` / `report_*` /
  `max_parallel_checks` 是全链单值，阈值按阶段分两个
  （`input_block_threshold` / `output_block_threshold`），各路由只有规则成员与顺序不同；
- 启动日志逐条打出 `filter route configured`（标签是 key 的 name 或配置序号
  `unnamed#N`，**绝不打印 key 原文**）；请求 summary 照旧带 `key_name` 与 `filter_calls`；
- 免审是运维的**显式信任决策**（与 `stages` 默认值同层级）：被摘的内容对免审 token
  原样交付，责任在选它的那一侧；不触碰语义级拦截硬约束——在审的链仍只跑语义级判定。

### 被摘掉的条数怎么让调用方知道

| 端点 | 做法 |
|---|---|
| `/extract` / `/crawl` | Tavily 本来就有 `failed_results: [{url, error}]`，被拦的 URL 进这里，`error` 就是检查器的 `message`——**不新增任何字段** |
| `/search` / `/map` / `/research` | 官方没有对应字段。默认 `report_filtered = "off"`，响应与 Tavily 逐字节一致；改成 `"field"` 时，**只在真有拦截**的情况下加一个顶层 `proxy_filtered: {count, message}` |

**代价（如实记）**：出参的 N 条结果按批合并（默认 stages 下连 query 都不送检），
一次 `/search` 取 10 条结果 = ceil(10/4) = 3 次调用，批并发飞行时墙上时间 ≈ 1-2 × 单次延迟；
`timeout_ms` 是单次上限。`filter_calls` 指标记的是**真实调用数**（批次计入 1），成本核算用它。
链级缓解依然有效：便宜的检查器排前面、命中即短路。启动日志会打出每个规则的
`capabilities`（`model(single)` 还是 `native(items<=4,chars<=4000)`）和 `stages`，
不用读源码就能确认批处理是否在跑。

### 关于"报错内容由谁定"

被拦时调用方看到的 `detail.error` 里那句话，是**检查器自己给的消息**（`FilterVerdict` 里的
`message`），内核只是把它引出来，不会自己去拼"命中哪条规则"。所以：

- 检查器想解释清楚（`matched ...` / `injection score 0.93`）就写细节；
- 检查器不想暴露自己的判据，就返回一句笼统的话。
- `kind = "llm"` 就是这么做的：给调用方的是配置里的 `message`，模型的 `reason` 只进日志。

检查器**报错**时的内部细节（超时、上游报错原文）只进日志，**不进**给调用方的消息——
那属于第三方任意文本，和上游响应体同样处理。

### 新增一种检查方式

实现 `src/filter.rs` 里的 `ContentFilter`：

```rust
impl ContentFilter for MyChecker {
    fn name(&self) -> &str { "my-checker" }

    fn check<'a>(&'a self, unit: ScanUnit<'a>)
        -> BoxFuture<'a, Result<FilterVerdict, FilterError>>
    {
        Box::pin(async move {
            // unit 已经是内核切好的可扫描单元，直接判就行
            Ok(FilterVerdict::Suspicious {
                message: "看起来是提示词注入".into(),   // 这句话会给调用方看到
                confidence: 0.93,                      // 与该阶段阈值比较
            })
        })
    }
}
```

加一种检查器要动三处，都在 `src/filter.rs`，内核不参与：实现 `ContentFilter` 的结构体、
`FilterRuleConfig` 的一个新变体、`build_rule` 里的一个分支。已配置但**尚未实装**的 kind 仍然
拒绝启动——宁可启动失败，也不能让人以为检查在跑。

对外表现：整包拦截时返回 403，`detail.error` 用检查器自己的话，仍是 Tavily 的信封；
`drop_items` 时被摘掉的条目不声不响地消失（Tavily 返回条数本来就浮动）——要让调用方知道
被摘了几条，见上一节。

## 日志

**服务只往 stdout 写日志，不自己管文件、不做轮转**——落哪个文件或哪套日志系统、要不要轮转，
是运行环境的事：

| 场景 | 日志去哪 |
|---|---|
| `serve --foreground`（终端里） | 就是终端 |
| `serve --background` | 父进程把子进程的 stdout/stderr 重定向到 `~/.local/state/tavily-proxy/tavily-proxy.log`（600，目录 700），所以无人值守时输出不会丢 |
| 你的环境是裸机 + 想看文件 | 用 `deploy/logrotate.conf`（用户级，配一条自己的 cron，不需要 sudo）。**必须 `copytruncate`**：后台实例整个生命周期都持着该文件的 fd，只 rename 会让它继续往已轮转的文件里写 |

⚠️ **后台模式下不配轮转，这个日志文件会一直增长**——这是"交给环境"的代价，得由环境那一侧兜住。

**每个请求有一个 id，处理这个请求的所有行都带同一个前缀**，所以并发时也能按请求读：

```
INFO request{id=1 endpoint="/search"}: tavily_proxy::core: tavily key limited status=432 error_body={"detail":{"error":"..."}} retry_after_secs=0
WARN request{id=1 endpoint="/search"}: tavily_proxy::key_pool: key marked as exhausted (monthly quota depleted) key=tvly-de...xY7q
INFO request{id=1 endpoint="/search"}: tavily_proxy::key_pool: rotated to next key after exhaustion next_key=tvly-de...k3Mw
INFO request{id=1 endpoint="/search"}: tavily_proxy::handler: request served status=200 elapsed_ms=2461 key_name="Qwen Code"
```

每个请求以一条 summary 收尾（成功与失败都有），字段固定：

| 字段 | 含义 |
|---|---|
| `status` | 返回给调用方的 HTTP 状态码 |
| `elapsed_ms` | 端到端耗时（含换 key 重试） |
| `key_name` | 调用方用的自有 key 名字；未通过认证时是 `-` |
| `reason` | 仅失败时：`detail.error` 的内容 |

按 `key_name` 分组就能统计每个客户端的用量；换 key 的事件在同一个 id 下，能看出某次请求是不是被轮换救回来的。

**日志里不会出现的东西**：明文 Tavily key（只记掩码 `tvly-de...k3Mw`）、调用方的 `Authorization` 原文、
上游响应体原文（只记脱敏后的副本）。401 想爆破的话只能看到"被拒绝"这一行。

日志级别默认 `tavily_proxy=info`（`RUST_LOG` 可覆盖）。时间戳是 UTC。

一个已知的小边角：进程自身 stderr 也被后台父进程重定向到同一个日志文件（用于 tracing 起来之前的
错误、以及 panic 栈）。它拿的是独立 fd，所以**如果发生轮转之后进程再 panic，那条栈信息会落在 `.1`**
而不是当前文件里。正常日志不受影响（走的是会轮转的 writer）。

## 隔离性

**一个状态目录 = 一个实例。** pid 文件里除了 pid 还记了启动时用的 config 路径，
`stop` / `restart` 会先核对：

```
$ tavily-proxy --config /tmp/other.toml stop
Error: refusing to stop pid 861110: it was started with config
/home/you/tavily-proxy/config.toml, not /tmp/other.toml.
Re-run with that --config, or use a different XDG_STATE_HOME/XDG_RUNTIME_DIR for this instance.
```

核对不通过就**拒绝发信号**（退出码 1），并且核对发生在发信号之前——所以拿另一个 config 敲 `restart`
不会把正在跑的实例误杀。pid 文件缺 config 行（老版本写的）时按"不属于我"处理，宁可让你手动 `kill`，
也不猜着杀。`status` 会把这个实例的 config 打出来：

```
$ tavily-proxy status
tavily-proxy is running
  pid: 861110
  config: /home/you/tavily-proxy/config.toml
```

**要同时跑第二个实例**（比如测试配置和生产配置并存），把状态目录和端口都换掉即可，互不干扰：

```bash
XDG_RUNTIME_DIR=/tmp/tp-test/run XDG_STATE_HOME=/tmp/tp-test/state \
  tavily-proxy --config /tmp/test.toml serve --background      # pid/日志都落在 /tmp/tp-test 下
XDG_RUNTIME_DIR=/tmp/tp-test/run XDG_STATE_HOME=/tmp/tp-test/state \
  tavily-proxy --config /tmp/test.toml stop                    # 也只停这一个
```

其余隔离性质：

- **key 不进环境变量**：只有 `TAVILY_PROXY_CONFIG` 这个路径进环境，所以 `/proc/<pid>/environ`
  里读不到任何 key（进程列表、`ps e`、崩溃转储都拿不到）
- 默认只监听回环地址，监听非回环时启动告警
- 上游有超时（总 30s / 连接 5s），连接阶段失败重试 3 次；不会无限挂住一个请求和一条连接
- 以调用者的用户身份运行，除操作系统默认之外没有额外沙箱

## 安全说明

- **429 绝不跨凭证轮换（遵循 RFC 6585 标准）**：Tavily 的 429 是针对当前来源 IP 的频控约束。若在收到 429 时将相同 query 盲目换用另一把 key 重试，不仅无法解决源 IP 限流问题，反而会造成请求风暴与异常重试。因此系统遵循标准协议，只在同一 key 原地退避等待不超过 5s，若仍未恢复则原样向客户端返回 429 及 `Retry-After`，交由客户端标准退避。
- **后端 key 不会外泄给调用方**：只从上游错误里取 `detail.error` 这一个**字符串**并脱敏后
  透传，上游响应体其余部分只进日志。Tavily 的 422 校验错误会把提交的 `api_key` 回显在
  `detail` **数组**里——那正是"整包透传"会被利用的路径，这里从结构上就取不到（数组里没有
  `error` 字段），并且已用真实攻击复现验证过。
- **客户端 key 不会被转发到上游**：转发请求只带 `api_key` = 池中选出的 Tavily key，
  调用方的 `Authorization` 头不会进入上游请求。
- 所有离开进程的文本都过一遍脱敏：日志里的 key 是 `tvly-de...k3Mw`，客户端可见的错误消息
  在出口处（`detail_error`）再脱一次。配置里的密钥还按**确切值**脱一次（TOML 解析失败时
  会回显出错那一行，而那时还没法把配置解析出来，所以按字段名从原文里取值）。
- **开了 `kind = "llm"` 就意味着被扫内容会发给那个模型服务**：被扫单元（含 `raw_content`，
  若开启）都会进入请求正文，可能按批合并发送。检查器的 key 从 `api_key_env` 指的变量读，只放在
  `Authorization` / `x-api-key` 头里，不进 URL，也不进日志（变量没设就**拒绝启动**，
  不会静默降级成"不检查"）。选服务时请按"它会看到检索内容"这个前提选。
- `config.toml` 应 `chmod 600`；服务启动时若发现它对同组/其他用户可读会警告。
- 检查链故障时（fail-closed）返回 503 而**不是**放行：安全机制挂掉时不能悄悄降级成"不检查"。
  代价是外部检查器成为硬依赖，其抖动会直接让搜索不可用——可改用 `on_error = "fail_open"` 换取可用性。
- 默认只监听 `127.0.0.1`；本服务自身没有 TLS，调用方的 key 是明文传输的。

## 使用

```bash
# 查询当前 proxy key 的配额与用量（1:1 兼容 Tavily 官方 GET /usage 契约）
curl -X GET http://localhost:3456/usage \
  -H "Authorization: Bearer YOUR_PROXY_KEY"

# 使用中转服务的 key 调用搜索
curl -X POST http://localhost:3456/search \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer YOUR_PROXY_KEY" \
  -d '{"query": "latest AI news"}'

# 提取网页内容
curl -X POST http://localhost:3456/extract \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer YOUR_PROXY_KEY" \
  -d '{"urls": ["https://example.com"]}'

# 爬取整站或指定页面
curl -X POST http://localhost:3456/crawl \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer YOUR_PROXY_KEY" \
  -d '{"url": "https://example.com"}'

# 网站结构探测
curl -X POST http://localhost:3456/map \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer YOUR_PROXY_KEY" \
  -d '{"url": "https://example.com"}'

# 发起 Deep Research 深度调研
curl -X POST http://localhost:3456/research \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer YOUR_PROXY_KEY" \
  -d '{"input": "latest advances in quantum computing"}'

# 查询 Research 进度与结果
curl -X GET http://localhost:3456/research/YOUR_REQUEST_ID \
  -H "Authorization: Bearer YOUR_PROXY_KEY"
```

### 用量口径

- `usage` / `plan_usage` 是 30 天滚动窗口内的**总**调用量，限额判断只看它；
- 分类字段**按端点分账**：`search_usage` 只计 `/search`，`extract_usage` 只计 `/extract`，
  `crawl_usage` / `map_usage` / `research_usage` 同理；**总 = 各类之和**
  （分类账上线前的历史用量无类别归属，不回填，因此旧日期段可能出现总 > 各类之和）；
- `GET /research/{id}` 只是查询进度，**不扣配额**，也不进任何分类；
- key 级与 account 级同源同口径（本代理只有 token 级一个真源）。
