# Tavily Proxy

兼容 Tavily API 的搜索代理。启用安全审查后，代理会调用外部 API 检查搜索结果，移除风险条目或拒绝整次响应。可通过请求 ID 查询审查日志。

A Tavily-compatible search proxy. Enable screening to check results with an external API, remove flagged items or block the entire response. Trace screening decisions by request ID.

## 快速开始 · Quick start

安装 Rust 和 Cargo，在仓库根目录运行：

Install Rust and Cargo, then run from the repository root:

```sh
cp config.example.toml config.toml
chmod 600 config.toml
```

编辑 `config.toml`，填写 Tavily API Key，设置客户端 Token，然后启动：

Edit `config.toml` to set your Tavily API key and a client token, then start the proxy:

```sh
cargo run -p tavily-proxy -- check
cargo run -p tavily-proxy -- serve
```

默认地址 · Default URL: `http://127.0.0.1:3456`

配置示例 · [Configuration example](config.example.toml) · [下载 / Downloads](https://github.com/CNCSMonster/tavily-proxy/releases)
