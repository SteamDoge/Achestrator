# Achestrator

**让本地 AI Agent 按你的规则使用你自己的算力。**

[English](README.md) · 简体中文 · [Apache-2.0](LICENSE)

Achestrator 把本地 Agent 任务中的计算步骤交给你自己的机器执行，等待完成，校验并取回结果，再让 Agent 继续原来的工作。哪些数据可以发给哪台机器由你在本地决定；未命中预设的步骤在任何上传之前停下。

> 早期开发阶段，尚无安装包，只在 Windows 11 x64 上实测。Linux、macOS、跨网和双物理机尚未验证。

## 功能

- **私人工作区**：一台常开机器作为协调器，其他设备凭一次性邀请加入并经批准。全部流量为 TLS 1.3 双向证书认证，默认只监听本机。
- **调度与恢复**：自动、指定节点或节点组；租约续约、失联重试、取消、协调器重启恢复、吊销即时生效；结果按 SHA-256 校验。
- **本地 Agent 接入**：`ache-d mcp` 是本地 stdio MCP 服务，提供 `compute_list`、`compute_plan`、`compute_submit`、`compute_status`、`compute_wait`、`compute_fetch`、`compute_cancel`。只有命中所有者策略中预设的步骤才会上传；结果写入本地目录并附清单。
- **第三方程序**：每个程序使用独立、可吊销的应用身份，只能管理自己的作业。

当前唯一内置任务模板是 `file.sha256.v1`，用于验证调度链路，不是计算密集型负载。

![管理端提交到协调器，计算节点主动领取任务，协调器记录状态并保管工件](docs/images/topology.svg)

## 从源码构建

需要 Rust stable 和 C 编译器（ring 与内置 SQLite 需要）。Windows 没有 MSVC 时可使用 `x86_64-pc-windows-gnu` 工具链加 MSYS2 ucrt64 gcc。

```sh
cargo build --release --locked -p ache-d      # target/release/ache-d
```

## 快速开始

```sh
ache-d init --name 家庭 --device 台式机 --listen 0.0.0.0:7443
ache-d serve                                  # 保持运行：协调器 + 本机计算节点
ache-d invite --roles manage,compute          # 把 ache1:... 交给另一台设备
# 另一台设备：ache-d join 'ache1:...' --name 笔记本；本机：ache-d approve 笔记本
ache-d submit a.bin b.bin --wait --out results/
```

所有命令支持 `--home <目录>` 与 `--json`，`ache-d --help` 列出全部子命令。

## 给本地 Agent 使用

```sh
ache-d app my-agent --out ./agent-app         # 签发独立应用身份
claude mcp add achestrator -- ache-d mcp --app ./agent-app --policy ./policy.json
```

策略文件由你维护，放在 Agent 无法写入的位置。格式见 [contracts/mcp/policy.v1.schema.json](contracts/mcp/policy.v1.schema.json)，示例见 [contracts/mcp/examples/policy.json](contracts/mcp/examples/policy.json)，工具定义见 [contracts/mcp/tools.v1.json](contracts/mcp/tools.v1.json)。

## 检查

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
python tests/contracts/check_jobs.py
python tests/contracts/check_mcp.py
```

## 许可

[Apache License 2.0](LICENSE)
