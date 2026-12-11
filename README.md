# badtest

badtest 是面向发布前验收的审计工具。它检查文档声明、入口可用性、跨平台陷阱和失败恢复，并将静态与运行证据汇入同一报告。

## 安装

macOS / Linux 使用 POSIX shell 和 Node.js。

```sh
./install.sh
```

Windows 在 PowerShell 中运行。

```powershell
.\install.ps1
```

默认安装到 Antigravity 全局插件目录 `~/.gemini/config/plugins/badtest`。用 `--dir` 或 `-TargetDir` 指定目标，`--symlink` 或 `-Symlink` 建立开发链接，`--force` 或 `-Force` 替换已有安装。

如需同时安装到 **Codex 全局 Skill 目录**（`~/.codex/skills/badtest`）：

```sh
mkdir -p ~/.codex/skills && rm -rf ~/.codex/skills/badtest && cp -R skills/badtest ~/.codex/skills/badtest
```

Windows PowerShell：

```powershell
New-Item -ItemType Directory -Force -Path "$env:USERPROFILE\.codex\skills" | Out-Null
Copy-Item -Recurse -Force .\skills\badtest "$env:USERPROFILE\.codex\skills\badtest"
```

在 Antigravity 中加载安装后的插件（内含轻量 `rules/AGENTS.md` 自动路由规则：只要提及「检查 bug」「找 bug」「检查功能」「验证功能」「防呆」「跨平台兼容」「发布前测试」等类似意图即可自动触发，按范围匹配 `quick` / `standard` / `nuclear`；禁用插件即一并关闭）。在 Claude Code 中，可从本地 checkout 使用其插件 manifest，例如以 `claude --plugin-dir .` 启动。然后提示：

> 检查一下当前项目的 bug 和功能完整性，或用 badtest 的 nuclear 模式做发布前暴力测试。

## 运行 CLI

从仓库根目录运行。

```sh
node skills/badtest/scripts/badtest.mjs all . --mode standard --format summary
```

| 命令 | 用途 |
| --- | --- |
| `recon` | 识别工程类型和入口 |
| `preflight` | 预检配置与运行环境 |
| `claims` | 核查文档声明与引用 |
| `scan` | 发现静态缺陷 |
| `fuzz` | 验证有界输入与错误路径 |
| `fuzz-http` | 检查本机回环 HTTP 服务，可指定 `--url` 和 `--routes` |
| `config-torture` | 验证损坏配置恢复、只读配置与并发保存 |
| `lifecycle` | 重复运行启动命令并记录每轮结果，默认 5 轮 |
| `sandbox` | 在隔离环境运行入口 |
| `mutate` | 在临时副本中抽查测试能否捕获代码变异 |
| `report` | 汇总发现与发布判定 |
| `all` | 运行组合流程 |

- 模式通过 `--mode quick|standard|nuclear` 选择。quick 用于快速检查，standard 覆盖常规发布，nuclear 扩展平台与恢复验证。
- `--os macos,windows,linux` 设置平台范围，`--out <dir>` 与 `--format json|md|both|summary` 控制报告输出。
- `--cmd <cmd>`、`--args <a,b>`、`--input <json>` 提供受控运行输入。
- `--verify-cmd <cmd>` 指定沙箱验证命令，`--repeat <1..50>` 设置 CLI 启动复测轮数。
- v0.5.0 支持 `all --mutate` 在 standard 或 nuclear 模式中运行变异抽查，`--max-mutants <1..20>` 限制变异数量，默认 5。
- `--fuzz-files` 添加真实文件输入，`--crash-recovery` 验证异常终止后的重启。
- `--hostile-env` 启用 `--hostile-path`、`--readonly-source` 和 `--locale-tz`，可另加 `--case-sensitive`。
- `--config-file <a,b>` 指定沙箱内的相对配置路径，`--forensics-dir <dir>` 保存超时诊断。未指定诊断目录时使用 `--out`。
- `--allow-graceful-reject` 允许配置恢复场景以非零退出码拒绝输入，要求 stderr 提供提示且无原始异常堆栈。
- `--expect-write` 要求并发保存实际更新 JSON 配置。
- `--expect-write-key <模板,...>`（配置项 `expectWriteKeys`）逐实例核对并发写入。模板必须包含 `{id}`，例如 `writes.{id}` 或 `runs.{id}.ids[]`。
- `--allow-env <变量,...>`（配置项 `allowEnv`）允许额外的环境变量传入子进程。用户目录和临时目录仍位于沙箱内。
- `--container`（本机 CLI 模糊测试需要 `--allow-host-fuzz`）、`--no-exec`（跳过本机模糊测试、配置测试、生命周期测试、变异抽查、pytest 与验证命令）、`--keep-sandbox`、`--timeout <ms>` 控制隔离运行。
- `--extra <json>` 合并语义发现，`--fail-on p0|p1|none` 设置严格 CI 退出门槛（只要达到对应严重度即返回退出码 `2`，不区分置信度；报告内的 `gateBlocked` 仅在实测或高置信度 `P0` 时为 `true`）。
- `--help` / `-h` 查看帮助，`--version` / `-v` 查看版本。

## 审计流程与放行

[SKILL.md](./skills/badtest/SKILL.md) 将项目盘点、声明核查、静态扫描、边界验证、隔离运行和报告编排为七个阶段。它按目标加载对应手册，并在可用时调度浏览器验证和只读语义复核。

[GUI 探针](./skills/badtest/resources/gui-torture-probe.js) 可在浏览器或 WebView 的页面上下文中检查溢出、控件裁剪与遮挡、缺失标签及破损图片。

用 [badtestignore.example](./skills/badtest/resources/badtestignore.example) 创建 `.badtestignore`。对确认为误报的单项，在源文件用 `badtest-ignore: RULE_ID (原因)` 记录抑制。

需要在 `all --mode standard` 中自动运行配置测试时，配置 `configFiles`，并提供 `startCmd` 或保留可检测的 JavaScript bin 入口。配置 `lifecycleCmd` 可自动复测启动命令。[badtest.json.example](./skills/badtest/resources/badtest.json.example)

发布判决分为四档：**`NO-GO (BLOCKED)`**（存在高置信度/实测 `P0`，`gateBlocked=true`）、**`CONDITIONAL GO (RISKY)`**（存在中/低置信度静态 `P0` 或任意 `P1`）、**`GO (WITH WARNINGS)`**（存在 `P2`/`P3` 或未实测目标 OS）、**`GO (CLEAN)`**（零缺陷且三端均已功能实测/CI 覆盖）。详见[报告模板](./skills/badtest/references/report-template.md)。

[LICENSE](./LICENSE)
