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
| `claims` | 核查文档声明与引用 |
| `scan` | 发现静态缺陷 |
| `fuzz` | 验证有界输入与错误路径 |
| `sandbox` | 在隔离环境运行入口 |
| `report` | 汇总发现与发布判定 |
| `all` | 运行组合流程 |

- 模式通过 `--mode quick|standard|nuclear` 选择。quick 用于快速检查，standard 覆盖常规发布，nuclear 扩展平台与恢复验证。
- `--os macos,windows,linux` 设置平台范围，`--out <dir>` 与 `--format json|md|both|summary` 控制报告输出。
- `--cmd <cmd>`、`--args <a,b>`、`--input <json>` 提供受控运行输入。
- `--container`（启用时默认禁止回退到宿主机 `fuzz`，需宿主机执行可显式加 `--allow-host-fuzz`）、`--no-exec`（跳过动态执行目标 bin）、`--keep-sandbox`、`--timeout <ms>` 控制隔离运行。
- `--extra <json>` 合并语义发现，`--fail-on p0|p1|none` 设置退出门槛。
- `--help` / `-h` 查看帮助，`--version` / `-v` 查看版本。

## 审计流程与放行

[SKILL.md](./skills/badtest/SKILL.md) 将项目盘点、声明核查、静态扫描、边界验证、隔离运行和报告编排为七个阶段。它按目标加载对应手册，并在可用时调度浏览器验证和只读语义复核。

用 [badtestignore.example](./skills/badtest/resources/badtestignore.example) 创建 `.badtestignore`。对确认为误报的单项，在源文件用 `badtest-ignore: RULE_ID (原因)` 记录抑制。

发布判决分为四档：**`NO-GO (BLOCKED)`**（存在高置信度/实测 `P0`）、**`CONDITIONAL GO (RISKY)`**（存在 `P1`）、**`GO (WITH WARNINGS)`**（存在 `P2`/`P3` 或未实测目标 OS）、**`GO (CLEAN)`**（零缺陷且三端均已验证/CI 覆盖）。详见[报告模板](./skills/badtest/references/report-template.md)。

[LICENSE](./LICENSE)
