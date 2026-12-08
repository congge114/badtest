# 发布审计报告

## 审计范围

- 目标、版本与入口
- 运行模式和实际命令
- OS、架构、运行时和证据路径
- 排除项、抑制项及未覆盖范围

## 结果摘要

| OS | 入口 | 状态 | 证据 |
| --- | --- | --- | --- |
| macOS / Windows / Linux | 实际入口 | 状态标签 | 命令输出或源码位置 |

- 按严重度汇总 P0 至 P3。
- 核对已证实缺陷、能力阻塞与平台覆盖。
- 记录 Go / No-Go 及决定它的证据。

## 严重度

| 枚举 | 分级条件 |
| --- | --- |
| P0-Blocker | 关键流程阻断、不可恢复数据损失或严重安全影响 |
| P1-Critical | 支持环境的重要入口失败，或关键功能缺陷 |
| P2-Major | 可复现的功能或兼容缺陷，有可行绕过方式 |
| P3-Minor | 范围有限的体验、诊断或文档缺陷 |

## 发布阈值

- **`NO-GO (BLOCKED)`**：存在未关闭且高置信度或实测复现的 `P0-Blocker`。
- **`CONDITIONAL GO (RISKY)`**：无阻塞 `P0`，但存在未关闭的 `P1-Critical`。
- **`GO (WITH WARNINGS)`**：无 `P0`/`P1`，但存在 `P2`/`P3` 或目标平台为 `UNVERIFIED_NEEDS_OS`。
- **`GO (CLEAN)`**：无未关闭缺陷，且所有目标平台均已实测或被三端 CI 覆盖。
- 对状态标签使用[跨平台矩阵](./cross-os-matrix.md)的枚举。

## Finding JSON

`--extra` 接受数组或形如 `{"findings":[...]}` 的 JSON 文件。
每条发现保留全部字段；`os` 为平台字符串数组，`line` 为一基行号。
以下为格式示例。

```json
{
  "findings": [
    {
      "ruleId": "SEM_CLI_STREAM",
      "severity": "P2-Major",
      "category": "BUG",
      "status": "VERIFIED_FAIL",
      "confidence": "HIGH",
      "os": ["linux"],
      "title": "JSON 输出混入诊断",
      "file": "src/cli.js",
      "line": 42,
      "evidence": "stdout 首行含普通诊断文本",
      "repro": "在临时输入上启用 JSON 输出并分别捕获两路流",
      "rootCause": "诊断日志与结果使用同一输出流",
      "recommendation": "将诊断日志写入 stderr"
    }
  ]
}
```

## 字段校验与合并

- `severity` 使用上表枚举，`status` 使用矩阵中的状态标签。
- `category` 使用 `BUG`、`FOOLPROOF`、`FEATURE_GAP`、`OS_WIN`、`OS_MAC`、`OS_LINUX`、`PACKAGING`、`SECURITY`、`UX_ERROR`。
- `confidence` 使用大写枚举 `HIGH`、`MEDIUM`、`LOW`，与严重度独立。
- 路径相对审计根目录；证据和最小复现使用合成输入并脱敏。
- 合并前按规则、位置、平台及根因核对重复项。
- 合并后核对总数、严重度、平台状态与发布阈值。
