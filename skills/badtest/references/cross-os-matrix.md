# macOS / Windows / Linux 验证矩阵

## 范围

- 记录 OS、版本、架构、shell、文件系统及 runner 类型。
- 以扫描器输出的实际 WIN_*、MAC_*、LINUX_* ruleId 附证据，下面按规则族归类。

## 检查向量

### WIN_* 环境变量

- 输入与操作：在原生 PowerShell 清除非标准变量，检查 Windows profile 路径。
- 预期：Windows 使用 USERPROFILE，POSIX HOME 限定在对应平台。
- 证据：对照 WIN_ENV_HOME 证据与实际环境。

### WIN_* 文件系统

- 输入与操作：在临时卷测空格、保留名、路径长度、CRLF 和锁定文件。
- 预期：合法路径可用，非法路径诊断明确。
- 证据：保留文件系统与实际扫描规则 ID。

### MAC_* 命令

- 输入与操作：在系统 BSD 工具环境运行声明支持的命令。
- 预期：无 GNU 专用依赖，或明确探测并提示安装。
- 证据：保存工具版本、参数与退出码。

### MAC_* 桌面与文件名

- 输入与操作：在原生 macOS 验证 NFD、大小写及 Gatekeeper/TCC。
- 预期：路径按契约匹配，权限提示可定位。
- 证据：记录卷设置、真实桌面会话与扫描规则 ID。

### LINUX_* 运行时

- 输入与操作：按支持矩阵在 glibc 与 musl 容器分别运行。
- 预期：二进制和原生依赖兼容或明确报出平台要求。
- 证据：记录镜像摘要、libc 和运行结果。

### LINUX_* 权限

- 输入与操作：在非特权、无 GUI 容器检查可写目录、信号和退出。
- 预期：资源在权限边界内释放。
- 证据：记录 UID、挂载和进程退出。

## 记录与判定

- 容器仅证明对应 Linux 镜像与 libc 的行为；原生 macOS 与 Windows 需各自 runner。
- 实际失败应保留最小输入、运行时版本及失败层级。
- 跨平台结论按每个 OS 分别标注。

按[报告模板](./report-template.md)提交发现。

## BSD 与 GNU 命令

| 操作 | BSD/macOS | GNU/Linux |
| --- | --- | --- |
| 文件大小 | `stat -f %z FILE` | `stat -c %s FILE` |
| 原地替换 | `sed -i '' SCRIPT FILE` | `sed -i SCRIPT FILE` |
| SHA-256 | `shasum -a 256 FILE` | `sha256sum FILE` |
| 指定日期格式 | `date -j -f INPUT DATE OUTPUT` | `date -d DATE OUTPUT` |

## 证据状态

| 状态 | 意义 |
| --- | --- |
| VERIFIED_PASS | 在目标 OS 实际运行且断言通过 |
| VERIFIED_FAIL | 在目标 OS 实际运行且断言失败 |
| STATIC_DEFECT | 源码或配置直接证明缺陷 |
| CAPABILITY_BLOCKER | 工具、权限或依赖阻止验证 |
| UNVERIFIED_NEEDS_OS | 缺少对应原生平台 |
