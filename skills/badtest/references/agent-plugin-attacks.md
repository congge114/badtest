# Agent Skill / Plugin / MCP 集成

## 范围

- 使用合成 manifest、临时配置和本地测试进程。
- 外部平台规范以当前任务提供的契约为基线。

## 检查向量

### Antigravity manifest

- 输入与操作：检查 plugin.json 键集合：name、description、logo、suggestedPrompts、displayName、version、author、homepage、repository、disabled。
- 预期：字段为该 10 键集合的子集，类型和必填项符合宿主契约。
- 证据：保存键差异和 fixture。

### Claude Code manifest

- 输入与操作：独立检查 .claude-plugin/plugin.json。
- 预期：按对应宿主的契约解析。
- 证据：记录宿主、manifest 和校验输出。

### Skill 元数据

- 输入与操作：解析 SKILL.md YAML 并解析相对链接。
- 预期：name、description 可读且每个引用文件存在。
- 证据：保存失败的链接及所在位置。

### Hook 注册

- 输入与操作：检查根目录 hooks.json 的约定和本地无副作用 fixture。
- 预期：合法事件映射到现存处理器。
- 证据：记录注册事件与解析结果。

### MCP 命名

- 输入与操作：合并两个合成 mcp_config.json，使用同名条目。
- 预期：发生冲突时按契约提示或拒绝覆盖。
- 证据：记录冲突名称和最终配置快照。

### stdio 通道

- 输入与操作：用测试 transport 检查 CRLF 和诊断输出。
- 预期：协议消息写 stdout，诊断写 stderr。
- 证据：记录脱敏的两路输出。

### JSON-RPC framing

- 输入与操作：在解析单测检查合法帧、截断帧和流结束。
- 预期：边界按 transport 契约处理，无悬挂任务。
- 证据：记录帧数量、处理结果和退出状态。

### 安装发现

- 输入与操作：在临时宿主配置中加载本地产物。
- 预期：技能与命令可见，名称唯一。
- 证据：记录宿主版本和发现结果。

## 记录与判定

- 对宿主契约缺失标注能力阻塞或待实测。
- 保留 manifest 字段名和错误位置。
- MCP 测试使用本地 fixture 和非敏感内容。

按[报告模板](./report-template.md)提交发现。
