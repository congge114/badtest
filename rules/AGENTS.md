# badtest Auto-Trigger Routing Rule

When the user asks to check or audit bugs, features, foolproofing, cross-platform compatibility, or release readiness — including Chinese intents such as **「检查 bug」「找 bug」「排查 bug」「测 bug」「有没有 bug」「查漏洞」「检查功能」「验证功能」「测功能」「功能全不全 / 能不能用」「防呆检查」「跨平台 / macOS / Windows / Linux 兼容」「上线前 / 发布前检查」「暴力测试」「邪恶测试」「全面体检」** and English equivalents (**"check bugs"**, **"find bugs"**, **"verify features"**, **"test all features"**, **"foolproofing check"**, **"pre-release audit"**, **"QA check"**) — activate and follow the `badtest` skill (`skills/badtest/SKILL.md`) before reporting conclusions.

Match intensity automatically to request scope:
- Narrow / routine bug check (e.g. "检查 bug" / "看看这段有没有问题"): run `quick` mode focused on the target scope.
- Feature verification or general QA (e.g. "检查功能" / "测一下能不能用"): run `standard` mode (claims + static + sandbox + bounded dynamic checks).
- Pre-release / full cross-OS / adversarial testing (e.g. "发布前全面测试" / "暴力邪恶测试"): run `nuclear` mode.

Do NOT trigger a full audit when the user only asks to fix a single already-identified error, rename, or typo without asking to inspect for bugs or verify functionality.
