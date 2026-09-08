---
name: security-audit
description: Evidence-driven security code audit for uploaded source/WAR/JAR. Load at the start of every AI技能引擎 scan. Covers authz bypass, IDOR, missing object-scope, and honest candidate vs proven findings.
---

# 安全审计 Skill（Pi Agent）

平台已确认项目身份，不要再向操作者询问项目名。
Headless：用工具检查目标，然后调用 `submit_findings`。

## 启动（必做）

1. Read `/skills/audit-playbook/SKILL.md`。
2. Read `/skills/audit-playbook/references/playbook.md`。
3. 对 `/target` 先 `find` 再 `read`/`grep`，不要假设上下文里已有完整目录。
4. 仅在语言或线索需要时加载 `/skills/language-profiles/SKILL.md` 或 `/skills/audit-tactics/SKILL.md`。
5. 语言匹配时再加载内置规则（如 `/skills/builtin/lang-java-rules/SKILL.md`）。

## 工具

- `read` `{path}` — skill 文件或 `/target/...`
- `grep` `{pattern, path?}` — 搜索 `/target`
- `find` `{path?, glob?}` — 列出 `/target` 文件
- `submit_findings` `{findings:[...]}` — 结束审计

禁止 shell、禁止写文件。优先鉴权/越权，而不是只报 Sink 名字。
未证实的问题标记 `proofStatus=CANDIDATE`。
