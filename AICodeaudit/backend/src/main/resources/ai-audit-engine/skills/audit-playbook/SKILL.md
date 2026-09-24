---
name: audit-playbook
description: Shared audit contract and workflow for the AI技能引擎. Load after security-audit. Contains evidence gates, default RCE endgame, and JSON finding shape.
---

# Audit playbook

Read the full contract next:

- `/skills/audit-playbook/references/playbook.md`
- `/skills/audit-playbook/references/engine-notes.md`
- `/skills/audit-playbook/references/coverage-completeness.md`

`coverage-completeness.md` is mandatory for every substantive scan; it defines
the file/entry/branch/Sink ledger and the `auditSummary` handoff. Do not load
language profiles or tactics until a trail needs them.
