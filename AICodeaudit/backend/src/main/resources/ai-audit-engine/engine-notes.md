# Platform engine contract

When this playbook is executed by the AICodeaudit Pi Agent / AI skill engine:

- The platform project id is the confirmed `project` name. Do not ask the operator again.
- Headless mode: load skills on demand, inspect `/target` with tools, then `submit_findings`.
- Prefer authorization-bypass, IDOR, missing object-scope checks, and other
  semantic issues that the default SAST sink engine cannot prove.
- Keep evidence honest: candidate vs confirmed. Do not claim RCE without a path.
- Do not paste every skill into one prompt; read SKILL.md and references only when needed.
