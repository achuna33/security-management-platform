#!/usr/bin/env python3
"""Pass/fail: project DSL audit model equals model-config llmModelAudit."""
import json, os, re, sys, urllib.request
from pathlib import Path

def extract(text: str):
    m = re.search(r'name:\s*([^\n]+)\n\s*provider:\s*([^\n]+)[\s\S]{0,800}?title:\s*代码审计大模型', text)
    if m:
        return m.group(1).strip(), m.group(2).strip()
    for block in re.finditer(r'title:\s*代码审计大模型[\s\S]{0,1200}?name:\s*([^\n]+)\n\s*provider:\s*([^\n]+)', text):
        return block.group(1).strip(), block.group(2).strip()
    return None, None

def main():
    token = os.environ.get('AIC_TOKEN') or Path('/tmp/aic_token.txt').read_text().strip()
    base = os.environ.get('AIC_BASE', 'http://127.0.0.1:5173')
    project_id = os.environ.get('AIC_PROJECT_ID', '56')
    dsl = Path(os.environ.get(
        'AIC_DSL',
        f"/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/config/dify-dsl/AI代码审计应用.project-{project_id}.yml",
    ))
    req = urllib.request.Request(
        f'{base}/api/ai-audit/model-config',
        headers={'Authorization': f'Bearer {token}', 'Accept': 'application/json'},
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
        cfg = json.loads(resp.read().decode())
    expected = (cfg.get('llmModelAudit') or '').strip()
    name, provider = extract(dsl.read_text(encoding='utf-8'))
    print(f'expected={expected}')
    print(f'dsl_audit={name} provider={provider}')
    ok = bool(expected) and name == expected
    print('VERDICT', 'GREEN' if ok else 'RED')
    return 0 if ok else 1

if __name__ == '__main__':
    raise SystemExit(main())
