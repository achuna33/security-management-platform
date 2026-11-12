#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""gold-diff 批次上传/扫描驱动（配 build-gold-diff-corpus.py 产出的 labels）。

对每例执行（幂等：系统按 systemShortName 查重、项目按 (systemId,version) 查重）：
  1. POST /api/systems            建/复用系统（systemShortName = gd-<caseId>）
  2. POST /api/projects           建/复用项目（version: gd-vuln / gd-fixed）
  3. POST /api/project-configs    写扫描配置（INTERNAL 引擎 + AI 巡检开启）
  4. POST /api/scan-tasks/ingest  multipart 上传制品并创建扫描任务（force）
  5. 回填 vulnProjectId/fixedProjectId/taskId 到 labels 文件
  --wait 时轮询 GET /api/audit-tasks/{id} 直至全部终态（success/failed/cancelled）。

用法：
  python3 eval/upload-gold-diff-batch.py --labels eval/realworld-corpus/gold-diff/dev1.gold-diff.labels.json
  python3 eval/upload-gold-diff-batch.py --labels <同上> --wait      # 等全部扫完
"""
import argparse
import io
import json
import sys
import time
import urllib.request
import uuid
from pathlib import Path

EVAL = Path(__file__).resolve().parent
PLAT_LANG = {"java": "java", "php": "php", "python": "python", "go": "go",
             "javascript": "javascript", "node": "javascript", "csharp": "csharp"}
# 引擎按语言：Go 走 GO_DEEP（INTERNAL 对 Go 报「不支持扫描引擎」），其余 INTERNAL
PLAT_ENGINE = {"go": "GO_DEEP"}
TERMINAL = {"success", "failed", "cancelled", "error"}


class Client:
    def __init__(self, base, user, password):
        self.base = base.rstrip("/")
        # 平台是 localhost：绕过 HTTP_PROXY（本地代理会把 127.0.0.1 也劫持成 502）
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        last = None
        for i in range(4):
            try:
                req = urllib.request.Request(self.base + "/api/auth/login", method="POST")
                req.add_header("Content-Type", "application/json")
                with self.opener.open(req, json.dumps({"username": user, "password": password}).encode(), timeout=30) as r:
                    self.token = json.loads(r.read().decode())["token"]
                return
            except Exception as e:  # noqa: BLE001 瞬时 502 重试
                last = e
                time.sleep(3 * (i + 1))
        raise SystemExit(f"[登录失败] {self.base}: {last}")

    def req(self, method, path, body=None, raw=None, ctype="application/json"):
        req = urllib.request.Request(self.base + path, method=method, data=raw)
        req.add_header("Authorization", "Bearer " + self.token)
        if raw is not None:
            req.add_header("Content-Type", ctype)
        elif body is not None:
            req.add_header("Content-Type", "application/json")
            req.data = json.dumps(body).encode()
        try:
            with self.opener.open(req, timeout=300) as r:
                txt = r.read().decode()
                return json.loads(txt) if txt.strip() else {}
        except urllib.error.HTTPError as e:
            raise RuntimeError(f"HTTP {e.code} {method} {path}: {e.read().decode()[:300]}") from e

    def get(self, path):
        return self.req("GET", path)


def multipart(fields, files):
    boundary = "----aica" + uuid.uuid4().hex
    buf = io.BytesIO()
    for k, v in fields.items():
        buf.write(f"--{boundary}\r\nContent-Disposition: form-data; name=\"{k}\"\r\n\r\n{v}\r\n".encode())
    for k, (fname, data) in files.items():
        buf.write(f"--{boundary}\r\nContent-Disposition: form-data; name=\"{k}\"; "
                  f"filename=\"{fname}\"\r\nContent-Type: application/zip\r\n\r\n".encode())
        buf.write(data)
        buf.write(b"\r\n")
    buf.write(f"--{boundary}--\r\n".encode())
    return buf.getvalue(), f"multipart/form-data; boundary={boundary}"


def ensure_system(cli, case):
    short = f"gd-{case['caseId']}"[:64]
    for s in cli.get("/api/systems"):
        if s.get("systemShortName") == short:
            return s["id"]
    s = cli.req("POST", "/api/systems", {
        "systemName": f"gold-diff {case['caseId']}", "systemShortName": short,
        "systemOwner": "eval", "repositoryUrl": (case.get("upstream") or {}).get("repo"),
        "testInfo": f"gold-diff 批次语料（{case.get('vulnClass')}）", "internetFacing": False,
        "businessLine": "AI创新战队", "businessLineId": 46,
    })
    return s["id"]


def ensure_project(cli, case, system_id, side):
    version = f"gd-{side}"
    for p in cli.get(f"/api/projects/system/{system_id}"):
        if p.get("version") == version:
            return p["id"]
    p = cli.req("POST", "/api/projects", {
        "name": f"gold-diff-{case['caseId']}-{side}", "systemId": system_id,
        "version": version, "language": PLAT_LANG[case["language"]],
        "detectionMethod": "本地上传",
        "description": f"{case['caseId']} {side} 版（gold-diff 差分）",
    })
    return p["id"]


def ensure_config(cli, case, system_id, project_id, side):
    lang = PLAT_LANG[case["language"]]
    return cli.req("POST", "/api/project-configs", {
        "projectId": project_id,
        "projectName": f"gold-diff-{case['caseId']}-{side}",
        "systemId": system_id,
        "version": f"gd-{side}",
        "language": lang,
        "engine": PLAT_ENGINE.get(case["language"], "INTERNAL"),
        "securityLevel": 1,
        "sendEmail": "否",
        "detectionMethod": "本地上传",
        "defaultScanMode": "full",
        "scanDependencies": False,
        "fetchDependencies": False,
        "scanComponentVulnerabilities": False,
        "aiAuditEnabled": True,
        "aiAuditEntryPatrolEnabled": True,
        "securityAgentEnabled": False,
        "unzipFileBlacklist": "",
    })


def ingest(cli, case, side, project_id, zip_path: Path):
    data, ctype = multipart(
        {"projectId": str(project_id), "revision": f"gd-{side}", "name": f"{case['caseId']}-{side}",
         "force": "true", "scanMode": "full"},
        {"file": (zip_path.name, zip_path.read_bytes())})
    resp = cli.req("POST", "/api/scan-tasks/ingest", raw=data, ctype=ctype)
    task = resp.get("task") or resp.get("data") or resp
    return task.get("id") if isinstance(task, dict) else None


def wait_tasks(cli, task_ids, timeout_s=3600):
    pend = dict(task_ids)
    t0 = time.time()
    while pend and time.time() - t0 < timeout_s:
        for cid, (tid, side) in list(pend.items()):
            try:
                t = cli.get(f"/api/audit-tasks/{tid}")
            except RuntimeError as e:
                print(f"[poll-err] {cid}-{side} task#{tid}: {e}")
                continue
            st = t.get("status")
            if st in TERMINAL:
                print(f"[done] {cid}-{side} task#{tid} → {st}"
                      + (f"（{t.get('errorMessage') or ''}）" if st != "success" else ""))
                del pend[cid]
        if pend:
            time.sleep(15)
    if pend:
        print(f"[timeout] {len(pend)} 任务未到终态: {list(pend)}")
    return not pend


def start_patrols(cli, labels_path, labels):
    """LLM 入口巡检独立于扫描管线：逐项目 POST /entry-patrol/jobs，记录 patrolJobId。
    POST 在服务端排队繁忙时会超时——job 可能已建但响应未回，重试前先查 recent jobs 复用，防重复建。"""
    for c in labels["cases"]:
        if c.get("deferred"):
            continue
        for side in ("vuln", "fixed"):
            pid = c.get(side + "ProjectId")
            if not pid:
                continue
            if c.get(side + "PatrolJobId"):
                continue   # 幂等
            try:
                try:
                    import datetime
                    recent = cli.get(f"/api/ai-audit/entry-patrol/jobs?projectId={pid}&limit=1")
                    j = recent[0] if recent else {}
                    st = str(j.get("status", "")).lower()
                    # 巡检 job 是 POST 时进内存队列的 Runnable，无 DB 调度器——后端重启后
                    # pending 行即死信（cancel 也只作用内存）。只复用 running 或 30 分钟内
                    # 创建的 pending，更老的 pending 一律新建。
                    alive_running = st == "running"
                    alive_pending = False
                    if st == "pending" and not j.get("cancelRequested") and j.get("createdAt"):
                        try:
                            born = datetime.datetime.fromisoformat(j["createdAt"])
                            alive_pending = (datetime.datetime.now(born.tzinfo)
                                             - born).total_seconds() < 1800
                        except Exception:  # noqa: BLE001 时间解析失败不复用
                            pass
                    if alive_running or alive_pending:
                        c[side + "PatrolJobId"] = j.get("jobId")
                        print(f"[patrol-reuse] {c['caseId']}-{side} project#{pid} → job#{j.get('jobId')} ({st})")
                        continue
                except Exception:  # noqa: BLE001 查询失败照常新建
                    pass
                r = cli.req("POST", f"/api/ai-audit/entry-patrol/jobs?projectId={pid}")
                c[side + "PatrolJobId"] = r.get("jobId")
                print(f"[patrol] {c['caseId']}-{side} project#{pid} → job#{r.get('jobId')}")
            except Exception as e:  # noqa: BLE001 RuntimeError/TimeoutError 均兜底，逐例继续
                print(f"[patrol-err] {c['caseId']}-{side}: {e}")
            finally:
                labels_path.write_text(json.dumps(labels, ensure_ascii=False, indent=1), encoding="utf-8")


def wait_patrols(cli, labels, timeout_s=3600):
    pend = {}
    for c in labels["cases"]:
        if c.get("deferred"):
            continue
        for side in ("vuln", "fixed"):
            jid = c.get(side + "PatrolJobId")
            if jid:
                pend[jid] = (c["caseId"], side)
    t0 = time.time()
    while pend and time.time() - t0 < timeout_s:
        for jid, (cid, side) in list(pend.items()):
            try:
                j = cli.get(f"/api/ai-audit/entry-patrol/jobs/{jid}")
            except RuntimeError as e:
                print(f"[patrol-poll-err] {cid}-{side} job#{jid}: {e}")
                continue
            st = str(j.get("status") or j.get("state") or "").upper()
            if st in TERMINAL or st in {"COMPLETED", "DONE", "FINISHED"}:
                print(f"[patrol-done] {cid}-{side} job#{jid} → {st or j}")
                del pend[jid]
        if pend:
            time.sleep(20)
    if pend:
        print(f"[patrol-timeout] 未终态: {list(pend.values())}")
    return not pend


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--labels", required=True)
    ap.add_argument("--base", default="http://localhost:18082")
    ap.add_argument("--user", default="admin")
    ap.add_argument("--pass", dest="password", default="123456")
    ap.add_argument("--wait", action="store_true", help="阻塞至全部任务终态")
    ap.add_argument("--patrol", action="store_true", help="发起/续跑 LLM 入口巡检（独立于扫描管线）")
    ap.add_argument("--patrol-only", action="store_true", help="只做巡检阶段（跳过上传）")
    ap.add_argument("--wait-timeout", type=int, default=3600)
    args = ap.parse_args()

    labels_path = Path(args.labels)
    labels = json.loads(labels_path.read_text(encoding="utf-8"))
    cli = Client(args.base, args.user, args.password)
    task_ids = {}

    if args.patrol_only:
        start_patrols(cli, labels_path, labels)
        sys.exit(0 if wait_patrols(cli, labels, args.wait_timeout) else 1)

    for c in labels["cases"]:
        try:
            system_id = ensure_system(cli, c)
            for side, id_key, art in (("vuln", "vulnProjectId", "artifactVuln"),
                                      ("fixed", "fixedProjectId", "artifactFixed")):
                if c.get(id_key) and c.get(side + "TaskId"):
                    continue   # 幂等：已有项目且任务已发起，不重复 ingest（防 force 重扫）
                zp = EVAL / c[art]
                if not zp.is_file():
                    print(f"[skip] {c['caseId']}-{side}: 缺 {zp}")
                    continue
                pid = ensure_project(cli, c, system_id, side)
                ensure_config(cli, c, system_id, pid, side)
                tid = ingest(cli, c, side, pid, zp)
                c[id_key] = pid
                c[side + "TaskId"] = tid
                task_ids[f"{c['caseId']}-{side}"] = (tid, side)
                print(f"[ingest] {c['caseId']}-{side} → project#{pid} task#{tid} ({zp.name})")
        except RuntimeError as e:
            print(f"[error] {c['caseId']}: {e}")
        finally:
            labels_path.write_text(json.dumps(labels, ensure_ascii=False, indent=1), encoding="utf-8")

    print(f"[phase-done] 已回填 projectId → {labels_path}")
    if args.patrol or args.patrol_only:
        start_patrols(cli, labels_path, labels)
        if args.wait:
            ok = wait_patrols(cli, labels, args.wait_timeout)
            sys.exit(0 if ok else 1)
    if args.wait:
        ok = wait_tasks(cli, {k: v for k, v in task_ids.items() if v[0]}, args.wait_timeout)
        sys.exit(0 if ok else 1)


if __name__ == "__main__":
    sys.exit(main())
