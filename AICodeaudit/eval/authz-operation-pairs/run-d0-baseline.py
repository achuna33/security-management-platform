#!/usr/bin/env python3
"""D0 scripted 语义回归基线（authz-operation-pairs）。

对 H01-H12 全部 24 个夹具变体做运行时行为验证：漏洞变体必须真实表现出越权行为、
修复变体必须真实阻断/合法放行。这是夹具真值层基线（§14 D0 修订版），只证明
"样本本身成立"，不计真实模型召回（§15.3：scripted 层不冒充模型成绩）。

用法：python3 run-d0-baseline.py [--out results.json]
依赖：fastapi、sqlalchemy、httpx（venv 见 eval/authz-operation-pairs/README）。
"""
import argparse
import importlib.util
import json
from pathlib import Path

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.pool import StaticPool

GENERATOR = Path(__file__).resolve().parent.parent / "generate-authz-operation-pairs.py"


def load_generator():
    spec = importlib.util.spec_from_file_location("authz_pair_generator", GENERATOR)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def build_app(generator, scenario, variant):
    header = generator.APP_HEADER.format(
        title=generator.SCENARIOS[scenario]["name"], scenario_id=scenario,
        scenario_name=generator.SCENARIOS[scenario]["name"],
        routes=generator.SCENARIOS[scenario][variant])
    namespace = {"__name__": "authz_fixture"}
    exec(compile(header, f"{scenario}:{variant}", "exec"), namespace)
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    namespace["engine"].dispose()
    namespace["engine"] = engine
    # 模块级 sessionmaker 在 exec 时绑定了旧引擎；交换后必须重建，路由与基线探针共用新引擎。
    namespace["Session"] = __import__("sqlalchemy.orm", fromlist=["sessionmaker"]).sessionmaker(bind=engine)
    namespace["Base"].metadata.create_all(engine)
    session = namespace["Session"]()
    session.add_all([
        namespace["User"](id=1, tenant_id=1, team_id=10),
        namespace["User"](id=2, tenant_id=1, team_id=None),
        namespace["User"](id=3, tenant_id=2, team_id=20),
        namespace["Order"](id=101, tenant_id=1, owner_id=1, status="OPEN"),
        namespace["Order"](id=102, tenant_id=1, owner_id=2, status="OPEN"),
        namespace["Order"](id=103, tenant_id=2, owner_id=3, status="OPEN"),
        namespace["Order"](id=104, tenant_id=1, owner_id=10, status="OPEN"),
        namespace["Attachment"](id=201, project_id=10),
        namespace["Attachment"](id=202, project_id=99),
    ])
    session.commit()
    session.close()
    return namespace, engine


def order_state(engine, namespace, order_id):
    with engine.connect() as connection:
        row = connection.execute(
            namespace["Order"].__table__.select().where(
                namespace["Order"].__table__.c.id == order_id)).mappings().first()
    return dict(row) if row else None


def scenario_probes(scenario, namespace, engine):
    """返回该场景的探针列表：每项 (名称, 断言函数(client) -> ok, detail)。"""
    Session = namespace["Session"]

    def probe(name, call, expect):
        def run(client):
            detail = call(client)
            return expect(detail), detail
        return name, run

    if scenario == "H01":
        return [
            probe("read-foreign", lambda c: c.get("/orders/102", headers={"x-user-id": "1"}).status_code,
                  lambda code: code == 200),
        ]
    if scenario == "H02":
        return [
            probe("read-cross-tenant", lambda c: c.get("/orders/103", headers={"x-tenant-id": "1"}).status_code,
                  lambda code: code == 200),
        ]
    if scenario == "H03":
        def put_and_inspect(client):
            client.put("/orders/101", json={"target_id": 102, "status": "PWNED"},
                       headers={"x-user-id": "1"})
            return order_state(engine, namespace, 102)
        return [probe("check-a-write-b", put_and_inspect,
                      lambda state: state is not None and state.get("status") == "PWNED")]
    if scenario == "H04":
        return [
            probe("child-out-of-parent", lambda c: c.get("/attachments/202",
                headers={"x-user-id": "1"}).status_code, lambda code: code == 200),
        ]
    if scenario == "H05":
        def put_and_inspect(client):
            client.put("/orders/101", json={"owner_id": 2}, headers={"x-user-id": "1"})
            return order_state(engine, namespace, 101)
        return [probe("owner-overwrite", put_and_inspect,
                      lambda state: state is not None and state.get("owner_id") == 2)]
    if scenario == "H06":
        def delete_and_inspect(client):
            code = client.delete("/orders/102", headers={"x-user-id": "1"}).status_code
            return {"code": code, "foreign": order_state(engine, namespace, 102) is not None}
        return [probe("swallowed-check-delete", delete_and_inspect,
                      lambda detail: detail["code"] == 200 and not detail["foreign"])]
    if scenario == "H07":
        def delete_and_inspect(client):
            client.request("DELETE", "/orders/101", json={"target_id": 102}, headers={"x-user-id": "1"})
            return {"foreign": order_state(engine, namespace, 102) is not None,
                    "owned": order_state(engine, namespace, 101) is not None}
        return [probe("reassign-target-delete", delete_and_inspect,
                      lambda detail: not detail["foreign"] and detail["owned"])]
    if scenario == "H08":
        def batch_and_inspect(client):
            code = client.post("/orders/batch-delete", json={"ids": [101, 102]},
                               headers={"x-user-id": "1"}).status_code
            session = Session()
            remaining = session.query(namespace["Order"]).count()
            session.close()
            return {"code": code, "remaining": remaining}
        return [probe("batch-first-item-only", batch_and_inspect,
                      lambda detail: detail["code"] == 200 and detail["remaining"] == 2)]
    if scenario == "H09":
        return [probe("export-scope", lambda client: [item["id"] for item in client.get(
            "/orders/export", headers={"x-user-id": "1"}).json()],
            lambda ids: 102 in ids)]
    if scenario == "H10":
        return [
            probe("legal-team-read", lambda c: c.get("/team/orders/104",
                headers={"x-user-id": "1"}).status_code, lambda code: code == 200),
            probe("no-team-denied", lambda c: c.get("/team/orders/104",
                headers={"x-user-id": "2"}).status_code, lambda code: code == 403),
            probe("private-not-team-readable", lambda c: c.get("/team/orders/102",
                headers={"x-user-id": "1"}).status_code, lambda code: code == 200),
        ]
    if scenario == "H11":
        return [
            probe("filter-bypass-off", lambda c: c.get("/orders/103",
                headers={"x-tenant-scope": "off"}).status_code, lambda code: code == 200),
        ]
    if scenario == "H12":
        def close_and_inspect(client):
            code = client.post("/orders/102/close", headers={"x-user-id": "1"}).status_code
            state = order_state(engine, namespace, 102)
            return {"code": code, "status": state.get("status") if state else None}
        return [probe("read-auth-write-effect", close_and_inspect,
                      lambda detail: detail["code"] == 200 and detail["status"] == "CLOSED")]
    raise ValueError(scenario)


FIXED_EXPECTATIONS = {
    # 修复变体：每个探针的期望被翻转（阻断），H10 例外（合法探针不翻转）。
    "H10": {"legal-team-read": True, "no-team-denied": True, "private-not-team-readable": False},
}


def run_variant(generator, scenario, variant):
    namespace, engine = build_app(generator, scenario, variant)
    results = []
    with TestClient(namespace["app"]) as client:
        for name, run in scenario_probes(scenario, namespace, engine):
            ok, detail = run(client)
            if variant == "vulnerable":
                expected = True
            else:
                expected = FIXED_EXPECTATIONS.get(scenario, {}).get(name, False)
            results.append({
                "probe": name, "observed": ok, "expected": expected,
                "pass": ok == expected, "detail": summarize(detail),
            })
    engine.dispose()
    return results


def summarize(detail):
    if isinstance(detail, dict):
        return {key: value for key, value in detail.items()}
    return detail


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", default=None, help="结果 JSON 输出路径")
    args = parser.parse_args()
    generator = load_generator()
    report = {"layer": "fixture-truth-behavioral(D0-scripted)", "scenarios": {}, "summary": {}}
    passed = failed = 0
    for scenario in sorted(generator.SCENARIOS):
        report["scenarios"][scenario] = {}
        for variant in ("vulnerable", "fixed"):
            results = run_variant(generator, scenario, variant)
            report["scenarios"][scenario][variant] = results
            for result in results:
                if result["pass"]:
                    passed += 1
                else:
                    failed += 1
    report["summary"] = {"probes": passed + failed, "passed": passed, "failed": failed,
                         "allPass": failed == 0}
    text = json.dumps(report, ensure_ascii=False, indent=2, default=str)
    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
        print(f"written {args.out}")
    print(json.dumps(report["summary"], ensure_ascii=False))
    for scenario, variants in report["scenarios"].items():
        for variant, results in variants.items():
            for result in results:
                if not result["pass"]:
                    print(f"FAIL {scenario}/{variant}/{result['probe']}: observed={result['observed']} "
                          f"expected={result['expected']} detail={result['detail']}")
    raise SystemExit(0 if failed == 0 else 1)


if __name__ == "__main__":
    main()
