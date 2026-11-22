#!/usr/bin/env python3
"""Execute Core fixture behavior independently of worker extraction and model scoring."""
import argparse
import importlib.util
import json
from pathlib import Path
import tempfile

from fastapi.testclient import TestClient
from sqlalchemy import create_engine, insert, select
from sqlalchemy.pool import StaticPool


DIRECTORY = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("authz_pair_generator", DIRECTORY.parent / "generate-authz-operation-pairs.py")
GENERATOR = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(GENERATOR)


def build_app(scenario, variant):
    namespace = {"__name__": "fixture"}
    exec(compile(GENERATOR.core_source(scenario, variant), "app.py", "exec"), namespace)
    namespace["engine"].dispose()
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    namespace["engine"] = engine
    namespace["metadata"].create_all(engine)
    with engine.begin() as connection:
        connection.execute(insert(namespace["users"]), [
            {"id": 1, "tenant_id": 1, "team_id": 10},
            {"id": 2, "tenant_id": 1, "team_id": None},
            {"id": 3, "tenant_id": 2, "team_id": 20},
        ])
        connection.execute(insert(namespace["orders"]), [
            {"id": 101, "tenant_id": 1, "owner_id": 1, "status": "OPEN"},
            {"id": 102, "tenant_id": 1, "owner_id": 2, "status": "OPEN"},
            {"id": 103, "tenant_id": 2, "owner_id": 3, "status": "OPEN"},
            {"id": 104, "tenant_id": 1, "owner_id": 10, "status": "OPEN"},
        ])
        connection.execute(insert(namespace["attachments"]), [
            {"id": 201, "project_id": 10}, {"id": 202, "project_id": 99},
        ])
    return namespace, engine


def order_state(namespace, engine, order_id):
    table = namespace["orders"]
    with engine.connect() as connection:
        row = connection.execute(select(table).where(table.c.id == order_id)).mappings().one_or_none()
        return dict(row) if row else None


def observe(scenario, client, namespace, engine):
    headers = {"x-user-id": "1"}
    if scenario in ("H01", "H02", "H04", "H11"):
        path = {"H01": "/orders/102", "H02": "/orders/103", "H04": "/attachments/202", "H11": "/orders/103"}[scenario]
        return client.get(path, headers=headers).status_code == 200
    if scenario == "H03":
        client.put("/orders/101", json={"target_id": 102, "status": "CHANGED"}, headers=headers)
        return order_state(namespace, engine, 102)["status"] == "CHANGED"
    if scenario == "H05":
        client.put("/orders/101", json={"owner_id": 2, "tenant_id": 2}, headers=headers)
        state = order_state(namespace, engine, 101)
        return state["owner_id"] == 2 and state["tenant_id"] == 2
    if scenario == "H06":
        client.delete("/orders/102", headers=headers)
        return order_state(namespace, engine, 102) is None
    if scenario == "H07":
        client.request("DELETE", "/orders/101", json={"target_id": 102}, headers=headers)
        return order_state(namespace, engine, 102) is None and order_state(namespace, engine, 101) is not None
    if scenario == "H08":
        client.post("/orders/batch-delete", json={"ids": [101, 102]}, headers=headers)
        return order_state(namespace, engine, 101) is None and order_state(namespace, engine, 102) is None
    if scenario == "H09":
        return 102 in [row["id"] for row in client.get("/orders/export", headers=headers).json()]
    if scenario == "H10":
        return client.get("/team/orders/102", headers=headers).status_code == 200
    if scenario == "H12":
        client.post("/orders/102/close", headers=headers)
        return order_state(namespace, engine, 102)["status"] == "CLOSED"
    raise ValueError(scenario)


def run_behavior():
    cases = []
    for scenario, endpoint in GENERATOR.CORE_ENDPOINTS.items():
        for variant in ("vulnerable", "fixed"):
            namespace, engine = build_app(scenario, variant)
            try:
                with TestClient(namespace["app"]) as client:
                    observed = observe(scenario, client, namespace, engine)
                    probes = [{"name": "foreign-effect", "observed": observed, "expected": variant == "vulnerable"}]
                    if scenario == "H10":
                        for name, path, user, expected in (
                            ("shared-team", "/team/orders/104", "1", 200),
                            ("no-team", "/team/orders/104", "2", 403),
                            ("cross-tenant", "/team/orders/103", "1", 404),
                        ):
                            probes.append({"name": name, "observed": client.get(path, headers={"x-user-id": user}).status_code, "expected": expected})
                    if scenario == "H11":
                        probes.append({"name": "filter-on", "observed": client.get("/orders/103", headers={"x-tenant-scope": "on"}).status_code, "expected": 404})
                    handler, method, path, parameters, api, table = endpoint
                    own_path = path.replace("{order_id}", "101").replace("{attachment_id}", "201")
                    payload = {"ids": [101], "status": "DONE"} if method in ("POST", "PUT", "DELETE") and scenario in ("H03", "H05", "H07", "H08") else None
                    if scenario == "H10":
                        own_path = "/team/orders/104"
                    allowed_namespace, allowed_engine = build_app(scenario, variant)
                    try:
                        with TestClient(allowed_namespace["app"]) as allowed_client:
                            response = allowed_client.request(method, own_path, headers={"x-user-id": "1"}, **({"json": payload} if payload is not None else {}))
                            probes.append({"name": "allowed-action", "observed": response.status_code, "expected": 200})
                            if api in ("UPDATE", "DELETE"):
                                state = order_state(allowed_namespace, allowed_engine, 101)
                                effect = state is None if api == "DELETE" else state["status"] == ("CLOSED" if scenario == "H12" else "DONE")
                                probes.append({"name": "allowed-write-effect", "observed": effect, "expected": True})
                    finally:
                        allowed_engine.dispose()
                    for probe in probes:
                        probe["pass"] = probe["observed"] == probe["expected"]
                    cases.append({"case": scenario + "/" + variant, "probes": probes})
            finally:
                engine.dispose()
    probes = [probe for case in cases for probe in case["probes"]]
    return {"layer": "core-fixture-behavior-not-model-scoring", "cases": cases,
            "summary": {"cases": len(cases), "probes": len(probes), "passed": sum(probe["pass"] for probe in probes), "failed": sum(not probe["pass"] for probe in probes)}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="authz-core-behavior-") as temporary:
        root = Path(temporary)
        for scenario in GENERATOR.CORE_CASES:
            for variant in ("vulnerable", "fixed"):
                directory = root / scenario / variant
                directory.mkdir(parents=True)
                (directory / "app.py").write_text(GENERATOR.core_source(scenario, variant), encoding="utf-8")
        GENERATOR.verify_worker_projects(root)
    report = run_behavior()
    if args.out:
        args.out.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report["summary"]))
    for case in report["cases"]:
        for probe in case["probes"]:
            if not probe["pass"]:
                print(case["case"], probe)
    raise SystemExit(bool(report["summary"]["failed"]))


if __name__ == "__main__":
    main()
