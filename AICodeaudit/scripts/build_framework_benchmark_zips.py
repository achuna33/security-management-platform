#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""从仓库基准语料生成"可上传平台"的框架基准工程 zip。

背景：平台上的「XX框架测试」项目（浏览器真实项目战役）制品是真实 GitHub 项目，
不含基准用例，页面发现数与基准期望数天然不可对照。本脚本把各语言基准语料
打包成最小可扫描工程，上传后页面发现数应≈基准期望数（worker 口径）。

语料来源：
  - Go/Node/C# ：backend-scan-orch/src/test/resources/benchmark/multilang-frameworks/
  - Java       ：backend-scan-orch/src/test/resources/benchmark/java-frameworks-stat/
                 （注意：该基准为进程内统计引擎口径，非 worker E2E；平台 Java
                  扫描走内置引擎，数字仅供量级对照）
  - PHP        ：eval/php-sast/datasets/（按 framework 过滤）

产物：target/framework-benchmark-zips/<name>.zip，一个 zip 对应一个平台项目。

用法：python3 scripts/build_framework_benchmark_zips.py
"""

import json
import zipfile
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
OUT_DIR = REPO / "target" / "framework-benchmark-zips"

MULTILANG = REPO / "backend-scan-orch/src/test/resources/benchmark/multilang-frameworks"
JAVA_STAT = REPO / "backend-scan-orch/src/test/resources/benchmark/java-frameworks-stat/cases"
PHP_DATASETS = REPO / "eval/php-sast/datasets"


def read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def write_zip(name: str, files: dict) -> Path:
    out = OUT_DIR / f"{name}.zip"
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zf:
        for rel, content in files.items():
            zf.writestr(rel, content)
    return out


def case_files(directory: Path, prefix: str, suffix: str):
    return sorted(p for p in directory.glob(f"{prefix}*{suffix}")
                  if p.is_file())


def readme(title: str, expected: str, source: str) -> str:
    return (f"# {title}\n\n"
            f"- 用例来源：`{source}`\n"
            f"- 期望发现（基准口径）：{expected}\n"
            f"- 用途：上传平台「框架测试」项目对应条目，验证页面发现数与基准期望对齐。\n"
            f"- 含 Safe 负样本（期望 0 误报）。\n")


def build_go():
    """每个用例独立子目录（同 package 多文件的类型重名不影响 worker 解析，
    但独立目录最稳）。根放 go.mod（缺 go.mod 会触发 GO_MODULE_NOT_FOUND 降级）。"""
    mapping = {"gin": "Gin", "echo": "Echo", "beego": "Beego"}
    for fw, prefix in mapping.items():
        files = {"go.mod": f"module example.com/benchmark/{fw}\n\ngo 1.22\n"}
        vuln = 0
        for p in case_files(MULTILANG / "go" / "cases", prefix, ".go"):
            files[f"{p.stem}/main.go"] = read(p)
            vuln += "Vuln" in p.stem
        files["README.md"] = readme(
            f"Go {fw} 基准工程", f"{vuln}（{vuln} 个 Vuln 用例 + {len(files) - vuln - 2} 个 Safe 负样本）",
            "multilang-frameworks/go/cases")
        yield write_zip(f"go-{fw}-benchmark", files), f"go-{fw}", vuln


def build_node():
    mapping = {"express": "Express", "koa": "Koa", "fastify": "Fastify"}
    for fw, prefix in mapping.items():
        files = {"package.json": json.dumps(
            {"name": f"benchmark-node-{fw}", "version": "1.0.0", "private": True,
             "dependencies": {fw: "^4"} if fw == "express" else {fw: "^2"}}, indent=2) + "\n"}
        vuln = 0
        for p in case_files(MULTILANG / "node" / "cases", prefix, ".js"):
            files[p.name] = read(p)
            vuln += "Vuln" in p.stem
        files["README.md"] = readme(
            f"Node {fw} 基准工程", f"{vuln}（{vuln} 个 Vuln 用例 + {len(files) - vuln - 2} 个 Safe 负样本）",
            "multilang-frameworks/node/cases")
        yield write_zip(f"node-{fw}-benchmark", files), f"node-{fw}", vuln


def build_csharp():
    files = {}
    vuln = 0
    for p in case_files(MULTILANG / "csharp" / "cases", "AspNet", ".cs"):
        files[p.name] = read(p)
        vuln += "Vuln" in p.stem
    files["README.md"] = readme(
        "ASP.NET Core 基准工程", f"{vuln}（{vuln} 个 Vuln 用例 + {len(files) - vuln - 1} 个 Safe 负样本）",
        "multilang-frameworks/csharp/cases")
    yield write_zip("csharp-aspnet-benchmark", files), "csharp-aspnet", vuln


def build_php():
    mapping = {"thinkphp": ("ThinkPHP", "topthink/framework"),
               "laravel": ("Laravel", "laravel/framework")}
    for fw, (label, pkg) in mapping.items():
        files = {"composer.json": json.dumps(
            {"name": f"benchmark/php-{fw}", "type": "project", "require": {pkg: "^8.0"}},
            indent=2) + "\n"}
        expected = 0
        samples = 0
        for label_file in sorted(PHP_DATASETS.glob("*/label.json")):
            data = json.loads(read(label_file))
            if data.get("framework") != fw:
                continue
            if not data.get("countsTowardMetrics", True):
                continue  # 非 口径样本（如 tp5 CVE gadget，需专用开关）不入包
            code = label_file.parent / "code.php"
            if not code.exists():
                for entry in data.get("entryFiles", []):
                    alt = label_file.parent / entry
                    if alt.exists():
                        code = alt
                        break
            if not code.exists():
                continue
            files[f"cases/{data['sampleId']}/code.php"] = read(code)
            expected += len(data.get("expectedFindings", []))
            samples += 1
        files["README.md"] = readme(
            f"PHP {label} 基准工程", f"{expected}（{samples} 个 口径样本，含负样本）",
            "eval/php-sast/datasets")
        yield write_zip(f"php-{fw}-benchmark", files), f"php-{fw}", expected


POM = """<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0"
         xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
         xsi:schemaLocation="http://maven.apache.org/POM/4.0.0 http://maven.apache.org/xsd/maven-4.0.0.xsd">
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.benchmark</groupId>
  <artifactId>{artifact}</artifactId>
  <version>1.0.0</version>
  <packaging>jar</packaging>
</project>
"""


def build_java():
    # 平台项目名 → java-frameworks-stat 用例文件前缀（Servlet/Jsp 无平台项目，不入包）
    mapping = {"struts2": "Struts", "solon": "Solon", "jaxrs": "Jaxrs", "jfinal": "Jfinal",
               "netty": "Netty", "vertx": "Vertx", "springmvc": "Spring", "dubbo": "Dubbo"}
    for fw, prefix in mapping.items():
        files = {}
        vuln = 0
        for p in case_files(JAVA_STAT, prefix, ".java"):
            files[f"src/main/java/{p.name}"] = read(p)
            vuln += "Vuln" in p.stem
        files["pom.xml"] = POM.format(artifact=f"benchmark-{fw}")
        files["README.md"] = readme(
            f"Java {fw} 基准工程",
            f"{vuln} 个 Vuln 用例（注意：java-frameworks-stat 为进程内统计引擎口径，"
            f"平台内置引擎/高精度引擎的发现数仅供量级对照）",
            "java-frameworks-stat/cases")
        yield write_zip(f"java-{fw}-benchmark", files), f"java-{fw}", vuln


def main():
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    rows = []
    for builder in (build_go, build_node, build_csharp, build_php, build_java):
        for path, name, expected in builder():
            rows.append((name, path.name, path.stat().st_size, expected))
    print(f"{'工程':<22}{'zip':<36}{'大小':>10}{'期望发现':>8}")
    for name, zname, size, expected in rows:
        print(f"{name:<22}{zname:<36}{size:>10}{expected:>8}")
    print(f"\n共 {len(rows)} 个 zip → {OUT_DIR}")


if __name__ == "__main__":
    main()
