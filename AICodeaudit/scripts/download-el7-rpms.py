#!/usr/bin/env python3
"""Download CentOS 7 (glibc 2.17) x86_64 offline RPM closures without Docker."""
from __future__ import annotations

import gzip
import hashlib
import os
import shutil
import sys
import tempfile
import urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path

PROXY = os.environ.get("https_proxy") or os.environ.get("HTTPS_PROXY") or "http://127.0.0.1:7891"
ARCH = "x86_64"
NS = {"c": "http://linux.duke.edu/metadata/common", "r": "http://linux.duke.edu/metadata/rpm", "repo": "http://linux.duke.edu/metadata/repo"}

REPOS = [
    ("base", "https://vault.centos.org/7.9.2009/os/x86_64"),
    ("updates", "https://vault.centos.org/7.9.2009/updates/x86_64"),
    ("extras", "https://vault.centos.org/7.9.2009/extras/x86_64"),
    ("epel", "https://archives.fedoraproject.org/pub/archive/epel/7/x86_64"),
]

RUNTIME_PKGS = [
    "java-1.8.0-openjdk-headless",
    "curl",
    "git",
    "nginx",
    "iproute",
    "nmap-ncat",
    "postgresql-server",
    "postgresql-contrib",
    "redis",
    "ca-certificates",
    "openssl",
    "tar",
    "which",
    "procps-ng",
    "net-tools",
    # Companions required when yum localinstall updates shared libs on a live el7 root
    "fipscheck",
    "rpm-python",
    "rpm-build-libs",
    "libxml2-python",
]

SQUID_PKGS = ["squid"]


def opener() -> urllib.request.OpenerDirector:
    handlers = []
    if PROXY:
        handlers.append(urllib.request.ProxyHandler({"http": PROXY, "https": PROXY}))
    return urllib.request.build_opener(*handlers)


OP = opener()


def fetch(url: str, dest: Path | None = None) -> bytes:
    """Download via curl with retries (more reliable through local proxies)."""
    import subprocess

    final = dest
    if final is None:
        fd, name = tempfile.mkstemp(prefix="el7-fetch-")
        os.close(fd)
        final = Path(name)
        cleanup_final = True
    else:
        final.parent.mkdir(parents=True, exist_ok=True)
        cleanup_final = False
    part = final.with_suffix(final.suffix + ".part")

    env = os.environ.copy()
    if PROXY:
        env["http_proxy"] = PROXY
        env["https_proxy"] = PROXY
        env["HTTP_PROXY"] = PROXY
        env["HTTPS_PROXY"] = PROXY
    cmd = [
        "curl",
        "-fL",
        "--retry",
        "8",
        "--retry-delay",
        "2",
        "--retry-all-errors",
        "--connect-timeout",
        "30",
        "--max-time",
        "600",
        "-A",
        "AICodeaudit-el7-packager/1.0",
        "-o",
        str(part),
        url,
    ]
    last_err: Exception | None = None
    for attempt in range(1, 6):
        try:
            subprocess.run(cmd, check=True, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
            part.replace(final)
            data = final.read_bytes()
            if cleanup_final:
                final.unlink(missing_ok=True)
            return data
        except Exception as exc:  # noqa: BLE001
            last_err = exc
            print(f"[WARN] fetch retry {attempt}/5: {url} ({exc})", flush=True)
    raise RuntimeError(f"download failed: {url}: {last_err}")


def load_primary(repo_url: str) -> ET.Element:
    repomd = ET.fromstring(fetch(f"{repo_url}/repodata/repomd.xml"))
    href = None
    for data in repomd.findall("repo:data", NS):
        if data.get("type") == "primary":
            loc = data.find("repo:location", NS)
            if loc is not None:
                href = loc.get("href")
                break
    if not href:
        raise RuntimeError(f"primary metadata missing for {repo_url}")
    raw = fetch(f"{repo_url}/{href}")
    if href.endswith(".gz"):
        raw = gzip.decompress(raw)
    return ET.fromstring(raw)


def pkg_key(name: str, arch: str) -> str:
    return f"{name}.{arch}"


class Index:
    def __init__(self) -> None:
        self.by_name: dict[str, list[dict]] = {}
        self.provides: dict[str, list[dict]] = {}

    def add(self, pkg: dict) -> None:
        self.by_name.setdefault(pkg["name"], []).append(pkg)
        for p in pkg["provides"]:
            self.provides.setdefault(p, []).append(pkg)

    def best(self, name: str) -> dict | None:
        cands = [p for p in self.by_name.get(name, []) if p["arch"] in (ARCH, "noarch")]
        if not cands:
            return None
        cands.sort(key=lambda p: (p["epoch"], p["ver"], p["rel"]))
        return cands[-1]


def parse_packages(primary: ET.Element, repo_url: str) -> list[dict]:
    out = []
    for pkg in primary.findall("c:package", NS):
        if pkg.get("type") != "rpm":
            continue
        name = pkg.findtext("c:name", default="", namespaces=NS)
        arch = pkg.findtext("c:arch", default="", namespaces=NS)
        ver_el = pkg.find("c:version", NS)
        loc = pkg.find("c:location", NS)
        checksum = pkg.find("c:checksum", NS)
        fmt = pkg.find("c:format", NS)
        provides = []
        requires = []
        if fmt is not None:
            for ent in fmt.findall("r:provides/r:entry", NS):
                n = ent.get("name")
                if n:
                    provides.append(n)
            for ent in fmt.findall("r:requires/r:entry", NS):
                if ent.get("pre") == "1":
                    # keep pre-reqs too; yum installs them
                    pass
                n = ent.get("name")
                if not n:
                    continue
                # skip rich/boolean and file-like weak markers handled later
                if n.startswith("("):
                    continue
                requires.append(n)
        if not name or loc is None:
            continue
        provides.append(name)
        provides.append(pkg_key(name, arch))
        out.append(
            {
                "name": name,
                "arch": arch,
                "epoch": (ver_el.get("epoch") if ver_el is not None else "0") or "0",
                "ver": ver_el.get("ver") if ver_el is not None else "",
                "rel": ver_el.get("rel") if ver_el is not None else "",
                "href": loc.get("href"),
                "url": f"{repo_url}/{loc.get('href')}",
                "checksum": checksum.text if checksum is not None else "",
                "checksum_type": checksum.get("type") if checksum is not None else "",
                "provides": provides,
                "requires": requires,
                "filename": Path(loc.get("href") or "").name,
            }
        )
    return out


def build_index(repos: list[tuple[str, str]]) -> Index:
    idx = Index()
    for name, url in repos:
        print(f"[INFO] loading repo metadata: {name}", flush=True)
        primary = load_primary(url)
        pkgs = parse_packages(primary, url)
        print(f"[INFO]   {name}: {len(pkgs)} packages", flush=True)
        for p in pkgs:
            idx.add(p)
    return idx


def resolve(idx: Index, seeds: list[str]) -> list[dict]:
    selected: dict[str, dict] = {}
    queue = list(seeds)
    missing: set[str] = set()

    while queue:
        req = queue.pop(0)
        if req.startswith("/") or req.startswith("config(") or req.startswith("rpmlib("):
            continue
        # already satisfied?
        satisfied = False
        for p in selected.values():
            if req in p["provides"] or req == p["name"] or req == pkg_key(p["name"], p["arch"]):
                satisfied = True
                break
        if satisfied:
            continue
        pkg = idx.best(req)
        if pkg is None:
            # try provide lookup
            cands = [p for p in idx.provides.get(req, []) if p["arch"] in (ARCH, "noarch")]
            if not cands:
                missing.add(req)
                continue
            cands.sort(key=lambda p: (p["epoch"], p["ver"], p["rel"]))
            pkg = cands[-1]
        key = f"{pkg['name']}-{pkg['ver']}-{pkg['rel']}.{pkg['arch']}"
        if key in selected:
            continue
        selected[key] = pkg
        queue.extend(pkg["requires"])

    if missing:
        soft = {m for m in missing if m.startswith(("/", "perl(", "lib"))}
        hard = missing - soft
        if hard:
            print(f"[WARN] unresolved requires ({len(hard)}): " + ", ".join(sorted(list(hard))[:30]), flush=True)
    return list(selected.values())


def download_pkg(pkg: dict, out_dir: Path) -> None:
    dest = out_dir / pkg["filename"]
    if dest.exists() and dest.stat().st_size > 0:
        return
    print(f"[INFO] download {pkg['filename']}", flush=True)
    fetch(pkg["url"], dest)


def write_simple_repo(out_dir: Path) -> None:
    # createrepo not required for yum localinstall of *.rpm; keep a marker
    (out_dir / ".aicodeaudit-el7-ready").write_text("1\n", encoding="utf-8")


def download_set(idx: Index, seeds: list[str], out_dir: Path) -> int:
    if out_dir.exists():
        for old in out_dir.glob("*.rpm"):
            old.unlink()
        for old in out_dir.glob("*.i686.rpm"):
            old.unlink()
    out_dir.mkdir(parents=True, exist_ok=True)
    pkgs = resolve(idx, seeds)
    # drop i686
    pkgs = [p for p in pkgs if p["arch"] in (ARCH, "noarch")]
    print(f"[INFO] resolved {len(pkgs)} rpms -> {out_dir}", flush=True)
    for p in pkgs:
        download_pkg(p, out_dir)
    # remove any i686 that snuck in
    for bad in out_dir.glob("*.i686.rpm"):
        bad.unlink()
    write_simple_repo(out_dir)
    return len(list(out_dir.glob("*.rpm")))


def download_mysql(out_dir: Path) -> int:
    """Download MySQL 8.0 community server closure for el7 from repo.mysql.com."""
    out_dir.mkdir(parents=True, exist_ok=True)
    for old in out_dir.glob("*.rpm"):
        old.unlink()
    base = "https://repo.mysql.com/yum/mysql-8.0-community/el/7/x86_64"
    print("[INFO] loading MySQL el7 repo metadata", flush=True)
    primary = load_primary(base)
    idx = Index()
    for p in parse_packages(primary, base):
        idx.add(p)
    # also need common deps from centos (libaio, numactl-libs, etc.) — pull via main index later
    seeds = ["mysql-community-server", "mysql-community-client", "mysql-community-common", "mysql-community-libs", "mysql-community-client-plugins", "mysql-community-icu-data-files"]
    pkgs = resolve(idx, seeds)
    pkgs = [p for p in pkgs if p["arch"] in (ARCH, "noarch") and p["name"].startswith("mysql-")]
    for p in pkgs:
        download_pkg(p, out_dir)
    return len(list(out_dir.glob("*.rpm")))


def main() -> int:
    root = Path(__file__).resolve().parents[1]
    tp = Path(os.environ.get("THIRD_PARTY_DIR", root / "third-party"))
    runtime_dir = tp / "runtime-el7-x86_64" / "rpms"
    mysql_dir = tp / "mysql-el7-x86_64" / "runtime-rpms"
    squid_dir = tp / "squid" / "el7-x86_64"

    print(f"[INFO] proxy={PROXY}", flush=True)
    idx = build_index(REPOS)

    n_runtime = download_set(idx, RUNTIME_PKGS, runtime_dir)
    n_squid = download_set(idx, SQUID_PKGS, squid_dir)
    n_mysql = download_mysql(mysql_dir)

    # MySQL deps from centos (libaio, numactl-libs, net-tools already maybe)
    mysql_deps = resolve(idx, ["libaio", "numactl-libs", "net-tools", "perl", "perl-Getopt-Long"])
    for p in mysql_deps:
        if p["arch"] in (ARCH, "noarch"):
            download_pkg(p, mysql_dir)

    print(f"[INFO] runtime rpms: {n_runtime}", flush=True)
    print(f"[INFO] squid rpms: {n_squid}", flush=True)
    print(f"[INFO] mysql rpms: {len(list(mysql_dir.glob('*.rpm')))}", flush=True)

    # sanity
    needed = [
        "java-1.8.0-openjdk-headless",
        "nginx",
        "postgresql-server",
        "postgresql-contrib",
        "redis",
    ]
    names = {p.name for p in runtime_dir.glob("*.rpm")}
    for prefix in needed:
        if not any(n.startswith(prefix + "-") for n in names):
            print(f"[ERR] missing runtime package prefix: {prefix}", file=sys.stderr)
            return 1
    if not any(p.name.startswith("mysql-community-server-") or p.name.startswith("mysql-server-") for p in mysql_dir.glob("*.rpm")):
        print("[ERR] missing mysql server rpm", file=sys.stderr)
        return 1
    if not any(p.name.startswith("squid-") for p in squid_dir.glob("*.rpm")):
        print("[ERR] missing squid rpm", file=sys.stderr)
        return 1
    print("[OK] el7 x86_64 offline RPMs ready", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
