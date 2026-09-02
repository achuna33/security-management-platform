#!/usr/bin/env python3
"""Pull an OCI image via registry HTTP API with curl resume, then export rootfs tar.gz."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from urllib.parse import urlparse

PROXY = os.environ.get("https_proxy") or os.environ.get("HTTPS_PROXY") or "http://127.0.0.1:7891"


def run(cmd: list[str], check: bool = True) -> subprocess.CompletedProcess:
    env = os.environ.copy()
    if PROXY:
        env["http_proxy"] = PROXY
        env["https_proxy"] = PROXY
        env["HTTP_PROXY"] = PROXY
        env["HTTPS_PROXY"] = PROXY
    return subprocess.run(cmd, check=check, env=env, capture_output=True, text=True)


def curl_json(url: str, headers: list[str] | None = None) -> dict:
    cmd = ["curl", "-fsSL", "--retry", "8", "--retry-delay", "2", "--retry-all-errors", url]
    for h in headers or []:
        cmd.extend(["-H", h])
    p = run(cmd)
    return json.loads(p.stdout)


def curl_file(url: str, dest: Path, headers: list[str] | None = None, expected_size: int | None = None) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    part = dest.with_suffix(dest.suffix + ".part")
    # Drop tiny/invalid partials (often 401 JSON bodies)
    if part.exists() and part.stat().st_size < 1024:
        part.unlink(missing_ok=True)
    if expected_size and part.exists() and part.stat().st_size >= expected_size:
        part.replace(dest)
        return

    env = os.environ.copy()
    if PROXY:
        env["http_proxy"] = PROXY
        env["https_proxy"] = PROXY
        env["HTTP_PROXY"] = PROXY
        env["HTTPS_PROXY"] = PROXY

    for attempt in range(1, 10):
        cmd = [
            "curl",
            "-fL",
            "--retry",
            "5",
            "--retry-delay",
            "2",
            "--retry-all-errors",
            "--connect-timeout",
            "30",
            "--max-time",
            "0",
            "-o",
            str(part),
            url,
        ]
        # Only resume when we already have a meaningful partial
        if part.exists() and part.stat().st_size > 1024 * 1024:
            cmd[1:1] = ["-C", "-"]
        for h in headers or []:
            cmd.extend(["-H", h])
        try:
            subprocess.run(cmd, check=True, env=env, capture_output=True, text=True)
            if expected_size and part.stat().st_size < expected_size * 0.98:
                raise RuntimeError(f"short download: {part.stat().st_size} < {expected_size}")
            part.replace(dest)
            return
        except Exception as exc:  # noqa: BLE001
            print(f"[WARN] curl {attempt}/9 {dest.name}: {exc}", flush=True)
            # If 401/corrupt, wipe partial and retry fresh
            if part.exists() and part.stat().st_size < 1024 * 1024:
                part.unlink(missing_ok=True)
            # refresh token hint: caller may pass new headers on next loop if needed
    raise RuntimeError(f"failed to download {url}")


def parse_ref(ref: str) -> tuple[str, str, str]:
    if "/" not in ref:
        raise ValueError(ref)
    if ref.count("/") == 1:
        registry, rest = "docker.io", ref
    else:
        registry, rest = ref.split("/", 1)
    if ":" in rest:
        repo, tag = rest.rsplit(":", 1)
    else:
        repo, tag = rest, "latest"
    if registry == "docker.io" and "/" not in repo:
        repo = f"library/{repo}"
    return registry, repo, tag


def auth_token(registry: str, repo: str) -> str | None:
    if registry in ("docker.io", "registry-1.docker.io"):
        url = f"https://auth.docker.io/token?service=registry.docker.io&scope=repository:{repo}:pull"
        data = curl_json(url)
        return data.get("token")
    candidates = [
        f"https://{registry}/auth/token?service={registry}&scope=repository:{repo}:pull",
        f"https://{registry}/v2/auth?service={registry}&scope=repository:{repo}:pull",
    ]
    for url in candidates:
        try:
            data = curl_json(url)
            if data.get("token") or data.get("access_token"):
                return data.get("token") or data.get("access_token")
        except Exception:
            continue
    return None


def registry_base(registry: str) -> str:
    if registry in ("docker.io", "registry-1.docker.io"):
        return "https://registry-1.docker.io"
    if registry.startswith("http"):
        return registry
    return f"https://{registry}"


def pull_and_export(ref: str, out_gz: Path) -> None:
    registry, repo, tag = parse_ref(ref)
    base = registry_base(registry)

    def headers_now() -> list[str]:
        token = auth_token(registry, repo)
        h = [
            "Accept: application/vnd.docker.distribution.manifest.v2+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.oci.image.index.v1+json"
        ]
        if token:
            h.append(f"Authorization: Bearer {token}")
        return h

    print(f"[INFO] manifest {registry}/{repo}:{tag}", flush=True)
    manifest = curl_json(f"{base}/v2/{repo}/manifests/{tag}", headers_now())
    # handle index
    if manifest.get("mediaType", "").endswith("manifest.list.v2+json") or manifest.get("mediaType", "").endswith("image.index.v1+json") or "manifests" in manifest:
        chosen = None
        for m in manifest.get("manifests", []):
            plat = m.get("platform") or {}
            if plat.get("architecture") == "amd64" and plat.get("os") == "linux":
                chosen = m
                break
        if not chosen:
            raise RuntimeError("no linux/amd64 manifest")
        digest = chosen["digest"]
        manifest = curl_json(f"{base}/v2/{repo}/manifests/{digest}", headers_now())

    layers = manifest.get("layers") or []
    config = manifest.get("config")
    if not layers:
        raise RuntimeError(f"no layers in manifest: {manifest.keys()}")

    cache_root = Path(os.environ.get(
        "OCI_BLOB_CACHE",
        str(Path(__file__).resolve().parents[1] / "third-party" / ".build-cache" / "oci-blobs"),
    ))
    blobs = cache_root / registry.replace("/", "_") / repo.replace("/", "_")
    blobs.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix="oci-pull-"))
    print(f"[INFO] {len(layers)} layers; blob cache={blobs}", flush=True)

    def fetch_blob(digest: str, dest: Path, size: int | None = None) -> None:
        if dest.exists() and dest.stat().st_size > 0 and (not size or dest.stat().st_size >= size * 0.98):
            return
        url = f"{base}/v2/{repo}/blobs/{digest}"
        # refresh bearer token for every blob (avoids mid-pull 401)
        h = []
        token = auth_token(registry, repo)
        if token:
            h.append(f"Authorization: Bearer {token}")
        curl_file(url, dest, h, expected_size=size)

    if config:
        cfg_digest = config["digest"]
        cfg_path = blobs / cfg_digest.replace(":", "_")
        print(f"[INFO] config {cfg_digest}", flush=True)
        fetch_blob(cfg_digest, cfg_path, config.get("size"))

    layer_files = []
    for i, layer in enumerate(layers, 1):
        digest = layer["digest"]
        path = blobs / digest.replace(":", "_")
        print(f"[INFO] layer {i}/{len(layers)} {digest} ({layer.get('size', '?')} bytes)", flush=True)
        fetch_blob(digest, path, layer.get("size"))
        layer_files.append((path, layer.get("mediaType", "")))

    # assemble rootfs by extracting layers in order
    rootfs = work / "rootfs"
    rootfs.mkdir()
    for path, media in layer_files:
        print(f"[INFO] extract {path.name}", flush=True)
        magic = path.read_bytes()[:2]
        cmd = ["tar"]
        # Prefer GNU tar if available (better hardlink / whiteout handling on macOS)
        if Path("/opt/homebrew/bin/gtar").exists():
            cmd = ["/opt/homebrew/bin/gtar"]
        elif Path("/usr/local/bin/gtar").exists():
            cmd = ["/usr/local/bin/gtar"]
        if magic == b"\x1f\x8b" or "gzip" in media:
            cmd += ["-xzf", str(path), "-C", str(rootfs)]
        else:
            cmd += ["-xf", str(path), "-C", str(rootfs)]
        # Do not fail on IDE metadata / hardlink edge cases; Dify runtime files still extract.
        result = subprocess.run(cmd, capture_output=True, text=True)
        if result.returncode != 0:
            print(f"[WARN] tar warnings/errors (continuing): {result.stderr[-400:]}", flush=True)
        for wo in list(rootfs.rglob(".wh.*")):
            target = wo.parent / wo.name[len(".wh.") :]
            if wo.name == ".wh..wh..opq":
                wo.unlink(missing_ok=True)
                continue
            if target.exists() or target.is_symlink():
                if target.is_dir() and not target.is_symlink():
                    subprocess.run(["rm", "-rf", str(target)], check=False)
                else:
                    target.unlink(missing_ok=True)
            wo.unlink(missing_ok=True)

    out_gz.parent.mkdir(parents=True, exist_ok=True)
    tmp_tar = work / "rootfs.tar"
    subprocess.run(["tar", "-cf", str(tmp_tar), "-C", str(rootfs), "."], check=True)
    size = tmp_tar.stat().st_size
    print(f"[INFO] rootfs.tar size={size}", flush=True)
    if size < 5_000_000:
        raise RuntimeError("rootfs too small")
    with open(out_gz, "wb") as fh:
        subprocess.run(["gzip", "-1", "-c", str(tmp_tar)], check=True, stdout=fh)
    print(f"[OK] wrote {out_gz} ({out_gz.stat().st_size} bytes)", flush=True)
    subprocess.run(["rm", "-rf", str(work)], check=False)


def main() -> int:
    if len(sys.argv) != 3:
        print(f"usage: {sys.argv[0]} <image-ref> <out.tar.gz>", file=sys.stderr)
        return 2
    pull_and_export(sys.argv[1], Path(sys.argv[2]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
