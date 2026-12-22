"""Prepare a Roblox update from the Credoxy API and RDD/CDN mirrors.

Fetches `hyperion.hpp` and `payload.7z` from offsets.credosdev.lol, extracts
and verifies `payload.bin`, downloads the matching WindowsPlayer deployment
from Roblox's CDN mirrors (the same setup buckets RDD uses), and extracts the
packed `RobloxPlayerBeta.exe`.

The script is safe to run when no update artifacts are available yet: it
writes `ready=false` and exits 0 so the caller can retry on the next schedule.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request
import zipfile
from pathlib import Path

API_BASE = "https://offsets.credosdev.lol"
CLIENTSETTINGS = "https://clientsettings.roblox.com/v2/client-version/WindowsPlayer"
CDN_HOSTS = [
    "https://setup.rbxcdn.com",
    "https://setup-cfly.rbxcdn.com",
    "https://setup-aws.rbxcdn.com",
    "https://setup-ak.rbxcdn.com",
]
USER_AGENT = "puhh-updater/1.0"


def log(msg: str) -> None:
    print(msg, flush=True)


def version_tuple(value: str) -> tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"\d+", value))


def request(url: str, headers: dict[str, str] | None = None, method: str = "GET",
            timeout: int = 60, retries: int = 3):
    hdrs = {"User-Agent": USER_AGENT}
    if headers:
        hdrs.update(headers)
    last_error: Exception | None = None
    for attempt in range(retries):
        req = urllib.request.Request(url, headers=hdrs, method=method)
        try:
            return urllib.request.urlopen(req, timeout=timeout)
        except urllib.error.HTTPError as exc:
            if exc.code in (400, 401, 403, 404):
                body = exc.read().decode("utf-8", errors="replace")[:200]
                raise RuntimeError(f"HTTP {exc.code} for {url}: {body}") from exc
            last_error = exc
        except Exception as exc:
            last_error = exc
        time.sleep(1.5 * (attempt + 1))
    raise RuntimeError(f"request failed for {url}: {last_error}")


def get_json(url: str, headers: dict[str, str] | None = None):
    with request(url, headers=headers, timeout=45) as resp:
        return json.loads(resp.read().decode("utf-8"))


def download(url: str, dst: Path, headers: dict[str, str] | None = None,
             timeout: int = 300) -> int:
    dst.parent.mkdir(parents=True, exist_ok=True)
    part = dst.with_name(dst.name + ".part")
    hdrs = {"User-Agent": USER_AGENT}
    if headers:
        hdrs.update(headers)
    log(f"    GET {url}")
    with request(url, headers=headers, timeout=timeout, retries=3) as resp, open(part, "wb") as out:
        total = 0
        last_report = 0
        while True:
            chunk = resp.read(1024 * 1024)
            if not chunk:
                break
            out.write(chunk)
            total += len(chunk)
            if total - last_report >= 16 * 1024 * 1024:
                log(f"      {total // (1024 * 1024)} MB")
                last_report = total
    part.replace(dst)
    log(f"    saved {dst.name} ({total:,} bytes)")
    return total


def file_hash(path: Path, algorithm: str = "sha256") -> str:
    h = hashlib.new(algorithm)
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def parse_manifest(text: str, package: str) -> dict | None:
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    for idx, line in enumerate(lines):
        if line.lower() == package.lower() and idx + 2 < len(lines):
            return {"md5": lines[idx + 1].lower(), "size": int(lines[idx + 2])}
    return None


def url_available(url: str) -> bool:
    try:
        with request(url, method="HEAD", timeout=25, retries=1):
            return True
    except Exception:
        pass
    try:
        with request(url, headers={"Range": "bytes=0-0"}, timeout=25, retries=1):
            return True
    except Exception:
        return False


def probe_rdd(upload: str) -> dict | None:
    """Resolve RobloxApp.zip from the deployment manifest (RDD-style)."""
    for host in CDN_HOSTS:
        manifest_url = f"{host}/{upload}-rbxPkgManifest.txt"
        try:
            with request(manifest_url, timeout=30, retries=1) as resp:
                manifest = resp.read().decode("utf-8", errors="replace")
            entry = parse_manifest(manifest, "RobloxApp.zip")
            if entry:
                return {
                    "host": host,
                    "url": f"{host}/{upload}-RobloxApp.zip",
                    "md5": entry["md5"],
                }
        except Exception:
            pass
        zip_url = f"{host}/{upload}-RobloxApp.zip"
        if url_available(zip_url):
            return {"host": host, "url": zip_url, "md5": ""}
    return None


def extract_payload(archive: Path, dest: Path) -> Path:
    dest.mkdir(parents=True, exist_ok=True)
    tar = shutil.which("tar")
    if tar:
        subprocess.run([tar, "-xf", str(archive), "-C", str(dest)], capture_output=True)
        found = next(dest.rglob("payload.bin"), None)
        if found:
            return found
    seven = shutil.which("7z") or shutil.which("7za")
    if not seven:
        for cand in (r"C:\Program Files\7-Zip\7z.exe", r"C:\Program Files (x86)\7-Zip\7z.exe"):
            if Path(cand).is_file():
                seven = cand
                break
    if seven:
        subprocess.run([seven, "x", "-y", f"-o{dest}", str(archive)], capture_output=True)
        found = next(dest.rglob("payload.bin"), None)
        if found:
            return found
    try:
        import py7zr
        with py7zr.SevenZipFile(archive, mode="r") as z:
            z.extractall(dest)
        found = next(dest.rglob("payload.bin"), None)
        if found:
            return found
    except ImportError:
        pass
    raise RuntimeError(f"could not extract payload.bin from {archive}")


def extract_live_exe(zip_path: Path, out_path: Path) -> Path:
    with zipfile.ZipFile(zip_path) as z:
        matches = [n for n in z.namelist() if Path(n).name.lower() == "robloxplayerbeta.exe"]
        if not matches:
            raise RuntimeError(f"RobloxPlayerBeta.exe not found in {zip_path}")
        with z.open(matches[0]) as src, open(out_path, "wb") as dst:
            shutil.copyfileobj(src, dst, length=1024 * 1024)
    with open(out_path, "rb") as f:
        if f.read(2) != b"MZ":
            raise RuntimeError(f"extracted {out_path} is not a PE file")
    return out_path


def find_credoxy_assets(versions: list[dict], upload: str) -> tuple[dict | None, dict[str, dict]]:
    wanted = upload.lower()
    if not wanted.startswith("version-"):
        wanted = "version-" + wanted
    wanted_hash = wanted.removeprefix("version-")
    for item in versions:
        ver = str(item.get("version", "")).lower()
        if ver != wanted and ver.removeprefix("version-") != wanted_hash:
            continue
        files = {str(f.get("name", "")).lower(): f for f in item.get("files", [])}
        if "hyperion.hpp" in files and "payload.7z" in files:
            return item, files
    return None, {}


def write_outputs(path: str | None, values: dict[str, str]) -> None:
    if not path:
        return
    with open(path, "a", encoding="utf-8") as f:
        for key, val in values.items():
            f.write(f"{key}={val}\n")


def main() -> int:
    ap = argparse.ArgumentParser(description="Prepare Roblox update from Credoxy API + RDD")
    ap.add_argument("--current-build", default=os.environ.get("CURRENT_BUILD", ""))
    ap.add_argument("--live-build", default=os.environ.get("LIVE_BUILD", ""))
    ap.add_argument("--live-upload", default=os.environ.get("LIVE_UPLOAD", ""))
    ap.add_argument("--future-build", default=os.environ.get("FUTURE_BUILD", ""))
    ap.add_argument("--future-upload", default=os.environ.get("FUTURE_UPLOAD", ""))
    ap.add_argument("--api-key", default=os.environ.get("CREDOXY_API_KEY", ""))
    ap.add_argument("--work-dir", type=Path,
                    default=Path(os.environ.get("RUNNER_TEMP", ".")) / "roblox_update")
    ap.add_argument("--output", default=os.environ.get("GITHUB_OUTPUT", ""))
    args = ap.parse_args()

    work = args.work_dir.resolve()
    api_key = args.api_key.strip()
    if not api_key:
        log("error: CREDOXY_API_KEY is not set")
        return 2

    current_build = args.current_build.strip()
    if not current_build:
        hpp_path = Path("include/profile.hpp")
        m = re.search(r'CLIENT_BUILD\s*=\s*"([^"]+)"', hpp_path.read_text(encoding="utf-8"))
        if not m:
            log("error: cannot determine current build from include/profile.hpp")
            return 2
        current_build = m.group(1)

    live_build = args.live_build.strip()
    live_upload = args.live_upload.strip()
    if not live_build or not live_upload:
        live = get_json(CLIENTSETTINGS)
        live_build = str(live.get("version", ""))
        live_upload = str(live.get("clientVersionUpload", ""))

    raw_candidates = []
    for kind, build, upload in (
        ("future", args.future_build.strip(), args.future_upload.strip()),
        ("live", live_build, live_upload),
    ):
        if build and upload and version_tuple(build) > version_tuple(current_build):
            raw_candidates.append({"kind": kind, "build": build, "upload": upload})
    raw_candidates.sort(
        key=lambda c: (version_tuple(c["build"]), 1 if c["kind"] == "live" else 0),
        reverse=True,
    )

    if not raw_candidates:
        log(f"no newer Roblox build (current={current_build} live={live_build})")
        write_outputs(args.output, {"ready": "false"})
        return 0

    api_headers = {"Authorization": f"Bearer {api_key}", "Accept": "application/json"}
    versions = get_json(f"{API_BASE}/api/versions", headers=api_headers)

    selected = None
    credoxy_item = None
    credoxy_files = None
    rdd = None
    for cand in raw_candidates:
        item, files = find_credoxy_assets(versions, cand["upload"])
        if not item:
            log(f"credoxy: {cand['upload']} not available yet")
            continue
        probe = probe_rdd(cand["upload"])
        if not probe:
            log(f"rdd: {cand['upload']} RobloxApp.zip not available yet")
            continue
        selected = cand
        credoxy_item = item
        credoxy_files = files
        rdd = probe
        break

    if not selected or not credoxy_item or not credoxy_files or not rdd:
        log("update artifacts are not ready; will retry on the next run")
        write_outputs(args.output, {"ready": "false"})
        return 0

    upload = selected["upload"]
    log(f"target: {selected['kind']} build {selected['build']} ({upload})")
    log(f"credoxy: {credoxy_item['version']} files={len(credoxy_item.get('files', []))}")
    log(f"rdd: {rdd['host']} md5={rdd.get('md5') or 'n/a'}")

    if work.exists():
        shutil.rmtree(work)
    work.mkdir(parents=True)

    hpp_path = work / "hyperion.hpp"
    payload_archive = work / "payload.7z"
    download(f"{API_BASE}/api/download/{credoxy_item['version']}/hyperion.hpp", hpp_path, api_headers)
    download(f"{API_BASE}/api/download/{credoxy_item['version']}/payload.7z", payload_archive, api_headers)

    hpp_text = hpp_path.read_text(encoding="utf-8")
    strs = dict(re.findall(r'inline constexpr std::string_view (\w+) = "([^"]*)";', hpp_text))
    hpp_version = strs.get("client_version", "")
    hpp_build = strs.get("client_build", "")
    payload_sha = strs.get("payload_sha256", "").lower()
    if hpp_version.lower() != upload.lower().removeprefix("version-"):
        raise RuntimeError(f"hyperion client_version {hpp_version} != {upload}")
    if hpp_build != selected["build"]:
        raise RuntimeError(f"hyperion client_build {hpp_build} != {selected['build']}")
    if not re.fullmatch(r"[0-9a-f]{64}", payload_sha):
        raise RuntimeError("hyperion.hpp does not contain a valid payload_sha256")

    payload_bin = extract_payload(payload_archive, work / "payload")
    actual_payload_sha = file_hash(payload_bin, "sha256")
    if actual_payload_sha.lower() != payload_sha:
        raise RuntimeError(
            f"payload.bin sha256 mismatch: got {actual_payload_sha}, expected {payload_sha}"
        )
    log(f"payload.bin verified: {payload_bin.stat().st_size:,} bytes sha256={actual_payload_sha[:16]}...")

    zip_path = work / "RobloxApp.zip"
    downloaded = False
    last_error: Exception | None = None
    hosts = [rdd["host"]] + [h for h in CDN_HOSTS if h != rdd["host"]]
    for host in hosts:
        try:
            download(f"{host}/{upload}-RobloxApp.zip", zip_path, timeout=600)
            downloaded = True
            break
        except Exception as exc:
            last_error = exc
            log(f"    mirror failed ({host}): {exc}")
    if not downloaded:
        raise RuntimeError(f"failed to download RobloxApp.zip: {last_error}")
    if rdd.get("md5"):
        actual_md5 = file_hash(zip_path, "md5")
        if actual_md5.lower() != rdd["md5"].lower():
            raise RuntimeError(f"RobloxApp.zip md5 mismatch: got {actual_md5}, expected {rdd['md5']}")

    live_exe = extract_live_exe(zip_path, work / "RobloxPlayerBeta.exe")
    log(f"live exe: {live_exe} ({live_exe.stat().st_size:,} bytes)")

    write_outputs(args.output, {
        "ready": "true",
        "kind": selected["kind"],
        "version": hpp_version,
        "build": hpp_build,
        "upload": upload,
        "hyperion": str(hpp_path),
        "payload": str(payload_bin),
        "live_exe": str(live_exe),
        "payload_sha256": actual_payload_sha,
    })
    log("update inputs ready")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        raise SystemExit(1)
