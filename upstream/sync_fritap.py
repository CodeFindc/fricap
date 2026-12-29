#!/usr/bin/env python3
"""Sync upstream fkie-cad/friTap agent bundles, patterns, attribution data, and tcpdump binary."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import urllib.error
import urllib.request
from pathlib import Path

DEFAULT_REF = "v2.6.5"
REPO = "fkie-cad/friTap"
ROOT_DIR = Path(__file__).resolve().parent.parent
OUT_DIR = ROOT_DIR / "assets" / "fritap"

# (repo_path, local_filename, optional)
ASSET_MAP: list[tuple[str, str, bool]] = [
    ("friTap/fritap_agent.js", "fritap_agent.js", False),
    ("friTap/fritap_memscan.js", "fritap_memscan.js", False),
    ("friTap/patterns/default_patterns.json", "default_patterns.json", False),
    ("friTap/patterns/default_mtproto.json", "default_mtproto.json", True),
    ("friTap/analysis/attribution/data/sdk_signatures.json", "sdk_signatures.json", False),
    ("friTap/analysis/attribution/data/trackers.json", "trackers.json", False),
    ("friTap/analysis/attribution/data/public_suffix_list.dat", "public_suffix_list.dat", False),
    ("friTap/assets/tcpdump_binaries/tcpdump_arm64_android", "tcpdump_arm64_android", True),
    ("friTap/assets/tcpdump_binaries/tcpdump_x86_64_android", "tcpdump_x86_64_android", True),
    ("friTap/constants.py", "constants.py.ref", False),
]


def download(url: str, dest: Path) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "fricap-sync/0.1"})
    with urllib.request.urlopen(req, timeout=60) as resp:
        data = resp.read()
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(data)
    return data


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ref", default=DEFAULT_REF, help="Git ref/tag in fkie-cad/friTap")
    parser.add_argument("--out", type=Path, default=OUT_DIR, help="Output directory")
    parser.add_argument("--expected-abi", type=int, default=3, help="Expected AGENT_ABI_VERSION (2 or 3 supported)")
    args = parser.parse_args()

    out_dir: Path = args.out
    out_dir.mkdir(parents=True, exist_ok=True)

    manifest: dict[str, object] = {
        "repo": REPO,
        "ref": args.ref,
        "files": {},
    }

    for repo_path, local_name, optional in ASSET_MAP:
        url = f"https://raw.githubusercontent.com/{REPO}/{args.ref}/{repo_path}"
        dest = out_dir / local_name
        try:
            print(f"[sync] {repo_path} -> {local_name} ...", flush=True)
            data = download(url, dest)
            sha = hashlib.sha256(data).hexdigest()
            manifest["files"][local_name] = {
                "repo_path": repo_path,
                "size": len(data),
                "sha256": sha,
            }
            print(f"       OK ({len(data):,} bytes, sha256={sha[:12]})", flush=True)
        except urllib.error.HTTPError as exc:
            if optional and exc.code == 404:
                print(f"       SKIP (optional asset missing: {exc})", flush=True)
                continue
            print(f"       ERROR downloading {url}: {exc}", file=sys.stderr)
            return 1

    # Detect AGENT_ABI_VERSION from constants.py.ref and verify against fritap_agent.js
    constants_path = out_dir / "constants.py.ref"
    constants_text = constants_path.read_text(encoding="utf-8", errors="replace")
    m = re.search(r"^AGENT_ABI_VERSION\s*=\s*(\d+)", constants_text, re.MULTILINE)
    if not m:
        print("[sync] ERROR: AGENT_ABI_VERSION not found in constants.py", file=sys.stderr)
        return 1
    abi = int(m.group(1))
    manifest["agent_abi_version"] = abi
    print(f"[sync] Detected upstream AGENT_ABI_VERSION = {abi}", flush=True)
    if abi < 2:
        print(f"[sync] ERROR: Upstream ABI {abi} < 2 (unsupported)", file=sys.stderr)
        return 1
    if abi != args.expected_abi:
        print(
            f"[sync] WARN: Expected ABI {args.expected_abi}, got {abi}. "
            "fricap-frida supports ABI 2 & 3 seamlessly.",
            flush=True,
        )

    # Sanity-check compiled agent bundle contains core handshake markers
    agent_text = (out_dir / "fritap_agent.js").read_text(encoding="utf-8", errors="replace")
    for marker in ("config_batch", "antiroot", "gracefulDetach", "platform_report"):
        if marker not in agent_text:
            print(f"[sync] ERROR: Expected marker '{marker}' missing from fritap_agent.js", file=sys.stderr)
            return 1
    manifest["has_agent_ready"] = "agent_ready" in agent_text
    if manifest["has_agent_ready"]:
        print("[sync] Agent bundle supports agent_ready gating", flush=True)
    else:
        print("[sync] Note: agent_ready marker not found in this ref (using fallback resume timer)", flush=True)

    # Also validate JSON assets parse cleanly
    for name in ("default_patterns.json", "sdk_signatures.json", "trackers.json"):
        p = out_dir / name
        if p.exists():
            json.loads(p.read_text(encoding="utf-8"))

    # Remove constants reference file after verification (keep metadata in manifest.json)
    constants_path.unlink(missing_ok=True)
    manifest["files"].pop("constants.py.ref", None)

    manifest_path = out_dir / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(f"[sync] Done! Wrote {manifest_path}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
