#!/usr/bin/env python3
# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
"""Checks the cmoc-prod Artifact Registry `stable` channel and updates Dockerfile CLI pins.

Downloads `cm:stable:cm-linux-amd64.zip`, determines its exact semantic version via
`cm --version`, cross-verifies that the version-pinned `cm:<version>:cm-linux-amd64.zip`
archive has the identical SHA-256 digest, and optionally rewrites `ARG CM_CLI_VERSION`
and `ARG CM_CLI_SHA256` in `Dockerfile`. Stdlib only.
"""

import argparse
import hashlib
import os
import re
import stat
import subprocess
import sys
import tempfile
import urllib.request
import zipfile
from pathlib import Path

_AR_BASE_URL = (
    "https://artifactregistry.googleapis.com/download/v1/projects/cmoc-prod/"
    "locations/us/repositories/codemender-cli-production/files/"
    "cm%3A{tag}%3Acm-linux-amd64.zip:download?alt=media"
)
_SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_ARG_VERSION_RE = re.compile(r"^(ARG\s+CM_CLI_VERSION=)(\S+)(\s*)$", re.MULTILINE)
_ARG_SHA256_RE = re.compile(r"^(ARG\s+CM_CLI_SHA256=)(\S+)(\s*)$", re.MULTILINE)
_COMMENT_SHA_RE = re.compile(
    r"(# The download is verified against CM_CLI_SHA256 \(sha256 of the )\d+\.\d+\.\d+( linux-amd64 zip\);)"
)


def parse_semver_tuple(version: str) -> tuple[int, int, int]:
    """Parses a strict `X.Y.Z` semantic version into an integer tuple."""
    clean = (version or "").strip()
    if not _SEMVER_RE.fullmatch(clean):
        raise ValueError(f"Invalid semantic version: {version!r}")
    major, minor, patch = clean.split(".")
    return int(major), int(minor), int(patch)


def is_newer_semver(candidate: str, current: str) -> bool:
    """Returns True when `candidate` is strictly newer than `current`."""
    return parse_semver_tuple(candidate) > parse_semver_tuple(current)


def parse_cm_version(output: str) -> str:
    """Extracts strict `X.Y.Z` from `cm --version` output."""
    match = re.search(r"\b(\d+\.\d+\.\d+)\b", output or "")
    if not match:
        raise ValueError(f"Could not parse semantic version from cm --version output: {output!r}")
    return match.group(1)


def read_dockerfile_pin(dockerfile_text: str) -> tuple[str, str]:
    """Reads `(version, sha256)` from `ARG CM_CLI_VERSION` and `ARG CM_CLI_SHA256`."""
    ver_m = _ARG_VERSION_RE.search(dockerfile_text)
    sha_m = _ARG_SHA256_RE.search(dockerfile_text)
    if not ver_m or not sha_m:
        raise ValueError("Dockerfile is missing ARG CM_CLI_VERSION or ARG CM_CLI_SHA256.")
    version = ver_m.group(2).strip()
    sha256 = sha_m.group(2).strip().lower()
    parse_semver_tuple(version)
    if not _SHA256_RE.fullmatch(sha256):
        raise ValueError(f"Invalid current CM_CLI_SHA256: {sha256!r}")
    return version, sha256


def update_dockerfile_pin(dockerfile_text: str, new_version: str, new_sha256: str) -> str:
    """Returns updated Dockerfile contents with validated `CM_CLI_VERSION` and `CM_CLI_SHA256`."""
    parse_semver_tuple(new_version)
    clean_sha = (new_sha256 or "").strip().lower()
    if not _SHA256_RE.fullmatch(clean_sha):
        raise ValueError(f"Invalid SHA-256 digest: {new_sha256!r}")

    updated, ver_count = _ARG_VERSION_RE.subn(rf"\g<1>{new_version}\g<3>", dockerfile_text, count=1)
    updated, sha_count = _ARG_SHA256_RE.subn(rf"\g<1>{clean_sha}\g<3>", updated, count=1)
    if ver_count != 1 or sha_count != 1:
        raise ValueError("Could not update ARG CM_CLI_VERSION / ARG CM_CLI_SHA256 in Dockerfile.")
    updated = _COMMENT_SHA_RE.sub(rf"\g<1>{new_version}\g<2>", updated, count=1)
    return updated


def _download_and_hash(url: str, dest: Path, timeout: int = 120) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": "codemender-gitops-starter-kit-bumper"})
    hasher = hashlib.sha256()
    with urllib.request.urlopen(req, timeout=timeout) as resp, dest.open("wb") as out:
        while True:
            chunk = resp.read(1024 * 256)
            if not chunk:
                break
            hasher.update(chunk)
            out.write(chunk)
    return hasher.hexdigest()


def _extract_cm_version_from_zip(zip_path: Path, work_dir: Path) -> str:
    with zipfile.ZipFile(zip_path, "r") as zf:
        members = [info for info in zf.infolist() if not info.is_dir() and Path(info.filename).name == "cm"]
        if len(members) != 1:
            raise RuntimeError(f"Expected exactly 1 `cm` binary in archive, found {len(members)}.")
        bin_path = work_dir / "cm"
        with zf.open(members[0], "r") as src, bin_path.open("wb") as dst:
            dst.write(src.read())
    bin_path.chmod(bin_path.stat().st_mode | stat.S_IXUSR)
    res = subprocess.run([str(bin_path), "--version"], capture_output=True, text=True, timeout=30, check=True)
    return parse_cm_version(res.stdout or res.stderr)


def fetch_latest_stable(verify_pinned_url: bool = True) -> tuple[str, str]:
    """Fetches `cm:stable`, verifies its version and pinned archive SHA-256, returns `(version, sha256)`."""
    with tempfile.TemporaryDirectory(prefix="cm-cli-bump-") as tmp:
        work = Path(tmp)
        stable_zip = work / "cm-stable.zip"
        stable_sha = _download_and_hash(_AR_BASE_URL.format(tag="stable"), stable_zip)
        version = _extract_cm_version_from_zip(stable_zip, work)
        if verify_pinned_url:
            pinned_zip = work / f"cm-{version}.zip"
            pinned_sha = _download_and_hash(_AR_BASE_URL.format(tag=version), pinned_zip)
            if pinned_sha != stable_sha:
                raise RuntimeError(
                    f"Checksum mismatch between cm:stable ({stable_sha}) and cm:{version} ({pinned_sha})."
                )
        return version, stable_sha


def _write_github_output(path: str, values: dict[str, str]) -> None:
    if not path:
        return
    with open(path, "a", encoding="utf-8") as handle:
        for key, value in values.items():
            if "\n" in value or "\r" in value:
                raise ValueError(f"Refusing multiline GitHub output for {key!r}")
            handle.write(f"{key}={value}\n")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Check and bump pinned CodeMender CLI version in Dockerfile.")
    parser.add_argument("--dockerfile", default="Dockerfile", help="Path to Dockerfile (default: Dockerfile)")
    parser.add_argument("--write", action="store_true", help="Write updated pins back to Dockerfile")
    parser.add_argument("--dry-run", action="store_true", help="Report available updates without writing")
    parser.add_argument("--allow-downgrade", action="store_true", help="Allow downgrading below current version")
    parser.add_argument("--skip-pinned-verify", action="store_true", help="Skip re-downloading cm:<version> zip")
    parser.add_argument("--github-output", default="", help="Optional $GITHUB_OUTPUT file path")
    args = parser.parse_args(argv)

    dockerfile_path = Path(args.dockerfile)
    raw = dockerfile_path.read_text(encoding="utf-8")
    current_version, current_sha = read_dockerfile_pin(raw)
    latest_version, latest_sha = fetch_latest_stable(verify_pinned_url=not args.skip_pinned_verify)

    changed = False
    if latest_version == current_version:
        if latest_sha != current_sha:
            print(
                f"ERROR: cm {latest_version} SHA-256 changed upstream "
                f"(pinned={current_sha}, upstream={latest_sha}); investigate before updating.",
                file=sys.stderr,
            )
            return 2
        print(f"Up to date: cm {current_version} ({current_sha})")
    elif is_newer_semver(latest_version, current_version) or args.allow_downgrade:
        changed = True
        print(f"Update available: cm {current_version} -> {latest_version} ({latest_sha})")
        if args.write and not args.dry_run:
            updated = update_dockerfile_pin(raw, latest_version, latest_sha)
            dockerfile_path.write_text(updated, encoding="utf-8")
            print(f"Updated {dockerfile_path} to cm {latest_version}.")
    else:
        print(f"Skipping older stable channel version {latest_version} (pinned: {current_version}).")

    _write_github_output(
        args.github_output,
        {
            "changed": "true" if changed else "false",
            "current_version": current_version,
            "latest_version": latest_version,
            "latest_sha256": latest_sha,
        },
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
