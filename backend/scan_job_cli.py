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

"""Cloud Run Job CLI entrypoint for 3-stage parallel baseline scans.

Invoked via ``python3 -u -m scan_job_cli --action plan|shard|consolidate`` (or by
passing ``CM_JOB_ACTION`` and parameters through Cloud Run Job ``--update-env-vars``).
Uses the ``google-cloud-storage`` Python SDK (no ``gcloud`` binary inside the image)
and ``git_manager.build_git_auth_env`` so tokens never appear in git URLs or config.
"""

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Optional

import git_manager
import monorepo_profile
import scan_consolidator
import scan_planner

_REPO_NAME_RE = re.compile(r"^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$")
_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9._-]+$")


def _bool_env(raw: Optional[str], default: bool = False) -> bool:
    if raw is None or raw == "":
        return default
    return str(raw).strip().lower() in ("1", "true", "yes", "on")


def _validate_inputs(repo: str, scan_run_id: str, shard_id: str = "") -> None:
    if not _REPO_NAME_RE.match(repo or ""):
        raise ValueError(f"Invalid repository identifier: {repo!r}")
    if not _SAFE_ID_RE.match(scan_run_id or ""):
        raise ValueError(f"Invalid scan_run_id: {scan_run_id!r}")
    if shard_id and not _SAFE_ID_RE.match(shard_id):
        raise ValueError(f"Invalid shard_id: {shard_id!r}")


def _gcs_prefix(repo: str, scan_run_id: str) -> str:
    return f"{repo}/scans/{scan_run_id}"


def _storage_bucket(bucket_name: str):
    from google.cloud import storage
    return storage.Client().bucket(bucket_name)


def _upload_file(bucket, local_path: str, blob_name: str) -> None:
    if os.path.isfile(local_path):
        bucket.blob(blob_name).upload_from_filename(local_path)


def _download_file(bucket, blob_name: str, local_path: str) -> bool:
    blob = bucket.blob(blob_name)
    if not blob.exists():
        return False
    os.makedirs(os.path.dirname(os.path.abspath(local_path)), exist_ok=True)
    blob.download_to_filename(local_path)
    return True


def _download_prefix(bucket, prefix: str, dest_dir: str) -> int:
    count = 0
    norm_prefix = prefix.rstrip("/") + "/"
    for blob in bucket.list_blobs(prefix=norm_prefix):
        rel = blob.name[len(norm_prefix):]
        if not rel or rel.endswith("/") or ".." in Path(rel).parts:
            continue
        target = os.path.join(dest_dir, rel)
        os.makedirs(os.path.dirname(target), exist_ok=True)
        blob.download_to_filename(target)
        count += 1
    return count


def _clone_partial_repo(repo: str, ref: str, dest: str, token: str) -> None:
    """Clones metadata-only (blobless, no checkout) using token-free remote URL."""
    url = f"https://github.com/{repo}.git"
    env = dict(os.environ)
    env.update(git_manager.build_git_auth_env(token))
    subprocess.run(
        [
            "git", "clone", "--filter=blob:none", "--no-checkout",
            "--depth=1", "--branch", ref, url, dest,
        ],
        env=env,
        check=True,
    )


def _checkout_shard_paths(
    workspace: str,
    target_paths: list[str],
    token: str,
    profile_root: Optional[str] = None,
) -> None:
    """Checks out full tree for ``['.']`` or sparse-checks out shard paths + 1-hop deps."""
    env = dict(os.environ)
    env.update(git_manager.build_git_auth_env(token))
    if not target_paths or target_paths == ["."]:
        subprocess.run(["git", "checkout", "--force", "HEAD"], cwd=workspace, env=env, check=True)
        return
    sparse_paths = monorepo_profile.compute_sparse_paths(
        workspace,
        target_paths,
        profile_root=profile_root,
    )
    dir_targets = sorted(set(target_paths) | set(sparse_paths))
    ancestor_patterns = monorepo_profile.compute_maven_gradle_ancestor_files(
        workspace,
        dir_targets,
    )
    checkout_list = sorted(set(dir_targets) | set(ancestor_patterns))
    subprocess.run(
        ["git", "sparse-checkout", "init", "--no-cone"],
        cwd=workspace,
        env=env,
        check=True,
    )
    subprocess.run(
        ["git", "sparse-checkout", "set", "--no-cone", "--", *checkout_list],
        cwd=workspace,
        env=env,
        check=True,
    )
    subprocess.run(["git", "checkout", "--force", "HEAD"], cwd=workspace, env=env, check=True)


def _build_cm_find_cmd(
    target_path: str,
    model: str,
    deep_workers: int,
    duration: str,
    context_text: str = "",
) -> list[str]:
    """Constructs the `cm find` argv (always includes `--bypass-warning`)."""
    cmd = [
        "cm", "find", target_path, "-y", "--bypass-warning",
        "--plain", "--deep", "--deep-workers", str(max(1, int(deep_workers))),
        "--enable-bash", "--duration", duration, "--model", model,
    ]
    if context_text:
        cmd.extend(["--context", context_text])
    return cmd


def _cm_clean_env() -> dict[str, str]:
    """Builds the scrubbed subprocess environment without exposing GitHub credentials."""
    import cm_tools
    return cm_tools._cm_subprocess_env(os.environ)


def run_plan(args: argparse.Namespace) -> int:
    _validate_inputs(args.repo, args.scan_run_id)
    token = os.environ.get("GITHUB_TOKEN", "")
    bucket = _storage_bucket(args.bucket)
    tmp_dir = tempfile.mkdtemp(prefix="cm-plan-")
    try:
        ws = os.path.join(tmp_dir, "repo")
        _clone_partial_repo(args.repo, args.ref, ws, token)
        profile_summary = monorepo_profile.profile_workspace(
            ws,
            repo_name=args.repo,
            use_gcs_cache=bool(args.bucket),
        )
        entries = monorepo_profile.list_git_tree_entries(ws)
        plan = scan_planner.build_scan_plan(
            repo=args.repo,
            ref=args.ref,
            entries=entries,
            strategy=args.strategy,
            max_parallel=args.max_shards,
            top_k_shards=args.max_shards,
            target_path=args.target_path,
            extra_risk_tokens=args.extra_risk_tokens,
        )
        plan["scan_run_id"] = args.scan_run_id
        plan["profile_hash"] = profile_summary.get("profile_hash", "")
        summary_md = scan_planner.render_scan_plan_markdown(plan, profile_summary)

        plan_file = os.path.join(tmp_dir, "scan-plan.json")
        summary_file = os.path.join(tmp_dir, "scan-plan.md")
        with open(plan_file, "w", encoding="utf-8") as handle:
            json.dump(plan, handle, indent=2)
        with open(summary_file, "w", encoding="utf-8") as handle:
            handle.write(summary_md)

        prefix = _gcs_prefix(args.repo, args.scan_run_id)
        _upload_file(bucket, plan_file, f"{prefix}/scan-plan.json")
        _upload_file(bucket, summary_file, f"{prefix}/scan-plan.md")
        print(
            f"Planned {len(plan['shards'])} shard(s) ({plan['effective_strategy']}, "
            f"{plan['selected_prod_files']}/{plan['total_prod_files']} prod files) -> "
            f"gs://{args.bucket}/{prefix}/scan-plan.json",
            flush=True,
        )
        return 0
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def run_shard(args: argparse.Namespace) -> int:
    _validate_inputs(args.repo, args.scan_run_id, args.shard_id)
    if not args.shard_id:
        raise ValueError("--shard-id (or SHARD_ID) is required for action=shard")

    token = os.environ.get("GITHUB_TOKEN", "")
    bucket = _storage_bucket(args.bucket)
    prefix = _gcs_prefix(args.repo, args.scan_run_id)
    tmp_dir = tempfile.mkdtemp(prefix=f"cm-{args.shard_id}-")
    start_ts = time.monotonic()
    try:
        plan_path = os.path.join(tmp_dir, "scan-plan.json")
        if not _download_file(bucket, f"{prefix}/scan-plan.json", plan_path):
            raise RuntimeError(f"Missing scan plan at gs://{args.bucket}/{prefix}/scan-plan.json")
        with open(plan_path, "r", encoding="utf-8") as handle:
            plan = json.load(handle)

        shard = next(
            (s for s in (plan.get("shards") or []) if s.get("shard_id") == args.shard_id),
            None,
        )
        if shard is None:
            raise ValueError(f"Shard {args.shard_id!r} not found in scan-plan.json")

        target_paths = list(shard.get("target_paths") or ["."])
        deep_workers = int(shard.get("deep_workers") or plan.get("deep_workers_per_shard") or 2)

        ws = os.path.join(tmp_dir, "repo")
        out_dir = os.path.join(tmp_dir, "out")
        os.makedirs(out_dir, exist_ok=True)
        _clone_partial_repo(args.repo, args.ref, ws, token)
        monorepo_profile.profile_workspace(ws, repo_name=args.repo, use_gcs_cache=bool(args.bucket))
        _checkout_shard_paths(ws, target_paths, token)
        ctx_text = monorepo_profile.load_workspace_profile_context(ws)

        cm_env = _cm_clean_env()
        log_chunks: list[str] = []
        last_exit = 0
        incomplete = False
        hard_timeout = max(120, int(args.hard_timeout_sec))

        for tpath in target_paths:
            cmd = _build_cm_find_cmd(
                tpath,
                model=args.model,
                deep_workers=deep_workers,
                duration=args.duration,
                context_text=ctx_text,
            )
            print(f"[{args.shard_id}] Running cm find on {tpath} (deep_workers={deep_workers})", flush=True)
            try:
                proc = subprocess.run(
                    cmd,
                    cwd=ws,
                    env=cm_env,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    text=True,
                    timeout=hard_timeout,
                )
                rc = proc.returncode
                log_chunks.append(f"=== {tpath} (exit {rc}) ===\n{proc.stdout or ''}\n")
            except subprocess.TimeoutExpired as exc:
                rc = 124
                partial = exc.stdout.decode("utf-8", errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
                log_chunks.append(f"=== {tpath} (timeout exit 124) ===\n{partial}\n")
            if rc in (50, 124):
                incomplete = True
                last_exit = rc
            elif rc != 0 and last_exit == 0:
                last_exit = rc

        log_path = os.path.join(out_dir, "cm-find.log")
        with open(log_path, "w", encoding="utf-8") as handle:
            handle.write("\n".join(log_chunks))

        findings_path = os.path.join(out_dir, "findings.json")
        sarif_path = os.path.join(out_dir, "codemender.sarif")
        for fmt, dst in (("json", findings_path), ("sarif", sarif_path)):
            rep = subprocess.run(
                ["cm", "report", "--format", fmt],
                cwd=ws,
                env=cm_env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=120,
            )
            if rep.returncode == 0 and (rep.stdout or "").strip():
                with open(dst, "w", encoding="utf-8") as handle:
                    handle.write(rep.stdout)

        finding_count = 0
        if os.path.isfile(findings_path):
            try:
                with open(findings_path, "r", encoding="utf-8") as handle:
                    payload = json.load(handle)
                if isinstance(payload, list):
                    finding_count = len(payload)
                elif isinstance(payload, dict):
                    finding_count = len(payload.get("findings") or [])
                    if payload.get("incomplete"):
                        incomplete = True
            except (OSError, json.JSONDecodeError):
                pass
        else:
            with open(findings_path, "w", encoding="utf-8") as handle:
                json.dump({"findings": [], "incomplete": incomplete}, handle, indent=2)

        meta = {
            "shard_id": args.shard_id,
            "target_paths": target_paths,
            "deep_workers": deep_workers,
            "model": args.model,
            "exit_code": last_exit,
            "incomplete": incomplete,
            "duration_sec": round(time.monotonic() - start_ts, 1),
            "finding_count": finding_count,
        }
        meta_path = os.path.join(out_dir, "shard-meta.json")
        with open(meta_path, "w", encoding="utf-8") as handle:
            json.dump(meta, handle, indent=2)

        shard_prefix = f"{prefix}/shards/{args.shard_id}"
        for fname in ("shard-meta.json", "findings.json", "codemender.sarif", "cm-find.log"):
            _upload_file(bucket, os.path.join(out_dir, fname), f"{shard_prefix}/{fname}")

        print(
            f"[{args.shard_id}] Uploaded shard output (exit={last_exit}, incomplete={incomplete}, "
            f"findings={finding_count}, duration={meta['duration_sec']}s)",
            flush=True,
        )
        return 0 if last_exit in (0, 50, 124) else last_exit
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def run_consolidate(args: argparse.Namespace) -> int:
    _validate_inputs(args.repo, args.scan_run_id)
    bucket = _storage_bucket(args.bucket)
    prefix = _gcs_prefix(args.repo, args.scan_run_id)
    tmp_dir = tempfile.mkdtemp(prefix="cm-consolidate-")
    try:
        plan_path = os.path.join(tmp_dir, "scan-plan.json")
        _download_file(bucket, f"{prefix}/scan-plan.json", plan_path)
        shards_dir = os.path.join(tmp_dir, "shards")
        os.makedirs(shards_dir, exist_ok=True)
        _download_prefix(bucket, f"{prefix}/shards", shards_dir)

        out_dir = os.path.join(tmp_dir, "consolidated")
        stats = scan_consolidator.consolidate_directory(
            shards_root=shards_dir,
            plan_path=plan_path,
            artifacts_dir=out_dir,
            repo=args.repo,
            ref=args.ref,
        )

        if args.create_issues:
            token = os.environ.get("GITHUB_TOKEN", "")
            with open(os.path.join(out_dir, "findings.json"), "r", encoding="utf-8") as handle:
                merged_findings = json.load(handle)
            issue_stats = scan_consolidator.publish_github_issues(
                repo=args.repo,
                ref=args.ref,
                findings=merged_findings,
                token=token,
            )
            stats["issues"] = issue_stats

        stats_path = os.path.join(out_dir, "stats.json")
        with open(stats_path, "w", encoding="utf-8") as handle:
            json.dump(stats, handle, indent=2)

        for fname in ("findings.json", "codemender.sarif", "summary.md", "cm-find.log", "stats.json"):
            _upload_file(bucket, os.path.join(out_dir, fname), f"{prefix}/consolidated/{fname}")

        print(
            f"Consolidated {stats['shards_consolidated']} shard(s): "
            f"{stats['finding_count']} finding(s), {stats['sarif_result_count']} SARIF result(s), "
            f"incomplete={stats['any_incomplete']}",
            flush=True,
        )
        if stats["any_incomplete"] and args.fail_on_incomplete:
            return 50
        return 0
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="CodeMender parallel baseline scan job CLI")
    parser.add_argument(
        "--action",
        choices=("plan", "shard", "consolidate"),
        default=os.environ.get("CM_JOB_ACTION", "plan"),
    )
    parser.add_argument("--repo", default=os.environ.get("GITHUB_REPOSITORY", ""))
    parser.add_argument("--ref", default=os.environ.get("SCAN_REF", "main"))
    parser.add_argument("--scan-run-id", default=os.environ.get("SCAN_RUN_ID", ""))
    parser.add_argument(
        "--bucket",
        default=os.environ.get("ARTIFACTS_BUCKET")
        or (
            f"{os.environ['GOOGLE_CLOUD_PROJECT']}-artifacts"
            if os.environ.get("GOOGLE_CLOUD_PROJECT")
            else ""
        ),
    )
    parser.add_argument("--strategy", default=os.environ.get("SCAN_STRATEGY", "auto"))
    parser.add_argument("--target-path", default=os.environ.get("TARGET_PATH", ""))
    parser.add_argument("--shard-id", default=os.environ.get("SHARD_ID", ""))
    parser.add_argument("--max-shards", type=int, default=int(os.environ.get("MAX_SHARDS", "8")))
    parser.add_argument(
        "--model",
        default=os.environ.get("SCAN_MODEL")
        or os.environ.get("GEMINI_MODEL_NAME")
        or "gemini-4-hydrogen",
    )
    parser.add_argument("--duration", default=os.environ.get("SHARD_DURATION", "45m"))
    parser.add_argument(
        "--hard-timeout-sec",
        type=int,
        default=int(os.environ.get("SHARD_HARD_TIMEOUT_SEC", "3300")),
    )
    parser.add_argument(
        "--extra-risk-tokens",
        default=os.environ.get("EXTRA_RISK_TOKENS", ""),
    )
    parser.add_argument(
        "--create-issues",
        action="store_true",
        default=_bool_env(os.environ.get("CREATE_ISSUES"), default=False),
    )
    parser.add_argument(
        "--fail-on-incomplete",
        action="store_true",
        default=_bool_env(os.environ.get("FAIL_ON_INCOMPLETE"), default=False),
    )
    return parser


def main(argv: Optional[list[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.bucket:
        parser.error("--bucket (or ARTIFACTS_BUCKET / GOOGLE_CLOUD_PROJECT) is required")
    if args.action == "plan":
        return run_plan(args)
    if args.action == "shard":
        return run_shard(args)
    return run_consolidate(args)


if __name__ == "__main__":
    sys.exit(main())
