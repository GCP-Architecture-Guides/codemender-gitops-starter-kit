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

"""Isolated per-finding git worktree workspaces for parallel PR ``/verify`` runs.

Prevents the three shared-workspace failure modes when verifying multiple findings
concurrently on the same commit:
  1. Mock/sample server port collisions (assigns a dedicated 20-port localhost block
     starting at ``18000 + idx * 20`` per finding).
  2. Overwritten ``.exploit/info.yaml`` confidence/verdict files (each finding gets
     its own detached ``git worktree`` and fresh ``.exploit/`` directory).
  3. Cross-finding exploit residue (worktrees are unconditionally removed in
     ``finally`` even on exceptions or ``asyncio.CancelledError``).
"""

import asyncio
import logging
import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Awaitable, Callable, Optional, Sequence, TypeVar

logger = logging.getLogger(__name__)

DEFAULT_MAX_VERIFY_WORKERS = 2
MIN_VERIFY_WORKERS = 1
MAX_VERIFY_WORKERS_CAP = 4
DEFAULT_VERIFY_PORT_BASE = 18000
DEFAULT_VERIFY_PORT_STRIDE = 20

_SAFE_SLUG_RE = re.compile(r"[^A-Za-z0-9._-]+")
T = TypeVar("T")
R = TypeVar("R")


def get_max_verify_workers() -> int:
    """Returns bounded ``MAX_VERIFY_WORKERS`` (default 2, clamped to 1..4)."""
    raw = os.environ.get("MAX_VERIFY_WORKERS")
    if raw is None or not str(raw).strip():
        return DEFAULT_MAX_VERIFY_WORKERS
    try:
        parsed = int(str(raw).strip())
    except ValueError:
        return DEFAULT_MAX_VERIFY_WORKERS
    return max(MIN_VERIFY_WORKERS, min(MAX_VERIFY_WORKERS_CAP, parsed))


def verify_port_base(
    shard_index: int,
    base: int = DEFAULT_VERIFY_PORT_BASE,
    stride: int = DEFAULT_VERIFY_PORT_STRIDE,
) -> int:
    """Returns the starting localhost port reserved for finding shard ``shard_index``."""
    return int(base) + max(0, int(shard_index)) * max(1, int(stride))


def sanitize_finding_slug(finding_id: str) -> str:
    """Normalizes a finding ID into a safe single path-component suffix."""
    slug = _SAFE_SLUG_RE.sub("_", str(finding_id or "").strip()).strip("._-")
    return (slug[:32] if slug else "finding")


def worktree_path_for(base_workspace: str, finding_id: str, shard_index: int) -> str:
    """Computes a sibling isolated path ``<base>-<safe_fid>-<idx>``."""
    clean_base = str(base_workspace).rstrip("/\\")
    slug = sanitize_finding_slug(finding_id)
    return f"{clean_base}-{slug}-{int(shard_index)}"


def is_git_repo(workspace_path: str) -> bool:
    """Returns True when ``workspace_path`` contains a ``.git`` directory or gitdir file."""
    return bool(workspace_path) and os.path.exists(os.path.join(workspace_path, ".git"))


def _copy_cm_metadata(base_workspace: str, wt_path: str) -> None:
    """Copies CodeMender linkage files (never ``.exploit/``) into the isolated worktree."""
    base = Path(base_workspace)
    wt = Path(wt_path)
    cm_project = base / ".cm_project"
    if cm_project.is_file():
        shutil.copy2(cm_project, wt / ".cm_project")
    cm_dir = base / ".codemender"
    if cm_dir.is_dir():
        dst_dir = wt / ".codemender"
        if dst_dir.exists():
            shutil.rmtree(dst_dir, ignore_errors=True)
        shutil.copytree(cm_dir, dst_dir)
    # Guarantee a completely fresh .exploit/ directory for this finding.
    shutil.rmtree(wt / ".exploit", ignore_errors=True)


def remove_verify_worktree(base_workspace: str, wt_path: str) -> None:
    """Best-effort deterministic removal of a detached git worktree and directory."""
    if not wt_path:
        return
    try:
        if is_git_repo(base_workspace):
            subprocess.run(
                ["git", "worktree", "remove", "--force", wt_path],
                cwd=base_workspace,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=30,
                check=False,
            )
    except Exception as exc:
        logger.warning("git worktree remove failed for %s: %s", wt_path, exc)
    shutil.rmtree(wt_path, ignore_errors=True)
    try:
        if is_git_repo(base_workspace):
            subprocess.run(
                ["git", "worktree", "prune"],
                cwd=base_workspace,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=30,
                check=False,
            )
    except Exception:
        pass


def create_verify_worktree(
    base_workspace: str,
    finding_id: str,
    shard_index: int,
    ref: str = "HEAD",
) -> str:
    """Creates a detached ``git worktree`` inheriting sparse-checkout config if enabled."""
    wt_path = worktree_path_for(base_workspace, finding_id, shard_index)
    if os.path.exists(wt_path):
        remove_verify_worktree(base_workspace, wt_path)

    proc = subprocess.run(
        ["git", "worktree", "add", "--detach", wt_path, ref],
        cwd=base_workspace,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=120,
        check=False,
    )
    if proc.returncode != 0:
        shutil.rmtree(wt_path, ignore_errors=True)
        raise RuntimeError(
            f"git worktree add failed for {finding_id}: {(proc.stderr or proc.stdout).strip()}"
        )

    try:
        _copy_cm_metadata(base_workspace, wt_path)
    except Exception:
        remove_verify_worktree(base_workspace, wt_path)
        raise
    return wt_path


async def run_parallel_verifications(
    items: Sequence[T],
    base_workspace: str,
    runner: Callable[[T, str, int], Awaitable[R]],
    *,
    finding_id_fn: Callable[[T], str],
    max_workers: Optional[int] = None,
    ref: str = "HEAD",
    base_port: int = DEFAULT_VERIFY_PORT_BASE,
    port_stride: int = DEFAULT_VERIFY_PORT_STRIDE,
    cancel_check: Optional[Callable[[], Awaitable[None]]] = None,
) -> list[R]:
    """Runs ``runner(item, wt_path, port_base)`` concurrently with bounded isolation.

    Returns results in the exact input order of ``items`` and unconditionally removes
    every worktree inside ``finally`` (including on failure or ``asyncio.CancelledError``).
    """
    workers = (
        max(MIN_VERIFY_WORKERS, min(MAX_VERIFY_WORKERS_CAP, int(max_workers)))
        if max_workers is not None
        else get_max_verify_workers()
    )
    sem = asyncio.Semaphore(workers)

    async def _run_one(idx: int, item: T) -> R:
        fid = finding_id_fn(item)
        port = verify_port_base(idx, base=base_port, stride=port_stride)
        wt_path: Optional[str] = None
        async with sem:
            if cancel_check is not None:
                await cancel_check()
            try:
                wt_path = await asyncio.to_thread(
                    create_verify_worktree, base_workspace, fid, idx, ref
                )
                return await runner(item, wt_path, port)
            finally:
                # Synchronous cleanup avoids skipping removal if this task is cancelled.
                if wt_path is not None:
                    remove_verify_worktree(base_workspace, wt_path)

    return list(await asyncio.gather(*(_run_one(i, item) for i, item in enumerate(items))))
