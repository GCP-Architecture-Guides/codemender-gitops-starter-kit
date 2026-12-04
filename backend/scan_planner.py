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

"""Stage 1 parallel baseline scan planner (stdlib-only + ``monorepo_profile``).

Computes a deterministic sharded execution plan (``scan-plan.json`` + ``scan-plan.md``)
from repository ``git ls-tree`` entries:
  * ``small`` (<= 250 prod files): 1 shard (``.`` or ``target_path``), ``deep_workers=6``.
  * ``large`` (251–2,500 prod files): 2..max_parallel LPT-balanced shards, 1 wave.
  * ``mega`` (> 2,500 prod files):
      - ``auto`` / ``attack_surface_top_k`` (default): scores components by security
        attack-surface tokens (extensible via ``EXTRA_RISK_TOKENS``) and packs the top
        components into ``top_k_shards`` (default 8 x 75 = 600 prod files,
        ``deep_workers=2`` = 16 global sessions).
      - ``full_sharded_sweep``: packs every production component (~300 prod files/shard).
"""

from collections import defaultdict
import math
import os
import re
from typing import Iterable, Mapping, Optional

import monorepo_profile

DEFAULT_EXTRA_TOKEN_WEIGHT = 5
MIN_TOKEN_WEIGHT = 1
MAX_TOKEN_WEIGHT = 10

HIGH_RISK_TOKENS: dict[str, int] = {
    "auth": 6,
    "authn": 6,
    "authz": 6,
    "oauth": 6,
    "saml": 6,
    "oidc": 6,
    "jwt": 5,
    "session": 4,
    "token": 4,
    "security": 5,
    "acl": 5,
    "rbac": 5,
    "privilege": 5,
    "impersonate": 6,
    "tenant": 4,
    "sandbox": 5,
    "crypto": 4,
    "secret": 4,
    "route": 5,
    "routes": 5,
    "router": 5,
    "endpoint": 5,
    "endpoints": 5,
    "resource": 3,
    "rest": 4,
    "soap": 5,
    "jaxrs": 5,
    "servlet": 6,
    "servlets": 6,
    "filter": 4,
    "interceptor": 5,
    "processor": 5,
    "api": 4,
    "http": 5,
    "graphql": 5,
    "grpc": 4,
    "rpc": 4,
    "controller": 4,
    "handler": 4,
    "handlers": 4,
    "middleware": 4,
    "webhook": 6,
    "webhooks": 6,
    "connector": 6,
    "connectors": 6,
    "spoke": 5,
    "spokes": 5,
    "action": 3,
    "actions": 3,
    "scheduler": 4,
    "proxy": 6,
    "ssrf": 6,
    "fetch": 4,
    "download": 6,
    "upload": 6,
    "multipart": 5,
    "attachment": 5,
    "attachments": 5,
    "import": 5,
    "export": 3,
    "archive": 6,
    "zip": 6,
    "tar": 5,
    "unzip": 6,
    "extract": 5,
    "plugin": 4,
    "plugins": 3,
    "install": 5,
    "agent": 3,
    "ingest": 4,
    "parser": 5,
    "deserialize": 6,
    "jaxb": 5,
    "jackson": 4,
    "xstream": 6,
    "xml": 5,
    "xslt": 6,
    "xpath": 6,
    "yaml": 3,
    "template": 5,
    "jelly": 6,
    "velocity": 5,
    "freemarker": 5,
    "render": 3,
    "script": 4,
    "scripting": 5,
    "evaluator": 6,
    "expression": 5,
    "rhino": 6,
    "groovy": 5,
    "ognl": 6,
    "spel": 6,
    "reflection": 5,
    "classloader": 6,
    "jndi": 6,
    "ldap": 6,
    "jdbc": 5,
    "eval": 6,
    "exec": 6,
    "shell": 6,
    "command": 5,
    "spawn": 6,
    "sql": 5,
    "query": 4,
    "server": 3,
}

LOW_PRIORITY_UI_TOKENS = frozenset({
    "public",
    "components",
    "containers",
    "styles",
    "theme",
    "icons",
    "i18n",
    "translations",
})

CONTAINER_DIRS = frozenset({
    "packages",
    "plugins",
    "apps",
    "services",
    "modules",
    "contrib",
    "crates",
    "cmd",
    "internal",
    "pkg",
    "libs",
})

_TOKEN_NAME_RE = re.compile(r"^[a-z0-9_]+$")


def parse_extra_risk_tokens(
    raw: Optional[str | Mapping[str, int]] = None,
) -> dict[str, int]:
    """Parses domain-specific attack-surface risk tokens from a string or mapping.

    Accepts comma-separated entries of the form ``token`` (default weight 5) or
    ``token:weight`` (integer clamped to ``1..10``), e.g.
    ``"processor:6,gateway:5,scriptable"``. When ``raw`` is ``None``, falls back to
    the ``EXTRA_RISK_TOKENS`` environment variable.
    """
    if raw is None:
        raw = os.environ.get("EXTRA_RISK_TOKENS", "")
    parsed: dict[str, int] = {}
    if isinstance(raw, Mapping):
        for key, value in raw.items():
            tok = str(key).strip().lower()
            if not tok or not _TOKEN_NAME_RE.match(tok):
                continue
            try:
                weight = int(value)
            except (TypeError, ValueError):
                weight = DEFAULT_EXTRA_TOKEN_WEIGHT
            parsed[tok] = max(MIN_TOKEN_WEIGHT, min(MAX_TOKEN_WEIGHT, weight))
        return parsed

    for item in str(raw).split(","):
        piece = item.strip()
        if not piece:
            continue
        if ":" in piece:
            name_part, weight_part = piece.split(":", 1)
            try:
                weight = int(weight_part.strip())
            except ValueError:
                weight = DEFAULT_EXTRA_TOKEN_WEIGHT
        else:
            name_part = piece
            weight = DEFAULT_EXTRA_TOKEN_WEIGHT
        tok = name_part.strip().lower()
        if not tok or not _TOKEN_NAME_RE.match(tok):
            continue
        parsed[tok] = max(MIN_TOKEN_WEIGHT, min(MAX_TOKEN_WEIGHT, weight))
    return parsed


def _merged_risk_tokens(
    extra_risk_tokens: Optional[str | Mapping[str, int]] = None,
) -> dict[str, int]:
    tokens = dict(HIGH_RISK_TOKENS)
    extra = parse_extra_risk_tokens(extra_risk_tokens)
    tokens.update(extra)
    return tokens


def normalize_strategy(raw: str) -> str:
    """Normalizes a user-supplied scan strategy name."""
    s = (raw or "auto").strip().lower()
    if "full" in s:
        return "full_sharded_sweep"
    if "attack" in s or "top" in s:
        return "attack_surface_top_k"
    return "auto"


def _normalize_target_prefix(target_path: str) -> str:
    clean = (target_path or "").strip().replace("\\", "/")
    while clean.startswith("./"):
        clean = clean[2:]
    clean = clean.strip("/")
    if clean in ("", ".", "all"):
        return ""
    return clean


def discover_component_for_tree_file(rel_path: str, manifest_dirs: set[str]) -> str:
    """Maps a repo-relative production file to its cohesive package/module directory."""
    parts = [p for p in rel_path.strip("/").split("/") if p]
    if len(parts) <= 1:
        return "."

    cur = parts[:-1]
    while cur:
        cand = "/".join(cur)
        if cand in manifest_dirs and cand != ".":
            return cand
        cur = cur[:-1]

    for idx, seg in enumerate(parts[:-1]):
        if seg.lower() in CONTAINER_DIRS and idx + 1 < len(parts) - 1:
            return "/".join(parts[: idx + 2])

    return "/".join(parts[: min(2, len(parts) - 1)])


def score_component_attack_surface(
    component_path: str,
    prod_files: list[str],
    risk_tokens: Optional[Mapping[str, int]] = None,
) -> float:
    """Computes a deterministic security-surface priority score for a component."""
    weights = risk_tokens if risk_tokens is not None else HIGH_RISK_TOKENS
    comp_tokens = [t for t in re.split(r"[/_\-.]+", component_path.lower()) if t]
    dir_score = 0.0
    for tok in comp_tokens:
        dir_score += weights.get(tok, 0)
        if tok in LOW_PRIORITY_UI_TOKENS:
            dir_score -= 1.5

    file_bonus = 0.0
    high_risk_file_hits = 0
    server_files = 0
    for fp in prod_files:
        low_fp = fp.lower()
        if (
            "/server/" in low_fp
            or low_fp.startswith("server/")
            or "/src/main/java/" in low_fp
            or low_fp.startswith("src/main/java/")
            or "/src/main/kotlin/" in low_fp
            or low_fp.startswith("src/main/kotlin/")
            or "/src/main/groovy/" in low_fp
            or low_fp.startswith("src/main/groovy/")
        ):
            server_files += 1
        base = os.path.splitext(os.path.basename(low_fp))[0]
        ftoks = [t for t in re.split(r"[_\-.]+", base) if t]
        f_pts = sum(weights.get(t, 0) for t in ftoks)
        if f_pts >= 5:
            high_risk_file_hits += 1
            file_bonus += min(f_pts, 12)

    has_public_ui = (
        "/public/" in f"/{component_path.lower()}/"
        and "/server/" not in f"/{component_path.lower()}/"
    )
    server_ratio = server_files / max(1, len(prod_files))
    hit_density = high_risk_file_hits / max(4, len(prod_files))
    density_bonus = (file_bonus / max(4.0, len(prod_files))) * 8.0
    total = dir_score * 2.5 + density_bonus + (hit_density * 35.0) + (server_ratio * 12.0)
    if has_public_ui:
        total *= 0.25
    return round(max(0.1, total), 2)


def refine_oversized_component(
    component_path: str,
    prod_files: list[str],
    max_files_per_unit: int = 85,
) -> list[tuple[str, list[str]]]:
    """Splits oversized components along subdirectory boundaries to keep shard units bounded."""
    if len(prod_files) <= max_files_per_unit or component_path == ".":
        return [(component_path, prod_files)]

    prefix = component_path.rstrip("/") + "/"
    sub_buckets: dict[str, list[str]] = defaultdict(list)
    root_direct: list[str] = []
    for fp in prod_files:
        if not fp.startswith(prefix):
            root_direct.append(fp)
            continue
        rem = fp[len(prefix):]
        if "/" in rem:
            first_seg = rem.split("/", 1)[0]
            sub_buckets[f"{component_path}/{first_seg}"].append(fp)
        else:
            root_direct.append(fp)

    if not sub_buckets:
        return [(component_path, prod_files)]

    units: list[tuple[str, list[str]]] = []
    for sub_p, sub_f in sorted(sub_buckets.items()):
        if len(sub_f) > max_files_per_unit:
            units.extend(
                refine_oversized_component(sub_p, sub_f, max_files_per_unit=max_files_per_unit)
            )
        else:
            units.append((sub_p, sub_f))

    # Never emit parent directory alongside sub-buckets because `cm find <dir>` is recursive.
    for fp in root_direct:
        base = os.path.basename(fp).lower()
        if base not in ("index.ts", "index.tsx", "index.js", "public.ts", "server.ts"):
            units.append((fp, [fp]))
    return units


def compute_deep_workers_for_wave(
    num_shards: int,
    max_parallel: int = 8,
    global_session_target: int = 16,
) -> int:
    """Sizes ``deep_workers`` per shard to stay within ``global_session_target``."""
    active = max(1, min(int(num_shards), int(max_parallel)))
    if active == 1:
        return 6
    per_shard = max(2, global_session_target // active)
    return min(6, per_shard)


def lpt_bin_pack_units(units: list[dict], num_shards: int) -> list[dict]:
    """Longest-Processing-Time greedy bin-packing of component units into balanced shards."""
    if not units:
        return []
    k = max(1, min(int(num_shards), len(units)))
    shards = [
        {"shard_index": i + 1, "target_paths": [], "estimated_files": 0, "surface_score": 0.0}
        for i in range(k)
    ]
    sorted_units = sorted(units, key=lambda u: (-u["file_count"], -u["score"], u["path"]))
    for unit in sorted_units:
        lightest = min(
            shards,
            key=lambda s: (s["estimated_files"], len(s["target_paths"]), s["shard_index"]),
        )
        lightest["target_paths"].append(unit["path"])
        lightest["estimated_files"] += unit["file_count"]
        lightest["surface_score"] = round(lightest["surface_score"] + unit["score"], 2)

    result: list[dict] = []
    for shard in shards:
        if not shard["target_paths"]:
            continue
        idx = len(result) + 1
        shard["shard_index"] = idx
        shard["shard_id"] = f"shard-{idx:02d}"
        shard["target_paths"].sort()
        result.append(shard)
    return result


def build_scan_plan(
    repo: str,
    ref: str,
    entries: Iterable[tuple[str, str]],
    strategy: str = "auto",
    max_parallel: int = 8,
    top_k_shards: int = 8,
    target_files_per_top_shard: int = 75,
    target_path: str = "",
    extra_risk_tokens: Optional[str | Mapping[str, int]] = None,
) -> dict:
    """Builds a deterministic Stage 1 sharded scan plan from ``(rel_path, sha)`` pairs."""
    entry_list = list(entries)
    max_parallel = max(1, min(16, int(max_parallel)))
    top_k_shards = max(1, min(max_parallel, int(top_k_shards)))
    eff_strategy = normalize_strategy(strategy)
    target_prefix = _normalize_target_prefix(target_path)
    risk_tokens = _merged_risk_tokens(extra_risk_tokens)
    applied_extra = parse_extra_risk_tokens(extra_risk_tokens)

    scoped_entries = entry_list
    if target_prefix:
        scoped_entries = [
            (p, sha)
            for p, sha in entry_list
            if p == target_prefix or p.startswith(target_prefix + "/")
        ]

    prod_files = [
        p for p, _ in scoped_entries if monorepo_profile.is_pruned_production_file(p)
    ]
    scale_info = monorepo_profile.classify_repo_scale(len(entry_list), len(prod_files))
    tier = scale_info["scale_tier"]

    base_meta = {
        "repo": repo,
        "ref": ref,
        "target_path": target_prefix or ".",
        "scale_tier": tier,
        "requested_strategy": strategy,
        "total_tracked_files": len(entry_list),
        "total_prod_files": len(prod_files),
        "max_parallel": max_parallel,
        "extra_risk_tokens": applied_extra,
    }

    # Tier 1: Small / medium scope (<= 250 prod files) -> single worker, zero sharding overhead.
    if len(prod_files) <= 250:
        dw = 6
        root_target = target_prefix or "."
        shard = {
            "shard_id": "shard-01",
            "shard_index": 1,
            "target_paths": [root_target],
            "estimated_files": len(prod_files),
            "surface_score": 100.0,
            "deep_workers": dw,
        }
        return {
            **base_meta,
            "effective_strategy": "single_worker_full",
            "selected_prod_files": len(prod_files),
            "deep_workers_per_shard": dw,
            "shards": [shard],
        }

    manifest_dirs: set[str] = set()
    for p, _ in entry_list:
        if os.path.basename(p) in monorepo_profile._MANIFEST_NAMES:
            d = os.path.dirname(p)
            if d:
                manifest_dirs.add(d)

    raw_components: dict[str, list[str]] = defaultdict(list)
    for fp in prod_files:
        comp = discover_component_for_tree_file(fp, manifest_dirs)
        raw_components[comp].append(fp)

    units: list[dict] = []
    root_loose_files: list[str] = []
    for comp, files in sorted(raw_components.items()):
        if comp == ".":
            root_loose_files.extend(files)
            continue
        for sub_path, sub_files in refine_oversized_component(comp, files, max_files_per_unit=85):
            units.append({
                "path": sub_path,
                "file_count": len(sub_files),
                "score": score_component_attack_surface(sub_path, sub_files, risk_tokens=risk_tokens),
            })

    if root_loose_files:
        top_dirs: dict[str, list[str]] = defaultdict(list)
        for fp in root_loose_files:
            key = fp.split("/", 1)[0] if "/" in fp else fp
            top_dirs[key].append(fp)
        for td, tfiles in sorted(top_dirs.items()):
            units.append({
                "path": td,
                "file_count": len(tfiles),
                "score": score_component_attack_surface(td, tfiles, risk_tokens=risk_tokens),
            })

    # Tier 2: Large scope (251–2,500 prod files) -> full coverage in 1 wave of 2..max_parallel shards.
    if len(prod_files) <= 2500:
        desired_shards = min(max_parallel, max(2, math.ceil(len(prod_files) / 250)))
        shards = lpt_bin_pack_units(units, desired_shards)
        dw = compute_deep_workers_for_wave(len(shards), max_parallel=max_parallel)
        for s in shards:
            s["deep_workers"] = dw
        return {
            **base_meta,
            "effective_strategy": "sharded_full",
            "selected_prod_files": sum(s["estimated_files"] for s in shards),
            "total_discovered_components": len(units),
            "selected_components": len(units),
            "deep_workers_per_shard": dw,
            "shards": shards,
        }

    # Tier 3: Mega-monorepo (> 2,500 prod files).
    if eff_strategy == "full_sharded_sweep":
        desired_shards = max(top_k_shards, math.ceil(len(prod_files) / 300))
        shards = lpt_bin_pack_units(units, desired_shards)
        dw = compute_deep_workers_for_wave(len(shards), max_parallel=max_parallel)
        for s in shards:
            s["deep_workers"] = dw
        return {
            **base_meta,
            "effective_strategy": "full_sharded_sweep",
            "selected_prod_files": sum(s["estimated_files"] for s in shards),
            "total_discovered_components": len(units),
            "selected_components": len(units),
            "deep_workers_per_shard": dw,
            "shards": shards,
        }

    # Default mega-monorepo mode (`auto` -> `attack_surface_top_k`).
    ranked_units = sorted(units, key=lambda u: (-u["score"], -u["file_count"], u["path"]))
    budget_files = top_k_shards * max(1, int(target_files_per_top_shard))
    selected_units: list[dict] = []
    selected_prefixes: list[str] = []
    running_files = 0

    for unit in ranked_units:
        p = unit["path"].rstrip("/")
        if any(p == sp or p.startswith(sp + "/") or sp.startswith(p + "/") for sp in selected_prefixes):
            continue
        if len(selected_units) >= top_k_shards and running_files + unit["file_count"] > budget_files:
            continue
        selected_units.append(unit)
        selected_prefixes.append(p)
        running_files += unit["file_count"]
        if running_files >= budget_files and len(selected_units) >= top_k_shards:
            break

    if not selected_units:
        selected_units = ranked_units[:top_k_shards]

    shards = lpt_bin_pack_units(selected_units, top_k_shards)
    dw = compute_deep_workers_for_wave(len(shards), max_parallel=max_parallel)
    for s in shards:
        s["deep_workers"] = dw

    return {
        **base_meta,
        "effective_strategy": "attack_surface_top_k",
        "selected_prod_files": sum(s["estimated_files"] for s in shards),
        "total_discovered_components": len(units),
        "selected_components": len(selected_units),
        "deep_workers_per_shard": dw,
        "shards": shards,
    }


def render_scan_plan_markdown(plan: dict, profile_summary: Optional[dict] = None) -> str:
    """Renders a GitHub Step Summary Markdown overview of the sharded scan plan."""
    shards = plan.get("shards") or []
    cache_note = ""
    if profile_summary:
        p_hash = profile_summary.get("profile_hash") or profile_summary.get("manifest_hash") or ""
        status = "cache-hit" if profile_summary.get("cache_hit") else profile_summary.get("cache_status", "ready")
        cache_note = f" | Profile Cache: `{status}` (`{p_hash}`)" if p_hash else f" | Profile Cache: `{status}`"

    lines = [
        "## CodeMender Parallel Baseline Scan Plan",
        "",
        f"- **Repository:** `{plan['repo']}@{plan['ref']}` | **Scale Tier:** `{plan['scale_tier']}`{cache_note}",
        (
            f"- **Strategy:** `{plan['effective_strategy']}` | **Parallel Shards:** **{len(shards)}** "
            f"(`max-parallel: {plan['max_parallel']}`, `deep_workers={plan['deep_workers_per_shard']}`/shard)"
        ),
        (
            f"- **Candidate Scope:** **{plan['selected_prod_files']:,}** / {plan['total_prod_files']:,} "
            f"production files ({plan['total_tracked_files']:,} tracked files)"
        ),
    ]
    extra = plan.get("extra_risk_tokens") or {}
    if extra:
        tok_str = ", ".join(f"`{k}:{v}`" for k, v in sorted(extra.items()))
        lines.append(f"- **Extra Risk Tokens:** {tok_str}")

    lines.extend([
        "",
        "| Shard | Deep Workers | Est. Prod Files | Surface Priority | Assigned Paths |",
        "| :--- | :---: | ---: | ---: | :--- |",
    ])
    for shard in shards:
        paths = shard.get("target_paths") or []
        shown = ", ".join(f"`{p}`" for p in paths[:4])
        if len(paths) > 4:
            shown += f" *(+{len(paths) - 4} more)*"
        lines.append(
            f"| `{shard['shard_id']}` | {shard.get('deep_workers', plan['deep_workers_per_shard'])} | "
            f"{shard['estimated_files']} | {shard.get('surface_score', 0):.1f} | {shown} |"
        )
    lines.append("")
    return "\n".join(lines)
