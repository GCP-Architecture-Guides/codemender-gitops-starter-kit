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

"""Stage 3 parallel baseline scan consolidator (single-writer merge & SARIF builder).

Merges per-shard ``findings.json`` and ``codemender.sarif`` outputs using the
multi-signal baseline deduplicator in ``finding_match``, renders a consolidated
``summary.md`` that explicitly flags missing or exit-50/124 budget-capped shards,
and optionally opens deduplicated GitHub Issues via the REST API
(``create_issues=False`` by default; SARIF + GCS ``summary.md`` are the defaults).
"""

import json
import os
import re
from typing import Any, Optional

import finding_match

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4, "UNKNOWN": 5}
_DISMISSED_STATUSES = frozenset({"DISMISSED", "FALSE_POSITIVE", "REJECTED", "IGNORED"})
_SCAFFOLD_PREFIXES = (".exploit/", ".codemender/", ".git/", "__pycache__/")
_SCAFFOLD_NAMES = frozenset({".cm_project"})
_REPO_NAME_RE = re.compile(r"^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$")
_METADATA_BLOCK_RE = re.compile(
    r"<!--\s*codemender-finding-metadata\s*(\{.*?\})\s*-->",
    re.DOTALL,
)
_SARIF_LEVEL = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
    "INFO": "note",
    "UNKNOWN": "warning",
}
_SARIF_SCORE = {
    "CRITICAL": "9.5",
    "HIGH": "8.0",
    "MEDIUM": "5.5",
    "LOW": "3.0",
    "INFO": "1.0",
    "UNKNOWN": "4.0",
}


def is_internal_scaffold_file(path: str) -> bool:
    """Returns True for CodeMender/Git internal files that should never be reported."""
    norm = finding_match.normalize_path(path)
    if not norm:
        return False
    if os.path.basename(norm) in _SCAFFOLD_NAMES:
        return True
    return any(norm.startswith(prefix) or f"/{prefix}" in norm for prefix in _SCAFFOLD_PREFIXES)


def _extract_summary_fields(item: dict) -> tuple[str, str, int, str, str]:
    fid = str(item.get("id") or item.get("finding_id") or item.get("FindingID") or "").strip()
    view = finding_match._canonical_finding_view(item)
    clean_file = finding_match.finding_path(view)
    start_line, _ = finding_match.finding_line_range(item)
    cls = finding_match.vuln_class(view).upper() or "UNKNOWN"
    sev = finding_match._normalize_severity(item)
    return fid, clean_file, start_line or 0, cls, sev


def merge_findings_lists(
    shard_payloads: list[tuple[str, Any]],
    threshold: float = finding_match.CROSS_SHARD_DEFAULT_THRESHOLD,
) -> tuple[list[dict], list[str]]:
    """Merges and deduplicates per-shard ``findings.json`` payloads.

    Returns ``(deduplicated_findings, incomplete_reasons)``.
    """
    candidates: list[dict] = []
    incomplete_reasons: list[str] = []

    for shard_id, data in shard_payloads:
        if isinstance(data, dict):
            if data.get("incomplete"):
                reason = str(data.get("limit_reason") or "budget_or_timeout")
                incomplete_reasons.append(f"{shard_id}: {reason}")
            items = data.get("findings") or []
        elif isinstance(data, list):
            items = data
        else:
            items = []

        for raw in items:
            if not isinstance(raw, dict):
                continue
            status_val = str(raw.get("Status") or raw.get("status") or "OPEN").strip().upper()
            if status_val in _DISMISSED_STATUSES:
                continue
            view = finding_match._canonical_finding_view(raw)
            clean_file = finding_match.finding_path(view)
            if is_internal_scaffold_file(clean_file):
                continue
            enriched = dict(raw)
            if clean_file:
                enriched.setdefault("file_path", clean_file)
            enriched.setdefault("shard_id", shard_id)
            candidates.append(enriched)

    deduped = finding_match.deduplicate_cross_shard_findings(candidates, threshold=threshold)
    deduped.sort(
        key=lambda item: (
            SEVERITY_ORDER.get(_extract_summary_fields(item)[4], 5),
            _extract_summary_fields(item)[1],
            _extract_summary_fields(item)[2],
            _extract_summary_fields(item)[0],
        )
    )
    return deduped, incomplete_reasons


def findings_to_sarif(findings: list[dict], tool_version: str = "") -> dict:
    """Synthesizes a minimal valid SARIF 2.1.0 document from merged findings."""
    rules_by_id: dict[str, dict] = {}
    results: list[dict] = []
    for item in findings:
        fid, clean_file, start_line, cls, sev = _extract_summary_fields(item)
        _, end_line = finding_match.finding_line_range(item)
        rule_id = cls if cls != "UNKNOWN" else "CODEMENDER-FINDING"
        title = str(
            item.get("title")
            or item.get("Title")
            or item.get("vuln_type")
            or item.get("VulnerabilityType")
            or rule_id
        ).strip()
        if rule_id not in rules_by_id:
            rules_by_id[rule_id] = {
                "id": rule_id,
                "shortDescription": {"text": title[:200]},
                "properties": {"security-severity": _SARIF_SCORE.get(sev, "4.0")},
            }
        region: dict[str, int] = {"startLine": max(1, start_line)}
        if end_line and end_line >= region["startLine"]:
            region["endLine"] = end_line
        res: dict[str, Any] = {
            "ruleId": rule_id,
            "level": _SARIF_LEVEL.get(sev, "warning"),
            "message": {"text": title},
            "properties": {
                "severity": sev,
                "source_ids": item.get("source_ids") or ([fid] if fid else []),
                "source_shards": item.get("source_shards") or [],
            },
        }
        if clean_file:
            res["locations"] = [{
                "physicalLocation": {
                    "artifactLocation": {"uri": clean_file},
                    "region": region,
                }
            }]
        results.append(res)

    driver: dict[str, Any] = {
        "name": "CodeMender",
        "informationUri": "https://cloud.google.com",
        "rules": list(rules_by_id.values()),
    }
    if tool_version:
        driver["version"] = tool_version

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{"tool": {"driver": driver}, "results": results}],
    }


def merge_sarif_documents(sarif_docs: list[dict]) -> dict:
    """Merges multiple SARIF 2.1.0 dicts into a single deduplicated SARIF 2.1.0 report."""
    base_driver: dict[str, Any] = {
        "name": "CodeMender",
        "informationUri": "https://cloud.google.com",
        "rules": [],
    }
    rules_by_id: dict[str, dict] = {}
    merged_results: list[dict] = []
    seen_result_keys: set[tuple[str, str, int, str]] = set()

    for doc in sarif_docs:
        if not isinstance(doc, dict):
            continue
        for run in doc.get("runs") or []:
            if not isinstance(run, dict):
                continue
            driver = ((run.get("tool") or {}).get("driver")) or {}
            if driver.get("version") and "version" not in base_driver:
                base_driver["version"] = driver["version"]
            for rule in driver.get("rules") or []:
                if isinstance(rule, dict) and rule.get("id") and rule["id"] not in rules_by_id:
                    rules_by_id[rule["id"]] = rule

            for res in run.get("results") or []:
                if not isinstance(res, dict):
                    continue
                res_copy = json.loads(json.dumps(res))
                rule_id = str(res_copy.get("ruleId") or "")
                uri = ""
                start_line = 0
                locs = res_copy.get("locations") or []
                if locs and isinstance(locs[0], dict):
                    ploc = locs[0].get("physicalLocation") or {}
                    art_loc = ploc.get("artifactLocation") or {}
                    uri = finding_match.normalize_path(art_loc.get("uri") or "")
                    try:
                        start_line = int(((ploc.get("region") or {}).get("startLine")) or 0)
                    except (TypeError, ValueError):
                        start_line = 0
                    if uri and isinstance(ploc.get("artifactLocation"), dict):
                        ploc["artifactLocation"]["uri"] = uri
                if is_internal_scaffold_file(uri):
                    continue
                msg_prefix = str(((res_copy.get("message") or {}).get("text")) or "")[:120]
                dedup_key = (rule_id, uri, start_line, msg_prefix)
                if dedup_key in seen_result_keys:
                    continue
                seen_result_keys.add(dedup_key)
                merged_results.append(res_copy)

    base_driver["rules"] = list(rules_by_id.values())
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{"tool": {"driver": base_driver}, "results": merged_results}],
    }


def _collect_incomplete_flags(
    plan: dict,
    shard_metas: list[dict],
    incomplete_reasons: list[str],
) -> tuple[bool, list[str]]:
    reasons = list(incomplete_reasons)
    meta_by_id = {
        m.get("shard_id"): m for m in shard_metas if isinstance(m, dict) and m.get("shard_id")
    }
    planned_shards = (plan or {}).get("shards") or []
    for shard in planned_shards:
        sid = shard.get("shard_id")
        if sid and sid not in meta_by_id:
            reasons.append(f"{sid}: missing shard metadata")
    for meta in shard_metas:
        if not isinstance(meta, dict):
            continue
        sid = meta.get("shard_id") or "unknown"
        ec = int(meta.get("exit_code") or 0)
        if meta.get("incomplete") or ec in (50, 124):
            entry = f"{sid}: exit_code={ec} (incomplete / budget or stall cap)"
            if not any(r.startswith(f"{sid}:") for r in reasons):
                reasons.append(entry)
        elif ec != 0:
            entry = f"{sid}: exit_code={ec}"
            if not any(r.startswith(f"{sid}:") for r in reasons):
                reasons.append(entry)
    return bool(reasons), reasons


def render_consolidated_summary(
    repo: str,
    ref: str,
    plan: dict,
    shard_metas: list[dict],
    merged_findings: list[dict],
    incomplete_reasons: list[str],
) -> str:
    """Renders ``summary.md`` with shard status, incomplete-coverage banner, and severity counts."""
    sev_counts = {k: 0 for k in SEVERITY_ORDER}
    for item in merged_findings:
        sev = _extract_summary_fields(item)[4]
        sev_counts[sev] = sev_counts.get(sev, 0) + 1

    meta_by_id = {
        m.get("shard_id"): m for m in shard_metas if isinstance(m, dict) and m.get("shard_id")
    }
    planned_shards = (plan or {}).get("shards") or []
    any_incomplete, all_reasons = _collect_incomplete_flags(plan, shard_metas, incomplete_reasons)

    status_str = (
        "WARNING: Incomplete (partial, missing, or exit-50/124 budget-capped shards)"
        if any_incomplete
        else "Completed"
    )
    lines = [
        "### CodeMender Consolidated Baseline Scan Summary",
        f"- **Repository:** `{repo}` (`{ref}`)",
        (
            f"- **Strategy:** `{(plan or {}).get('effective_strategy', 'sharded')}` | "
            f"**Shards Reported:** `{len(meta_by_id)}/{len(planned_shards) or len(meta_by_id)}`"
        ),
        f"- **Scan Status:** {status_str}",
        (
            f"- **Deduplicated Findings:** **{len(merged_findings)}** "
            f"(Critical: {sev_counts['CRITICAL']} | High: {sev_counts['HIGH']} | "
            f"Medium: {sev_counts['MEDIUM']} | Low: {sev_counts['LOW']} | "
            f"Info: {sev_counts['INFO']})"
        ),
        "",
    ]

    if any_incomplete:
        lines.extend([
            "> [!WARNING]",
            "> **Partial coverage detected — do not treat zero findings as a clean baseline.**",
            "> One or more shards did not complete cleanly (for example, `exit 50` stall/budget cap,",
            "> `exit 124` timeout, non-zero failure, or missing shard output):",
        ])
        for reason in all_reasons:
            lines.append(f"> - `{reason}`")
        lines.append("")

    if planned_shards or shard_metas:
        lines.extend([
            "| Shard | Status | Duration | Findings | Target Paths |",
            "| :--- | :--- | ---: | ---: | :--- |",
        ])
        shard_ids = [s["shard_id"] for s in planned_shards] or sorted(meta_by_id.keys())
        planned_map = {s["shard_id"]: s for s in planned_shards}
        for sid in shard_ids:
            meta = meta_by_id.get(sid)
            planned = planned_map.get(sid) or {}
            tpaths = (meta or {}).get("target_paths") or planned.get("target_paths") or []
            path_cell = ", ".join(f"`{tp}`" for tp in tpaths[:3])
            if len(tpaths) > 3:
                path_cell += f" *(+{len(tpaths) - 3})*"
            if not meta:
                lines.append(f"| `{sid}` | Missing | — | — | {path_cell} |")
                continue
            ec = int(meta.get("exit_code") or 0)
            inc = bool(meta.get("incomplete")) or ec in (50, 124)
            st_cell = f"Incomplete (exit {ec})" if inc else ("Clean" if ec == 0 else f"Failed (exit {ec})")
            dur = f"{int(meta.get('duration_sec') or 0)}s"
            fcnt = int(meta.get("finding_count") or 0)
            lines.append(f"| `{sid}` | {st_cell} | {dur} | {fcnt} | {path_cell} |")
        lines.append("")

    if merged_findings:
        lines.extend([
            "#### Deduplicated Security Findings",
            "| ID | Severity | CWE / Class | Location | Shards |",
            "| :--- | :--- | :--- | :--- | :--- |",
        ])
        for item in merged_findings[:50]:
            fid, cfile, sline, cls, sev = _extract_summary_fields(item)
            loc = f"`{cfile}:{sline}`" if sline > 0 else f"`{cfile}`"
            shards = item.get("source_shards") or ([item["shard_id"]] if item.get("shard_id") else [])
            shard_cell = ", ".join(f"`{s}`" for s in shards)
            lines.append(f"| `{(fid or 'n/a')[:8]}` | **{sev}** | `{cls}` | {loc} | {shard_cell} |")
        if len(merged_findings) > 50:
            lines.append(f"\n*...and {len(merged_findings) - 50} additional finding(s) in `findings.json`.*")
        lines.append("")

    return "\n".join(lines)


def consolidate_directory(
    shards_root: str,
    plan_path: str,
    artifacts_dir: str,
    repo: str,
    ref: str,
    threshold: float = finding_match.CROSS_SHARD_DEFAULT_THRESHOLD,
) -> dict:
    """Consolidates downloaded shard directories under ``shards_root/<shard_id>/``."""
    os.makedirs(artifacts_dir, exist_ok=True)
    plan: dict = {}
    if plan_path and os.path.isfile(plan_path):
        try:
            with open(plan_path, "r", encoding="utf-8") as handle:
                plan = json.load(handle)
        except (OSError, json.JSONDecodeError):
            plan = {}

    shard_payloads: list[tuple[str, Any]] = []
    sarif_docs: list[dict] = []
    shard_metas: list[dict] = []
    combined_logs: list[str] = []

    if os.path.isdir(shards_root):
        for shard_name in sorted(os.listdir(shards_root)):
            sdir = os.path.join(shards_root, shard_name)
            if not os.path.isdir(sdir):
                continue

            meta_p = os.path.join(sdir, "shard-meta.json")
            if os.path.isfile(meta_p):
                try:
                    with open(meta_p, "r", encoding="utf-8") as handle:
                        shard_metas.append(json.load(handle))
                except (OSError, json.JSONDecodeError):
                    pass

            f_json = os.path.join(sdir, "findings.json")
            if os.path.isfile(f_json):
                try:
                    with open(f_json, "r", encoding="utf-8") as handle:
                        shard_payloads.append((shard_name, json.load(handle)))
                except (OSError, json.JSONDecodeError):
                    pass

            f_sarif = os.path.join(sdir, "codemender.sarif")
            if os.path.isfile(f_sarif):
                try:
                    with open(f_sarif, "r", encoding="utf-8") as handle:
                        sarif_docs.append(json.load(handle))
                except (OSError, json.JSONDecodeError):
                    pass

            f_log = os.path.join(sdir, "cm-find.log")
            if os.path.isfile(f_log):
                try:
                    with open(f_log, "r", encoding="utf-8", errors="replace") as handle:
                        txt = handle.read()
                    combined_logs.append(f"===== [{shard_name}] =====\n{txt[-12000:]}\n")
                except OSError:
                    pass

    merged_findings, inc_reasons = merge_findings_lists(shard_payloads, threshold=threshold)
    if sarif_docs:
        merged_sarif = merge_sarif_documents(sarif_docs)
    else:
        merged_sarif = findings_to_sarif(merged_findings)

    any_incomplete, all_reasons = _collect_incomplete_flags(plan, shard_metas, inc_reasons)
    summary_md = render_consolidated_summary(repo, ref, plan, shard_metas, merged_findings, inc_reasons)

    with open(os.path.join(artifacts_dir, "findings.json"), "w", encoding="utf-8") as handle:
        json.dump(merged_findings, handle, indent=2)
    with open(os.path.join(artifacts_dir, "codemender.sarif"), "w", encoding="utf-8") as handle:
        json.dump(merged_sarif, handle, indent=2)
    with open(os.path.join(artifacts_dir, "summary.md"), "w", encoding="utf-8") as handle:
        handle.write(summary_md)
    if combined_logs:
        with open(os.path.join(artifacts_dir, "cm-find.log"), "w", encoding="utf-8") as handle:
            handle.write("\n".join(combined_logs))

    return {
        "finding_count": len(merged_findings),
        "sarif_result_count": len(merged_sarif["runs"][0]["results"]),
        "shards_consolidated": len(shard_metas) or len(shard_payloads),
        "any_incomplete": any_incomplete,
        "incomplete_reasons": all_reasons,
    }


def _parse_issue_metadata(body: str) -> Optional[dict]:
    match = _METADATA_BLOCK_RE.search(body or "")
    if not match:
        return None
    try:
        parsed = json.loads(match.group(1))
        return parsed if isinstance(parsed, dict) else None
    except json.JSONDecodeError:
        return None


def publish_github_issues(
    repo: str,
    ref: str,
    findings: list[dict],
    token: str,
    *,
    threshold: float = finding_match.CROSS_SHARD_DEFAULT_THRESHOLD,
    max_issues: int = 50,
    dry_run: bool = False,
    api_base: str = "https://api.github.com",
    client: Any = None,
) -> dict:
    """Opt-in GitHub REST API issue publisher (uses REST only; never GraphQL).

    Deduplicates against open issues labeled ``codemender`` using embedded
    ``codemender-finding-metadata`` comments and ``finding_match.score_finding_similarity``.
    """
    if not _REPO_NAME_RE.match(repo or ""):
        raise ValueError(f"Invalid repository name: {repo!r}")
    if not token and not dry_run:
        raise ValueError("GITHUB_TOKEN is required when create_issues is enabled.")

    headers = {
        "Accept": "application/vnd.github+json",
        "Authorization": f"Bearer {token}",
        "X-GitHub-Api-Version": "2022-11-28",
    }

    owns_client = False
    if client is None:
        import httpx
        client = httpx.Client(timeout=30.0, headers=headers)
        owns_client = True

    try:
        existing_meta: list[dict] = []
        if not dry_run:
            resp = client.get(
                f"{api_base}/repos/{repo}/issues",
                params={"state": "open", "labels": "codemender", "per_page": 100},
                headers=headers,
            )
            resp.raise_for_status()
            for issue in resp.json() or []:
                if isinstance(issue, dict) and "pull_request" not in issue:
                    meta = _parse_issue_metadata(issue.get("body") or "")
                    if meta:
                        existing_meta.append(meta)

        created = 0
        skipped_existing = 0
        for item in findings[: max(0, int(max_issues))]:
            if any(finding_match.score_finding_similarity(ex, item) >= threshold for ex in existing_meta):
                skipped_existing += 1
                continue
            fid, clean_file, start_line, cls, sev = _extract_summary_fields(item)
            _, end_line = finding_match.finding_line_range(item)
            title_text = str(
                item.get("title") or item.get("Title") or item.get("vuln_type") or cls
            ).strip()
            issue_title = f"[CodeMender] [{sev}] {title_text} ({clean_file})"[:240]
            meta_payload = {
                "id": fid,
                "filepath": clean_file,
                "cwe": cls,
                "title": title_text,
                "start_line": start_line,
                "end_line": end_line or start_line,
                "severity": sev,
                "source_ids": item.get("source_ids") or ([fid] if fid else []),
                "source_shards": item.get("source_shards") or [],
                "source_models": item.get("source_models") or [],
            }
            desc = str(item.get("description") or item.get("Description") or "").strip()
            body_lines = [
                f"### {title_text}",
                "",
                f"- **Severity:** `{sev}`",
                f"- **Class / CWE:** `{cls}`",
                f"- **Location:** `{clean_file}:{start_line}`" if start_line else f"- **Location:** `{clean_file}`",
                f"- **Ref:** `{ref}`",
            ]
            if desc:
                body_lines.extend(["", desc])
            body_lines.extend([
                "",
                "<!-- codemender-finding-metadata",
                json.dumps(meta_payload, indent=2),
                "-->",
            ])
            labels = ["codemender", f"severity:{sev.lower()}"]
            if not dry_run:
                post_resp = client.post(
                    f"{api_base}/repos/{repo}/issues",
                    json={"title": issue_title, "body": "\n".join(body_lines), "labels": labels},
                    headers=headers,
                )
                post_resp.raise_for_status()
            existing_meta.append(meta_payload)
            created += 1

        return {"created": created, "skipped_existing": skipped_existing}
    finally:
        if owns_client:
            client.close()
