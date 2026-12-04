# Copyright 2023 Google LLC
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

"""Maps a stored finding onto the findings of a fresh local re-scan.

Dashboard / comment-triggered verify and fix flows re-scan the workspace, and the
CodeMender CLI may assign new finding IDs. ``select_finding`` picks the local finding
that corresponds to the stored one, or returns None when the match is not certain.
It never falls back to the first local finding (GEMINI.md "Finding Mapping Guard").

Stdlib only so it can be unit tested without Google Cloud dependencies.
"""

import re
from typing import Optional

LINE_WINDOW = 15

_PATH_KEYS = ("filepath", "file_path", "file", "path", "target_file")
_LINE_KEYS = ("line_number", "line", "start_line", "lineno")
_CLASS_KEYS = ("vuln_type", "type", "category", "vulnerability_type")
_CWE_KEYS = ("cwe", "cwe_id")

_CWE_RE = re.compile(r"\bcwe[\s_-]*(\d+)\b", re.IGNORECASE)
_PATH_LINE_SUFFIX_RE = re.compile(r":(\d+)(?::\d+)?$")
_SESSION_PREFIX_RE = re.compile(r"^/?tmp/session-[^/]+/")

# Well-known vulnerability names mapped to their CWE so "SQL Injection" == "CWE-89".
# Matched on word boundaries against lowercased text with '-', '_' and '/' turned into spaces.
_CLASS_SYNONYMS = tuple((re.compile(pattern), cwe) for pattern, cwe in (
    (r"\bnosql injection\b", "cwe-943"),
    (r"\bsql injection\b|\bsqli\b", "cwe-89"),
    (r"\bcommand injection\b|\bshell injection\b", "cwe-78"),
    (r"\bcode injection\b", "cwe-94"),
    (r"\bcross ?site scripting\b|\bxss\b", "cwe-79"),
    (r"\bserver ?side request forgery\b|\bssrf\b", "cwe-918"),
    (r"\b(?:path|directory) traversal\b", "cwe-22"),
    (r"\binsecure direct object references?\b|\bidor\b", "cwe-639"),
    (r"\bhard ?coded (?:secrets?|credentials?|passwords?|api keys?|keys?)\b", "cwe-798"),
    (r"\bmass assignment\b", "cwe-915"),
    (r"\bopen redirect\b", "cwe-601"),
    (r"\bxml external entit(?:y|ies)\b|\bxxe\b", "cwe-611"),
    (r"\b(?:insecure|unsafe|untrusted) deserialization\b", "cwe-502"),
    (r"\bauthentication bypass\b", "cwe-287"),
    (r"\bcross ?site request forgery\b|\bcsrf\b", "cwe-352"),
    (r"\bldap injection\b", "cwe-90"),
    (r"\bxpath injection\b", "cwe-643"),
    (r"\btemplate injection\b|\bssti\b", "cwe-1336"),
))


def _clean(value) -> str:
    return str(value).strip() if value not in (None, "") else ""


def _normalize_text(value) -> str:
    text = re.sub(r"[-_/]+", " ", str(value).lower())
    return re.sub(r"\s+", " ", text).strip()


def normalize_path(path) -> str:
    """Normalizes a finding path: strips ':line[:col]', './', leading '/', and /tmp/session-*/ prefixes."""
    if not path:
        return ""
    normalized = str(path).strip().replace("\\", "/")
    normalized = _PATH_LINE_SUFFIX_RE.sub("", normalized)
    normalized = _SESSION_PREFIX_RE.sub("", normalized)
    while normalized.startswith("./"):
        normalized = normalized[2:]
    normalized = re.sub(r"/+", "/", normalized).lstrip("/")
    return normalized.lower()


def finding_path(finding: dict) -> str:
    for key in _PATH_KEYS:
        normalized = normalize_path(finding.get(key))
        if normalized:
            return normalized
    return ""


def finding_line(finding: dict) -> Optional[int]:
    for key in _LINE_KEYS:
        value = finding.get(key)
        if value is None or isinstance(value, bool):
            continue
        try:
            line = int(value)
        except (TypeError, ValueError):
            continue
        if line > 0:
            return line
    for key in _PATH_KEYS:
        value = finding.get(key)
        if isinstance(value, str):
            match = _PATH_LINE_SUFFIX_RE.search(value.strip())
            if match:
                return int(match.group(1))
    return None


def vuln_class(finding: dict) -> str:
    """Returns a normalized vulnerability class: 'cwe-<n>' when a CWE is known or implied, else the lowercased label."""
    labels = [_clean(finding.get(key)) for key in _CWE_KEYS + _CLASS_KEYS]
    for label in labels:
        match = _CWE_RE.search(label)
        if match:
            return f"cwe-{int(match.group(1))}"
    class_labels = [_normalize_text(finding.get(key)) for key in _CLASS_KEYS if _clean(finding.get(key))]
    for label in class_labels:
        for pattern, cwe in _CLASS_SYNONYMS:
            if pattern.search(label):
                return cwe
    return class_labels[0] if class_labels else ""


# CWE IDs cm uses interchangeably for the same weakness. Fingerprints use the family, so a
# reclassification between them does not re-key a finding; severity still uses the reported CWE.
# Distinct weaknesses at the same sink (e.g. XSS vs template injection) stay separate on purpose:
# a dismissal must not silently carry over to a more severe classification.
_FINGERPRINT_FAMILIES = {
    "cwe-77": "cwe-78",                          # command injection
    "cwe-602": "cwe-472",                        # client-controlled values (e.g. a price)
    "cwe-259": "cwe-798", "cwe-321": "cwe-798",  # hardcoded secrets
    "cwe-23": "cwe-22", "cwe-36": "cwe-22",      # path traversal
}


def fingerprint_class(finding: dict) -> str:
    """The class used in fingerprints: vuln_class() folded into its CWE family."""
    cls = vuln_class(finding) or "unknown"
    return _FINGERPRINT_FAMILIES.get(cls, cls)


_TEXT_KEYS = ("title", "description", "vuln_type", "type", "category", "vulnerability_type")
_IDENTIFIER_RE = re.compile(r"\b[A-Za-z_][A-Za-z0-9_]{2,}\b")
_STOPWORDS = frozenset({
    "the", "and", "for", "with", "from", "into", "that", "this", "allows", "allow",
    "vulnerability", "insecure", "improper", "neutralization", "special", "elements",
    "used", "command", "injection", "direct", "object", "reference", "idor", "cwe",
    "high", "critical", "medium", "low", "user", "input", "data", "file", "path",
    "function", "method", "endpoint", "request", "response", "handler",
})


def _camel_parts(word: str) -> list[str]:
    parts = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", word).lower().split()
    return [p for p in parts if len(p) >= 3 and p not in _STOPWORDS]


def _finding_tokens(finding: dict) -> tuple[frozenset[str], frozenset[str]]:
    """Returns (identifiers, tokens) extracted from title/description/type fields."""
    raw_chunks = [_clean(finding.get(k)) for k in _TEXT_KEYS if _clean(finding.get(k))]
    joined = " ".join(raw_chunks)
    identifiers = set()
    tokens = set()
    for ident in _IDENTIFIER_RE.findall(joined):
        low = ident.lower()
        if low in _STOPWORDS or _CWE_RE.fullmatch(low):
            continue
        # CamelCase or snake_case symbols (e.g. viewInvoiceHandler, update_profile)
        if "_" in ident or any(c.isupper() for c in ident[1:]):
            identifiers.add(low)
            tokens.update(_camel_parts(ident))
        if len(low) >= 3:
            tokens.add(low)
    return frozenset(identifiers), frozenset(tokens)


def _unique_text_match(target: dict, findings: list) -> Optional[dict]:
    """Resolves multiple same-file same-CWE candidates by unique handler/identifier or token overlap."""
    target_idents, target_tokens = _finding_tokens(target)
    if not target_idents and not target_tokens:
        return None
    scored = []
    for finding in findings:
        cand_idents, cand_tokens = _finding_tokens(finding)
        ident_overlap = len(target_idents & cand_idents)
        token_overlap = len(target_tokens & cand_tokens)
        score = ident_overlap * 10 + token_overlap
        scored.append((score, ident_overlap, token_overlap, finding))
    if not scored:
        return None
    best_score = max(s[0] for s in scored)
    if best_score <= 0:
        return None
    winners = [s[3] for s in scored if s[0] == best_score]
    return winners[0] if len(winners) == 1 else None


def _unique_nearest(target: dict, findings: list) -> Optional[dict]:
    """Returns the single finding closest to the target line, or None if lines are unknown or tied."""
    target_line = finding_line(target)
    if target_line is not None:
        ranked = []
        for finding in findings:
            line = finding_line(finding)
            if line is not None:
                ranked.append((abs(line - target_line), finding))
        if ranked:
            best = min(distance for distance, _ in ranked)
            nearest = [finding for distance, finding in ranked if distance == best]
            if len(nearest) == 1:
                return nearest[0]
            return _unique_text_match(target, nearest)
    return _unique_text_match(target, findings)


def select_finding(target: dict, local_findings: list) -> Optional[dict]:
    """Selects the local finding that corresponds to ``target``, or None if not certain.

    Order: exact ``id`` (ignored when both sides name different files); exact
    ``fingerprint``; otherwise local findings in the same normalized file with the same
    normalized vulnerability class (CWE-aware) and, when both have line numbers, at most
    LINE_WINDOW lines apart. One candidate is returned as-is; several are resolved by a
    unique nearest line or unique handler/title token overlap, else None. Never falls back
    to ``local_findings[0]``.
    """
    if not isinstance(target, dict) or not local_findings:
        return None
    candidates = [finding for finding in local_findings if isinstance(finding, dict)]
    if not candidates:
        return None

    target_path = finding_path(target)

    # 1. Exact ID.
    target_id = _clean(target.get("id"))
    if target_id:
        for finding in candidates:
            if _clean(finding.get("id")) != target_id:
                continue
            local_path = finding_path(finding)
            if target_path and local_path and target_path != local_path:
                continue
            return finding

    # 2. Exact fingerprint.
    target_fingerprint = _clean(target.get("fingerprint"))
    if target_fingerprint:
        fingerprint_matches = [f for f in candidates if _clean(f.get("fingerprint")) == target_fingerprint]
        if len(fingerprint_matches) == 1:
            return fingerprint_matches[0]
        if fingerprint_matches:
            return _unique_nearest(target, fingerprint_matches)

    # 3. Same file + same vulnerability class (+ nearby line when both are known).
    target_class = vuln_class(target)
    if not target_path or not target_class:
        return None
    target_line = finding_line(target)
    matches = []
    for finding in candidates:
        if finding_path(finding) != target_path or vuln_class(finding) != target_class:
            continue
        line = finding_line(finding)
        if target_line is not None and line is not None and abs(line - target_line) > LINE_WINDOW:
            continue
        matches.append(finding)
    if len(matches) == 1:
        return matches[0]
    if len(matches) > 1:
        return _unique_nearest(target, matches)
    return None


# =============================================================================
# Cross-shard / baseline multi-signal deduplication
# =============================================================================
# Deliberately separate from ``select_finding`` and PR-gate delta reconciliation:
#   * Same-PR findings and dismissal carry-over stay on exact fingerprints so a
#     dismissal can never silently cover a distinct weakness or second sink.
#   * Baseline / sharded scans merge overlapping findings across shards or model
#     tiers while preserving the highest reported severity and full provenance.

CROSS_SHARD_LINE_WINDOW = 25
CROSS_SHARD_DEFAULT_THRESHOLD = 0.70

_START_LINE_KEYS = _LINE_KEYS + ("StartLine", "LineNumber", "Line")
_END_LINE_KEYS = ("end_line", "EndLine", "endLine", "end_lineno")
_ID_KEYS = ("id", "finding_id", "FindingID")
_SHARD_KEYS = ("shard_id", "ShardID", "shard")
_MODEL_KEYS = ("model", "Model")
_SEVERITY_KEYS = ("severity", "Severity")

_SEVERITY_RANK = {
    "CRITICAL": 5,
    "HIGH": 4,
    "MEDIUM": 3,
    "LOW": 2,
    "INFO": 1,
    "UNKNOWN": 0,
}

# Tight CWE equivalence families used ONLY for cross-shard baseline clustering.
# Distinct weaknesses that can share a sink (e.g. XSS CWE-79 vs. SSTI CWE-1336,
# SQLi CWE-89 vs. command injection CWE-78) remain strictly separate.
_CROSS_SHARD_FAMILIES = {
    **_FINGERPRINT_FAMILIES,
    "cwe-73": "cwe-22",    # external control of file name / path traversal
    "cwe-80": "cwe-79",    # basic XSS
    "cwe-88": "cwe-78",    # argument injection
    "cwe-95": "cwe-94",    # eval injection / code injection
    "cwe-96": "cwe-94",    # static code injection
    "cwe-284": "cwe-639",  # improper access control / IDOR drift across models
    "cwe-863": "cwe-639",  # incorrect authorization / IDOR drift across models
    "cwe-564": "cwe-89",   # ORM / SQL injection
    "cwe-776": "cwe-611",  # XML entity expansion / XXE
}

_FALLBACK_WORD_RE = re.compile(r"[a-z0-9]{2,}")


def _canonical_finding_view(finding: dict) -> dict:
    """Projects lowercase and PascalCase CLI finding keys onto canonical keys."""
    view = dict(finding)
    if not any(_clean(view.get(k)) for k in _PATH_KEYS):
        for alt in ("FilePath", "File", "Path", "TargetFile"):
            if _clean(finding.get(alt)):
                view["filepath"] = finding[alt]
                break
    if not any(_clean(view.get(k)) for k in _CWE_KEYS):
        for alt in ("CWE", "Cwe", "VulnerabilityID"):
            if _clean(finding.get(alt)):
                view["cwe"] = finding[alt]
                break
    if not any(_clean(view.get(k)) for k in _CLASS_KEYS):
        for alt in ("VulnerabilityType", "Type", "Category"):
            if _clean(finding.get(alt)):
                view["vuln_type"] = finding[alt]
                break
    if not _clean(view.get("title")):
        for alt in ("Title", "Name"):
            if _clean(finding.get(alt)):
                view["title"] = finding[alt]
                break
    if not _clean(view.get("description")):
        for alt in ("Description", "Summary", "summary"):
            if _clean(finding.get(alt)):
                view["description"] = finding[alt]
                break
    return view


def _finding_id(finding: dict) -> str:
    for key in _ID_KEYS:
        val = _clean(finding.get(key))
        if val:
            return val
    return ""


def _parse_positive_int(value) -> Optional[int]:
    if value is None or isinstance(value, bool):
        return None
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        return None
    return parsed if parsed > 0 else None


def _normalize_severity(finding: dict) -> str:
    for key in _SEVERITY_KEYS:
        raw = _clean(finding.get(key)).upper()
        if not raw:
            continue
        for level in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
            if level in raw:
                return level
    return "UNKNOWN"


def finding_line_range(finding: dict) -> tuple[Optional[int], Optional[int]]:
    """Returns ``(start_line, end_line)`` for a finding, supporting snake_case and PascalCase."""
    if not isinstance(finding, dict):
        return None, None
    start: Optional[int] = None
    for key in _START_LINE_KEYS:
        start = _parse_positive_int(finding.get(key))
        if start is not None:
            break
    if start is None:
        start = finding_line(_canonical_finding_view(finding))
    end: Optional[int] = None
    for key in _END_LINE_KEYS:
        end = _parse_positive_int(finding.get(key))
        if end is not None:
            break
    if start is None:
        return None, None
    if end is None or end < start:
        end = start
    return start, end


def _cross_shard_family(cls: str) -> str:
    if not cls:
        return ""
    return _CROSS_SHARD_FAMILIES.get(cls, cls)


def _lexical_tokens(view: dict) -> frozenset[str]:
    idents, tokens = _finding_tokens(view)
    combined = idents | tokens
    if combined:
        return combined
    chunks = [_clean(view.get(k)) for k in ("title", "vuln_type", "type", "category") if _clean(view.get(k))]
    raw = _normalize_text(" ".join(chunks))
    return frozenset(w for w in _FALLBACK_WORD_RE.findall(raw) if not _CWE_RE.fullmatch(w))


def _have_incompatible_cwes(cls_a: str, cls_b: str) -> bool:
    """True when both findings resolve to known CWE IDs in distinct equivalence families."""
    return (
        cls_a.startswith("cwe-")
        and cls_b.startswith("cwe-")
        and _cross_shard_family(cls_a) != _cross_shard_family(cls_b)
    )


def score_finding_similarity(a: dict, b: dict) -> float:
    """Computes a multi-signal similarity score in ``[0.0, 1.0]`` for cross-shard deduplication.

    Signals:
      * Exact finding ID override (``1.0``) unless both sides specify different files.
      * Hard prerequisite: same non-empty normalized file path.
      * Distinct known non-family CWEs at the same file return ``0.0`` so unrelated
        weaknesses (e.g. XSS vs. SSTI) are never merged even at lower thresholds.
      * Weighted sum: ``0.35 * S_type + 0.35 * S_loc + 0.30 * S_text``.
    """
    if not isinstance(a, dict) or not isinstance(b, dict):
        return 0.0

    view_a = _canonical_finding_view(a)
    view_b = _canonical_finding_view(b)
    path_a = finding_path(view_a)
    path_b = finding_path(view_b)

    id_a = _finding_id(a)
    id_b = _finding_id(b)
    if id_a and id_a == id_b:
        if path_a and path_b and path_a != path_b:
            return 0.0
        return 1.0

    if not path_a or not path_b or path_a != path_b:
        return 0.0

    cls_a = vuln_class(view_a)
    cls_b = vuln_class(view_b)
    if _have_incompatible_cwes(cls_a, cls_b):
        return 0.0

    if cls_a and cls_a == cls_b:
        s_type = 1.0
    elif cls_a and cls_b and _cross_shard_family(cls_a) == _cross_shard_family(cls_b):
        s_type = 0.8
    else:
        s_type = 0.0

    start_a, end_a = finding_line_range(a)
    start_b, end_b = finding_line_range(b)
    if start_a is not None and start_b is not None and end_a is not None and end_b is not None:
        if min(end_a, end_b) >= max(start_a, start_b):
            s_loc = 1.0
        else:
            delta = max(start_a, start_b) - min(end_a, end_b)
            s_loc = max(0.0, 1.0 - (delta / float(CROSS_SHARD_LINE_WINDOW)))
    else:
        s_loc = 0.0

    toks_a = _lexical_tokens(view_a)
    toks_b = _lexical_tokens(view_b)
    union = toks_a | toks_b
    s_text = (len(toks_a & toks_b) / float(len(union))) if union else 0.0

    return round(0.35 * s_type + 0.35 * s_loc + 0.30 * s_text, 6)


def _append_unique(items: list[str], value) -> None:
    if isinstance(value, (list, tuple, set)):
        for elem in value:
            _append_unique(items, elem)
        return
    clean = _clean(value)
    if clean and clean not in items:
        items.append(clean)


def _extract_provenance(finding: dict) -> tuple[list[str], list[str], list[str]]:
    ids: list[str] = []
    shards: list[str] = []
    models: list[str] = []
    _append_unique(ids, finding.get("source_ids"))
    _append_unique(ids, _finding_id(finding))
    _append_unique(shards, finding.get("source_shards"))
    for key in _SHARD_KEYS:
        _append_unique(shards, finding.get(key))
    _append_unique(models, finding.get("source_models"))
    _append_unique(models, finding.get("models"))
    for key in _MODEL_KEYS:
        _append_unique(models, finding.get(key))
    return ids, shards, models


def deduplicate_cross_shard_findings(
    findings: list[dict],
    threshold: float = CROSS_SHARD_DEFAULT_THRESHOLD,
) -> list[dict]:
    """Clusters and merges duplicate baseline findings across shards or model runs.

    Guarantees:
      * Caller input dicts are never mutated.
      * Highest severity wins when merging (``CRITICAL > HIGH > MEDIUM > LOW > INFO > UNKNOWN``).
      * Merged findings carry the widest ``(start_line, end_line)`` span observed.
      * Distinct known non-family CWEs are never merged, even at the exact same line.
      * Each output dict includes deduplicated ``source_ids``, ``source_shards``, and
        ``source_models`` provenance lists.
    """
    clusters: list[dict] = []
    for raw in findings or ():
        if not isinstance(raw, dict):
            continue
        best_idx: Optional[int] = None
        best_score = -1.0
        for idx, existing in enumerate(clusters):
            score = score_finding_similarity(existing, raw)
            if score >= threshold and score > best_score:
                best_score = score
                best_idx = idx

        in_ids, in_shards, in_models = _extract_provenance(raw)
        if best_idx is None:
            entry = dict(raw)
            entry["source_ids"] = in_ids
            entry["source_shards"] = in_shards
            entry["source_models"] = in_models
            clusters.append(entry)
            continue

        target = clusters[best_idx]
        # Defensive guard: never drop a higher severity on merge.
        cur_sev = _normalize_severity(target)
        in_sev = _normalize_severity(raw)
        if _SEVERITY_RANK[in_sev] > _SEVERITY_RANK[cur_sev]:
            target["severity"] = in_sev
            if "Severity" in target:
                target["Severity"] = in_sev

        # Preserve widest line span.
        cur_start, cur_end = finding_line_range(target)
        in_start, in_end = finding_line_range(raw)
        starts = [v for v in (cur_start, in_start) if v is not None]
        ends = [v for v in (cur_end, in_end) if v is not None]
        if starts and ends:
            merged_start = min(starts)
            merged_end = max(ends)
            if cur_start is None or merged_start != cur_start or "start_line" in target:
                target["start_line"] = merged_start
            if cur_end is None or merged_end != cur_end or "end_line" in target or merged_end != merged_start:
                target["end_line"] = merged_end
            if "StartLine" in target:
                target["StartLine"] = merged_start
            if "EndLine" in target:
                target["EndLine"] = merged_end
            if "line_number" in target:
                target["line_number"] = merged_start

        _append_unique(target["source_ids"], in_ids)
        _append_unique(target["source_shards"], in_shards)
        _append_unique(target["source_models"], in_models)

    return clusters

