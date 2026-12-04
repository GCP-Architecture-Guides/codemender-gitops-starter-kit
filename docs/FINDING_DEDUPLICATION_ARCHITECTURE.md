# Finding Matching & Cross-Shard Deduplication Architecture

CodeMender uses **two intentionally distinct matching modes** in
[`backend/finding_match.py`](../backend/finding_match.py) because pull-request
security gates and parallel baseline scans have different safety invariants.

## Two Matching Modes

| Mode | Entry Point | Scope | Matching Rule | Why |
| :--- | :--- | :--- | :--- | :--- |
| **Exact PR Gate & Dismissal Carry-Over** | `select_finding()` / `reconcile_pr_findings_delta()` | Single PR head re-scans, `/verify`, `/fix`, dismissal retention | Exact `id`, exact `fingerprint`, or same file + exact `vuln_class` within `LINE_WINDOW = 15` (never falls back to `local_findings[0]`) | Two findings with the same fingerprint in one PR must **both** stay visible, and a dismissal must never silently cover a distinct or more severe weakness. |
| **Cross-Shard Baseline Deduplication** | `score_finding_similarity()` / `deduplicate_cross_shard_findings()` | Merging parallel baseline shards and multi-model runs | Multi-signal weighted score (`>= 0.70`) with hard same-file and compatible-CWE guards | Ephemeral Cloud Run containers generate fresh finding IDs, slightly shifted line ranges, and adjacent CWE labels across shards or model tiers. |

---

## Multi-Signal Scoring Engine (Cross-Shard Baseline)

```mermaid
flowchart TD
    A["Incoming Shard Finding\n(File, Line Span, CWE/Type, Title, Model)"] --> B{"Same Finding ID\nand Compatible Path?"}
    B -->|Yes| MATCH["Score = 1.0 (Merge)"]
    B -->|No| C{"Same Non-Empty\nNormalized File Path?"}
    C -->|No| SEP["Score = 0.0 (Keep Separate)"]
    C -->|Yes| D{"Known CWEs in\nDistinct Families?"}
    D -->|Yes| SEP
    D -->|No| SCORE["Compute Composite Score"]

    subgraph Weights ["Signal Weights"]
        SCORE --> W1["CWE / Family Match (0.35)"]
        SCORE --> W2["Line Overlap / Proximity (0.35)"]
        SCORE --> W3["Lexical Token Jaccard (0.30)"]
    end

    Weights --> EVAL{"Score >= 0.70?"}
    EVAL -->|Yes| MERGE["Merge into Cluster\n- Keep highest severity\n- Keep widest line span\n- Append source_ids / source_shards / source_models"]
    EVAL -->|No| SEP
```

### 1. Hard Prerequisites
- **Exact Finding ID override:** Two findings with the same non-empty ID (`id`, `finding_id`, or `FindingID`) score `1.0` unless both specify different normalized file paths (in which case they score `0.0`).
- **Normalized file path:** Both findings must resolve to the same non-empty repository-relative path (stripping `/tmp/session-*/`, `./`, leading `/`, and `:line[:col]` suffixes).
- **Incompatible CWE guard:** When both findings resolve to known CWE IDs (`cwe-<n>`) in **distinct** equivalence families (for example, XSS `CWE-79` vs. template injection `CWE-1336`, or SQL injection `CWE-89` vs. command injection `CWE-78`), the score is forced to `0.0` so distinct weaknesses sharing a sink are never merged—even if a caller lowers `threshold`.

### 2. Weighted Formula
$$\text{Score} = 0.35 \cdot S_{\text{type}} + 0.35 \cdot S_{\text{loc}} + 0.30 \cdot S_{\text{text}}$$

- **Vulnerability type ($S_{\text{type}}$, weight `0.35`):**
  - `1.0` for an exact normalized class match (`vuln_class(a) == vuln_class(b)`).
  - `0.8` when two CWEs belong to the same tight cross-shard family (e.g., `CWE-77` / `CWE-78` / `CWE-88`, `CWE-22` / `CWE-23` / `CWE-36` / `CWE-73`, `CWE-639` / `CWE-284` / `CWE-863`, `CWE-259` / `CWE-321` / `CWE-798`, `CWE-94` / `CWE-95` / `CWE-96`, `CWE-611` / `CWE-776`).
  - `0.0` otherwise (unclassified findings remain below the `0.70` default threshold against classified findings).
- **Line overlap and proximity ($S_{\text{loc}}$, weight `0.35`):**
  - `1.0` when `[a_start, a_end]` and `[b_start, b_end]` overlap.
  - $\max(0.0, 1.0 - \Delta / 25)$ when non-overlapping with line gap $\Delta$.
  - `0.0` when either finding omits line numbers.
- **Lexical similarity ($S_{\text{text}}$, weight `0.30`):**
  - Jaccard overlap $|T_A \cap T_B| / |T_A \cup T_B|$ over identifiers and normalized tokens extracted from title, description, and vulnerability type (falling back to raw non-CWE words when every token is filtered as a stopword).

### 3. Severity-Preserving Merge Semantics
When `deduplicate_cross_shard_findings()` merges a duplicate into an existing cluster:
1. Input dicts are never mutated.
2. **Highest severity wins** (`CRITICAL > HIGH > MEDIUM > LOW > INFO > UNKNOWN`).
3. **Widest line span wins** (`min(start_line)` through `max(end_line)`).
4. **Full provenance is retained** in deduplicated `source_ids`, `source_shards`, and `source_models` lists.
