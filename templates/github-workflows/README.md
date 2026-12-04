# GitHub Actions Workflow Templates

All workflow templates act strictly as **thin keyless event dispatchers** via Workload Identity Federation (WIF). No scanning or AI compute executes on GitHub-hosted runner VMs, and every third-party action is pinned to a full 40-character commit SHA.

## Included Templates

| Template | Destination on Protected Repo (`main`) | Runtime Target | Purpose |
| :--- | :--- | :--- | :--- |
| [`.github/workflows/codemender-wif.yml.example`](../../.github/workflows/codemender-wif.yml.example) | `.github/workflows/codemender-wif.yml` | Cloud Run Service (`codemender-webhook`) | PR security gate + `/verify`, `/fix`, `/dismiss`, `/cancel` slash commands |
| [`codemender-baseline-scan.yml.example`](./codemender-baseline-scan.yml.example) | `.github/workflows/codemender-baseline-scan.yml` | Cloud Run Job (`codemender-scan-job`, `7200s` timeout) | 3-stage parallel baseline scan (`plan` → `scan-shard` up to `max-parallel: 8` → `consolidate` + SARIF upload) |

## Setup for Parallel Baseline Scans

1. **Bootstrap the Cloud Run Job** (reuses the same image as `codemender-backend`):
   ```bash
   ./deploy.sh --project YOUR_PROJECT_ID --region YOUR_REGION --repo OWNER/REPO
   ```
2. **Allow the baseline workflow in Workload Identity Federation** (keeps `WIF_CONDITION=strict` pinned to `refs/heads/main`):
   ```bash
   APPLY_CONDITION=true ./scripts/setup_wif.sh --allow-baseline-workflow YOUR_PROJECT_ID OWNER/REPO YOUR_REGION
   ```
   This updates the OIDC attribute condition to admit only `codemender-wif.yml@refs/heads/main` and `codemender-baseline-scan.yml@refs/heads/main`, grants `roles/run.developer` on `codemender-scan-job`, and grants `roles/storage.objectViewer` on `gs://YOUR_PROJECT_ID-artifacts` to download `scan-plan.json`, `summary.md`, and `codemender.sarif`.
3. **Copy `codemender-baseline-scan.yml.example`** to `.github/workflows/codemender-baseline-scan.yml` on `main` and replace the placeholders below.

## Placeholder Reference

| Placeholder | How to retrieve |
| :--- | :--- |
| `YOUR_PROJECT_NUMBER` | `gcloud projects describe PROJECT_ID --format='value(projectNumber)'` |
| `YOUR_PROJECT_ID` | Your Google Cloud project ID |
| `YOUR_REGION` | Cloud Run region hosting `codemender-scan-job` (default `us-central1`) |

## Outputs & Opt-In GitHub Issues

- **Default outputs:** Consolidated `codemender.sarif` (uploaded to **Security → Code scanning** when `upload_sarif: true`), `findings.json`, and `summary.md` (written to GCS under `gs://<bucket>/<owner>/<repo>/scans/<scan_run_id>/consolidated/` and appended to `$GITHUB_STEP_SUMMARY`).
- **Opt-in GitHub Issues:** Set `create_issues: true` on `workflow_dispatch` to open deduplicated issues via the GitHub REST API (requires `GITHUB_TOKEN` secret in Secret Manager with issue write permission).
- **Domain risk tokens:** Pass `extra_risk_tokens` (for example `processor:6,gateway:5,scriptable`) to boost repository-specific attack-surface directories/filenames when `strategy: auto` selects top-K components on mega-monorepos.
- **Incomplete shards:** If any shard hits exit code `50` (budget/stall cap), `124` (timeout), or fails to write metadata, `summary.md` renders a warning banner and emits a `::warning::` annotation. Set `fail_on_incomplete: true` to exit `50` from the `consolidate` job after publishing partial SARIF results.
