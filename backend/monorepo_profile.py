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
#
# This code is for PoC environment only.
# This demo code is not built for production workload.

"""Neutral monorepo runtime profiling, GCS profile caching, and sparse-checkout helpers."""

import hashlib
import json
import logging
import os
import posixpath
import re
import shutil
import subprocess
import tarfile
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path

import gcs_helpers

logger = logging.getLogger(__name__)

_DEFAULT_MONOREPO_FILE_THRESHOLD = 10000
PROD_EXTENSIONS = frozenset({
    ".c", ".cc", ".cpp", ".cxx", ".h", ".hpp",
    ".go", ".py", ".java", ".kt", ".groovy", ".jsp", ".rs",
    ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx",
    ".rb", ".php", ".cs", ".sh", ".tf",
})
EXCLUDED_DIRS = frozenset({
    "node_modules", "vendor", "third_party", "dist", "build", "target", "out",
    "coverage", "__pycache__", ".venv", "venv", ".git", ".codemender", ".exploit",
    ".github", ".gradle", "test", "tests", "__tests__", "__mocks__", "testing",
    "testsuite", "testsuites", "test_suites", "test_utils", "scout", "qa",
    "integration-test", "integration-tests", "integrationtest",
    "generated-sources", "generated-test-sources",
    "fixtures", "test_fixtures", "cypress", "playwright",
    "docs", "doc", "examples", "benchmarks", "storybook",
})
EXCLUDED_SUFFIXES = (
    ".test.ts", ".test.tsx", ".test.js", ".test.jsx", ".test.mjs", ".test.py",
    ".spec.ts", ".spec.tsx", ".spec.js", ".spec.jsx", ".spec.mjs",
    ".cy.ts", ".cy.js",
    ".stories.ts", ".stories.tsx", ".stories.js", ".stories.jsx",
    ".mock.ts", ".mock.js",
    ".min.js", ".bundle.js", ".d.ts", ".snap", ".map", ".lock",
    "_test.go", "_test.py",
)
# Case-sensitive JVM test suffixes so classes like Audit.java, Submit.java, or Latest.java stay included.
CASE_SENSITIVE_EXCLUDED_SUFFIXES = (
    "Test.java", "Tests.java", "TestCase.java", "IT.java", "ITCase.java",
    "Test.kt", "Tests.kt", "Spec.kt",
    "Test.groovy", "Spec.groovy",
)
_MANIFEST_NAMES = (
    "package.json",
    "pnpm-workspace.yaml",
    "kibana.jsonc",
    "yarn.lock",
    "pnpm-lock.yaml",
    "package-lock.json",
    "tsconfig.json",
    "tsconfig.base.json",
    "pyproject.toml",
    "setup.py",
    "requirements.txt",
    "go.mod",
    "go.work",
    "pom.xml",
    "build.gradle",
    "build.gradle.kts",
    "settings.gradle",
    "settings.gradle.kts",
    "gradle.properties",
    "libs.versions.toml",
    "build.xml",
    "Cargo.toml",
)
_JVM_SCRIPTING_SIGNATURES = (
    ("rhino", "Mozilla Rhino"),
    ("commons-jelly", "Apache Commons Jelly"),
    ("commons-jexl", "Apache Commons JEXL"),
    ("spring-expression", "Spring Expression (SpEL)"),
    ("groovy", "Apache Groovy"),
    ("ognl", "OGNL"),
    ("freemarker", "FreeMarker"),
    ("velocity", "Apache Velocity"),
    ("nashorn", "Nashorn"),
)
_WORKSPACE_PROFILE_DIRS: dict[str, str] = {}

NODE24_TS_LOADER_SOURCE = """// Node 24 LTS native TypeScript + workspace alias + optional offline missing-module stub loader.
import fs from 'node:fs';
import module from 'node:module';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const EXTENSIONS = ['.ts', '.tsx', '.mts', '.cts', '.js', '.jsx', '.mjs', '.cjs'];
const STUB_PREFIX = 'cm-stub:';
const profileDir = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = process.env.CM_REPO_ROOT || process.cwd();
let aliases = {};
let packageRoots = {};

try {
  const raw = JSON.parse(fs.readFileSync(path.join(profileDir, 'module-map.json'), 'utf8'));
  aliases = raw.node_aliases || {};
  packageRoots = raw.package_roots || {};
} catch {
  // Proceed without workspace alias map if absent.
}

function resolveExistingFile(candidate) {
  if (fs.existsSync(candidate) && fs.statSync(candidate).isFile()) {
    return candidate;
  }
  for (const ext of EXTENSIONS) {
    if (fs.existsSync(candidate + ext) && fs.statSync(candidate + ext).isFile()) {
      return candidate + ext;
    }
  }
  if (fs.existsSync(candidate) && fs.statSync(candidate).isDirectory()) {
    for (const ext of EXTENSIONS) {
      const idx = path.join(candidate, 'index' + ext);
      if (fs.existsSync(idx) && fs.statSync(idx).isFile()) {
        return idx;
      }
    }
  }
  return null;
}

module.registerHooks({
  resolve(specifier, context, nextResolve) {
    if (aliases[specifier]) {
      const hit = resolveExistingFile(path.join(repoRoot, aliases[specifier]));
      if (hit) {
        return { shortCircuit: true, url: pathToFileURL(hit).href };
      }
    }
    for (const [pkgName, pkgDir] of Object.entries(packageRoots)) {
      if (specifier.startsWith(`${pkgName}/`)) {
        const rest = specifier.slice(pkgName.length + 1);
        const hit = resolveExistingFile(path.join(repoRoot, pkgDir, rest));
        if (hit) {
          return { shortCircuit: true, url: pathToFileURL(hit).href };
        }
      }
    }
    if ((specifier.startsWith('./') || specifier.startsWith('../') || specifier.startsWith('/')) && context.parentURL?.startsWith('file:')) {
      const parentDir = path.dirname(fileURLToPath(context.parentURL));
      const stripped = specifier.endsWith('.js') ? specifier.slice(0, -3) : specifier;
      const resolved = resolveExistingFile(path.resolve(parentDir, stripped));
      if (resolved) {
        return { shortCircuit: true, url: pathToFileURL(resolved).href };
      }
    }
    try {
      return nextResolve(specifier, context);
    } catch (err) {
      if (process.env.CM_AUTO_STUB_MISSING === '1' && !specifier.startsWith('node:')) {
        return { shortCircuit: true, url: STUB_PREFIX + encodeURIComponent(specifier), format: 'module' };
      }
      throw err;
    }
  },
  load(url, context, nextLoad) {
    if (url.startsWith(STUB_PREFIX)) {
      return {
        shortCircuit: true,
        format: 'module',
        source: `
const makeProxy = () => new Proxy(function () { return makeProxy(); }, {
  get(_t, prop) { return prop === 'then' ? undefined : makeProxy(); },
  apply() { return makeProxy(); },
  construct() { return makeProxy(); }
});
export default makeProxy();
`,
      };
    }
    if (url.endsWith('.ts') || url.endsWith('.tsx') || url.endsWith('.mts') || url.endsWith('.cts')) {
      const filePath = fileURLToPath(url);
      const raw = fs.readFileSync(filePath, 'utf8');
      const stripped = module.stripTypeScriptTypes(raw, { mode: 'strip' });
      return { shortCircuit: true, format: 'module', source: stripped };
    }
    return nextLoad(url, context);
  },
});
"""


def _safe_repo_slug(repo_name: str | None) -> str:
    slug = re.sub(r"[^A-Za-z0-9._-]+", "_", (repo_name or "local").strip("/"))
    return slug or "local"


def _profile_base_dir(profile_root: str | None = None) -> Path:
    if profile_root:
        return Path(profile_root)
    cm_home = os.environ.get("CM_HOME") or os.path.join(os.path.expanduser("~"), ".codemender")
    return Path(cm_home) / "profiles"


def _workspace_map_path(profile_root: str | None = None) -> Path:
    return _profile_base_dir(profile_root) / "workspace_map.json"


def _record_workspace_profile(workspace_path: str, profile_dir: str, profile_root: str | None = None) -> None:
    resolved_ws = str(Path(workspace_path).resolve())
    _WORKSPACE_PROFILE_DIRS[resolved_ws] = profile_dir
    map_path = _workspace_map_path(profile_root)
    try:
        map_path.parent.mkdir(parents=True, exist_ok=True)
        existing = {}
        if map_path.is_file():
            existing = json.loads(map_path.read_text(encoding="utf-8") or "{}")
        existing[resolved_ws] = profile_dir
        map_path.write_text(json.dumps(existing, sort_keys=True), encoding="utf-8")
    except Exception as err:
        logger.debug(f"Could not persist workspace profile map at {map_path}: {err}")


def render_cm_config_yaml(default_model: str = "gemini-4-hydrogen") -> str:
    """Renders valid ~/.codemender/config.yaml aligned with CodeMender CLI v0.26.0 structs."""
    safe_model = re.sub(r'[^A-Za-z0-9._:@/-]', '', (default_model or "gemini-4-hydrogen").strip()) or "gemini-4-hydrogen"
    return (
        "# CodeMender CLI configuration.\n"
        f'model: "{safe_model}"\n\n'
        "scan:\n"
        "  extensions:\n"
        '    include: [".py", ".java", ".kt", ".groovy", ".jsp", ".go", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".c", ".cc", ".cpp", ".h", ".rb", ".php", ".sh", ".tf"]\n'
        '    exclude: [".min.js", ".generated.go", ".pb.go", ".d.ts", ".test.ts", ".test.tsx", ".test.js", ".test.jsx", ".spec.ts", ".spec.tsx", ".spec.js", ".spec.jsx"]\n'
        '  exclude_dirs: ["node_modules", ".git", ".gradle", "dist", "build", "coverage", "__pycache__", ".venv", "venv", "target", "vendor", "testsuite", "testsuites", "integration-test", "integration-tests", "generated-sources", "generated-test-sources"]\n'
        "  max_file_size_kb: 500\n"
        "  incremental: true\n\n"
        "output:\n"
        "  format: table\n"
        "  plain: true\n\n"
        "tools:\n"
        "  confirm_commands: false\n"
        "  confirm_writes: false\n\n"
        "execution:\n"
        "  interactive_mode: false\n"
        "  stall_detection: true\n\n"
        "security:\n"
        "  trust_repo_instructions: false\n"
    )


def render_command_policy_yaml() -> str:
    """Renders valid ~/.codemender/command_policy.yaml (block_patterns) for offline Cloud Run runs."""
    return (
        "# Command execution policy for headless Cloud Run workers.\n"
        "block_patterns:\n"
        '  - "rm -rf /"\n'
        '  - "yarn install"\n'
        '  - "npm install"\n'
        '  - "pnpm install"\n'
        '  - "pip install"\n'
        '  - "curl .*\\\\|.*sh"\n'
        '  - "wget .*\\\\|.*sh"\n'
        '  - "\\\\bgit\\\\s+log\\\\b.*(-S|-G|--grep)"\n'
    )


def count_workspace_files(workspace_path: str) -> int:
    """Counts repository source files via `git ls-files`, falling back to a bounded walk."""
    ws = Path(workspace_path)
    if not ws.is_dir():
        return 0
    try:
        res = subprocess.run(
            ["git", "ls-files", "-z"],
            cwd=ws,
            capture_output=True,
            timeout=15,
            check=False,
        )
        if res.returncode == 0 and res.stdout:
            return len([p for p in res.stdout.split(b"\x00") if p])
    except Exception as err:
        logger.debug(f"git ls-files count failed in {workspace_path}: {err}")

    total = 0
    for _root, dirs, files in os.walk(ws):
        dirs[:] = [d for d in dirs if d not in {".git", "node_modules", ".venv", "__pycache__"}]
        total += len(files)
    return total


def _collect_manifest_paths(ws: Path) -> list[Path]:
    found: list[Path] = []
    manifest_set = set(_MANIFEST_NAMES)
    for name in _MANIFEST_NAMES:
        candidate = ws / name
        if candidate.is_file():
            found.append(candidate)
    for child in sorted(ws.iterdir()) if ws.is_dir() else ():
        if not child.is_dir() or child.name in {".git", "node_modules", ".venv", "dist", "build"}:
            continue
        for name in manifest_set:
            candidate = child / name
            if candidate.is_file():
                found.append(candidate)
    return sorted(found, key=lambda p: p.relative_to(ws).as_posix())


def _parse_ls_tree_z(raw: bytes) -> list[tuple[str, str, str]]:
    """Parses `git ls-tree -z` output into `(obj_type, sha, rel_path)` tuples."""
    parsed: list[tuple[str, str, str]] = []
    for entry in raw.split(b"\x00"):
        if not entry or b"\t" not in entry:
            continue
        meta, path_b = entry.split(b"\t", 1)
        parts = meta.decode("ascii", errors="ignore").split()
        if len(parts) != 3:
            continue
        _, obj_type, sha = parts
        rel = path_b.decode("utf-8", errors="surrogateescape")
        parsed.append((obj_type, sha, rel))
    return parsed


def _git_manifest_shas(ws: Path) -> tuple[bool, list[tuple[str, str]], list[str]]:
    """Reads root and depth-1 manifest blob SHAs from Git trees without fetching promisor blobs."""
    if not (ws / ".git").exists():
        return False, [], []
    skip_dirs = {".git", "node_modules", ".venv", "dist", "build"}
    manifest_set = set(_MANIFEST_NAMES)
    try:
        root_res = subprocess.run(
            ["git", "ls-tree", "-z", "HEAD"],
            cwd=ws,
            capture_output=True,
            timeout=15,
            check=False,
        )
        if root_res.returncode != 0:
            return False, [], []
        root_entries = _parse_ls_tree_z(root_res.stdout)
        manifests: list[tuple[str, str]] = []
        top_dirs: list[str] = []
        top_names: list[str] = []
        for obj_type, sha, rel in root_entries:
            if rel != ".git":
                top_names.append(rel)
            if obj_type == "blob" and rel in manifest_set:
                manifests.append((rel, sha))
            elif obj_type == "tree" and rel not in skip_dirs:
                top_dirs.append(f"{rel}/")

        for i in range(0, len(top_dirs), 200):
            chunk = top_dirs[i : i + 200]
            sub_res = subprocess.run(
                ["git", "ls-tree", "-z", "HEAD", "--", *chunk],
                cwd=ws,
                capture_output=True,
                timeout=15,
                check=False,
            )
            if sub_res.returncode != 0:
                return False, [], []
            for obj_type, sha, rel in _parse_ls_tree_z(sub_res.stdout):
                if obj_type == "blob" and rel.rsplit("/", 1)[-1] in manifest_set:
                    manifests.append((rel, sha))
        manifests.sort(key=lambda item: item[0])
        return True, manifests, sorted(top_names)
    except Exception as err:
        logger.debug(f"git ls-tree manifest hash failed in {ws}: {err}")
        return False, [], []


def compute_profile_hash(workspace_path: str) -> str:
    """Computes a deterministic SHA-256 prefix over sorted root and top-level manifests.

    In Git repositories this hashes blob SHAs from `git ls-tree HEAD` so the hash is identical
    across full checkouts, narrowed sparse checkouts, and `--filter=blob:none --no-checkout`
    partial clones without triggering per-blob promisor fetches.
    """
    ws = Path(workspace_path)
    hasher = hashlib.sha256()
    if not ws.is_dir():
        return hasher.hexdigest()[:16]

    used_git, git_manifests, top_names = _git_manifest_shas(ws)
    if used_git:
        if git_manifests:
            for rel, sha in git_manifests:
                hasher.update(rel.encode("utf-8"))
                hasher.update(b"\x00")
                hasher.update(sha.encode("ascii"))
                hasher.update(b"\x00")
        else:
            hasher.update("\n".join(top_names).encode("utf-8"))
        return hasher.hexdigest()[:16]

    manifests = _collect_manifest_paths(ws)
    for path in manifests:
        rel = path.relative_to(ws).as_posix()
        hasher.update(rel.encode("utf-8"))
        hasher.update(b"\x00")
        try:
            hasher.update(path.read_bytes())
        except OSError:
            pass
        hasher.update(b"\x00")

    if not manifests:
        top_entries = sorted(p.name for p in ws.iterdir() if p.name != ".git")
        hasher.update("\n".join(top_entries).encode("utf-8"))
    return hasher.hexdigest()[:16]


def _detect_languages(ws: Path, sample_limit: int = 500) -> list[str]:
    langs: set[str] = set()
    ext_map = {
        ".py": "python",
        ".js": "javascript",
        ".jsx": "javascript",
        ".mjs": "javascript",
        ".cjs": "javascript",
        ".ts": "typescript",
        ".tsx": "typescript",
        ".go": "go",
        ".java": "java",
        ".tf": "terraform",
        ".rb": "ruby",
        ".php": "php",
        ".rs": "rust",
    }
    seen = 0
    for _root, dirs, files in os.walk(ws):
        dirs[:] = [d for d in dirs if d not in {".git", "node_modules", ".venv", "dist", "build"}]
        for fname in files:
            ext = Path(fname).suffix.lower()
            if ext in ext_map:
                langs.add(ext_map[ext])
            seen += 1
            if seen >= sample_limit:
                return sorted(langs)
    return sorted(langs)


def _safe_extract_tar(archive_path: Path, dest_dir: Path) -> bool:
    """Extracts a .tar.zst or .tar.gz archive safely with path-traversal protection."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    if archive_path.name.endswith(".tar.zst"):
        zstd_bin = shutil.which("zstd")
        if not zstd_bin:
            return False
        res = subprocess.run(
            ["tar", "--use-compress-program=zstd", "-xf", str(archive_path), "-C", str(dest_dir)],
            capture_output=True,
            timeout=60,
            check=False,
        )
        return res.returncode == 0 and (dest_dir / "profile.json").is_file()

    with tarfile.open(archive_path, "r:gz") as tf:
        try:
            tf.extractall(dest_dir, filter="data")
        except TypeError:
            base = dest_dir.resolve()
            for member in tf.getmembers():
                target = (dest_dir / member.name).resolve()
                if not str(target).startswith(str(base) + os.sep) and target != base:
                    raise ValueError(f"Unsafe archive member path: {member.name}")
            tf.extractall(dest_dir)
    return (dest_dir / "profile.json").is_file()


def _pack_archive(src_dir: Path, tmp_dir: Path) -> Path:
    zstd_bin = shutil.which("zstd")
    if zstd_bin:
        archive_path = tmp_dir / "profile.tar.zst"
        res = subprocess.run(
            ["tar", "--use-compress-program=zstd", "-cf", str(archive_path), "-C", str(src_dir), "."],
            capture_output=True,
            timeout=60,
            check=False,
        )
        if res.returncode == 0 and archive_path.is_file():
            return archive_path

    archive_path = tmp_dir / "profile.tar.gz"
    with tarfile.open(archive_path, "w:gz") as tf:
        for item in sorted(src_dir.iterdir()):
            tf.add(item, arcname=item.name)
    return archive_path


def _hydrate_from_gcs(repo_name: str, profile_hash: str, profile_dir: Path) -> bool:
    with tempfile.TemporaryDirectory(prefix="cm-prof-dl-") as tmp_dir:
        tmp = Path(tmp_dir)
        candidates = ["profile.tar.zst", "profile.tar.gz"] if shutil.which("zstd") else ["profile.tar.gz"]
        for name in candidates:
            archive = tmp / name
            if gcs_helpers.download_repo_profile(repo_name, profile_hash, str(archive)):
                if _safe_extract_tar(archive, profile_dir):
                    return True
    return False


def strip_jsonc_comments(raw_text: str) -> str:
    """Strips `//` line comments, `/* */` block comments, and trailing commas from JSONC."""
    if not raw_text:
        return "{}"
    out: list[str] = []
    i = 0
    n = len(raw_text)
    in_str = False
    esc = False
    while i < n:
        ch = raw_text[i]
        if in_str:
            out.append(ch)
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
            out.append(ch)
            i += 1
        elif ch == "/" and i + 1 < n and raw_text[i + 1] == "/":
            i += 2
            while i < n and raw_text[i] != "\n":
                i += 1
        elif ch == "/" and i + 1 < n and raw_text[i + 1] == "*":
            i += 2
            while i + 1 < n and not (raw_text[i] == "*" and raw_text[i + 1] == "/"):
                i += 1
            i += 2
        else:
            out.append(ch)
            i += 1
    return re.sub(r",(\s*[}\]])", r"\1", "".join(out))


def is_pruned_production_file(rel_path: str) -> bool:
    """Returns True when `rel_path` is a non-test, non-vendor production source file."""
    clean = (rel_path or "").replace("\\", "/").lstrip("./")
    if not clean:
        return False
    parts = clean.split("/")
    for seg in parts[:-1]:
        if seg.lower() in EXCLUDED_DIRS:
            return False
    orig_base = parts[-1]
    if any(orig_base.endswith(sfx) for sfx in CASE_SENSITIVE_EXCLUDED_SUFFIXES):
        return False
    base = orig_base.lower()
    if any(base.endswith(sfx) for sfx in EXCLUDED_SUFFIXES):
        return False
    _, ext = os.path.splitext(base)
    return ext in PROD_EXTENSIONS


def classify_repo_scale(total_tracked_files: int, pruned_prod_files: int) -> dict:
    """Maps repository file counts to scale tier and tuned CodeMender runtime parameters."""
    if pruned_prod_files > 2500 or total_tracked_files > 10000:
        tier = "mega"
        deep_workers = 4
        diff_max_neighbors = 0
        sparse_checkout = True
    elif pruned_prod_files > 250 or total_tracked_files > 2500:
        tier = "large"
        deep_workers = 4
        diff_max_neighbors = 3
        sparse_checkout = total_tracked_files > 10000
    else:
        tier = "small"
        deep_workers = 6
        diff_max_neighbors = 10
        sparse_checkout = False
    return {
        "scale_tier": tier,
        "total_tracked_files": int(total_tracked_files),
        "pruned_prod_files": int(pruned_prod_files),
        "recommended_deep_workers": deep_workers,
        "diff_max_neighbors": diff_max_neighbors,
        "enable_sparse_checkout": sparse_checkout,
    }


def list_git_tree_entries(workspace_path: str) -> list[tuple[str, str]]:
    """Lists `(rel_path, blob_sha)` entries from `HEAD` (falling back to a bounded filesystem walk)."""
    ws = Path(workspace_path)
    if not ws.is_dir():
        return []
    if (ws / ".git").exists():
        try:
            res = subprocess.run(
                ["git", "ls-tree", "-r", "-z", "HEAD"],
                cwd=ws,
                capture_output=True,
                timeout=30,
                check=False,
            )
            if res.returncode == 0 and res.stdout:
                entries: list[tuple[str, str]] = []
                for obj_type, sha, rel in _parse_ls_tree_z(res.stdout):
                    if obj_type == "blob":
                        entries.append((rel, sha))
                return entries
        except Exception as err:
            logger.debug(f"git ls-tree -r failed in {workspace_path}: {err}")

    walked: list[tuple[str, str]] = []
    for root, dirs, files in os.walk(ws):
        dirs[:] = sorted(d for d in dirs if d not in {".git", "node_modules", ".venv", "__pycache__"})
        for fname in sorted(files):
            rel = Path(root, fname).relative_to(ws).as_posix()
            walked.append((rel, ""))
    return walked


def batch_checkout_partial_manifests(workspace_path: str) -> None:
    """Batch-fetches manifest blobs in a `--filter=blob:none --no-checkout` partial clone.

    Piping thousands of unfetched promisor SHAs to `git cat-file --batch` triggers sequential
    HTTPS fetches; checking out only manifest globs via `--no-cone` sparse-checkout downloads
    them in a single packfile (~2s on a 138k-file monorepo).
    """
    patterns: list[str] = []
    for name in sorted(_MANIFEST_NAMES):
        patterns.extend([f"/{name}", f"/**/{name}"])
    patterns.extend(["/*.csproj", "/**/*.csproj", "/*.sln", "/**/*.sln"])
    try:
        init_res = subprocess.run(
            ["git", "-C", workspace_path, "sparse-checkout", "init", "--no-cone"],
            capture_output=True,
            timeout=30,
            check=False,
        )
        if init_res.returncode != 0:
            return
        set_res = subprocess.run(
            ["git", "-C", workspace_path, "sparse-checkout", "set", "--no-cone", "--stdin"],
            input=("\n".join(patterns) + "\n").encode("utf-8"),
            capture_output=True,
            timeout=30,
            check=False,
        )
        if set_res.returncode != 0:
            return
        subprocess.run(
            ["git", "-C", workspace_path, "checkout", "-q", "HEAD"],
            capture_output=True,
            timeout=120,
            check=False,
        )
    except Exception:
        pass


def read_manifest_blobs(workspace_path: str, manifest_entries: list[tuple[str, str]]) -> dict[str, str]:
    """Reads manifest contents keyed by `rel_path` with promisor-safe batch sparse prefetch."""
    contents: dict[str, str] = {}
    missing: list[tuple[str, str]] = []
    for rel_path, sha in manifest_entries:
        abs_p = os.path.join(workspace_path, rel_path)
        if os.path.isfile(abs_p):
            try:
                with open(abs_p, "r", encoding="utf-8", errors="replace") as fh:
                    contents[rel_path] = fh.read()
                continue
            except OSError:
                pass
        if re.fullmatch(r"[0-9a-f]{40}", sha or ""):
            missing.append((rel_path, sha))

    if missing and os.path.exists(os.path.join(workspace_path, ".git")):
        promisor_res = subprocess.run(
            ["git", "-C", workspace_path, "config", "--get", "remote.origin.promisor"],
            capture_output=True,
            text=True,
            check=False,
        )
        if promisor_res.returncode == 0 and promisor_res.stdout.strip().lower() == "true":
            batch_checkout_partial_manifests(workspace_path)
            still_missing: list[tuple[str, str]] = []
            for rel_path, sha in missing:
                abs_p = os.path.join(workspace_path, rel_path)
                if os.path.isfile(abs_p):
                    try:
                        with open(abs_p, "r", encoding="utf-8", errors="replace") as fh:
                            contents[rel_path] = fh.read()
                        continue
                    except OSError:
                        pass
                still_missing.append((rel_path, sha))
            missing = still_missing

    if missing and os.path.exists(os.path.join(workspace_path, ".git")):
        sha_to_paths: dict[str, list[str]] = {}
        for rel_path, sha in missing:
            sha_to_paths.setdefault(sha, []).append(rel_path)
        try:
            proc = subprocess.run(
                ["git", "-C", workspace_path, "cat-file", "--batch"],
                input=("\n".join(sha_to_paths.keys()) + "\n").encode("ascii"),
                capture_output=True,
                timeout=60,
                check=False,
            )
            if proc.returncode == 0 and proc.stdout:
                buf = proc.stdout
                pos = 0
                blen = len(buf)
                while pos < blen:
                    nl = buf.find(b"\n", pos)
                    if nl == -1:
                        break
                    header = buf[pos:nl].decode("ascii", errors="ignore").split()
                    pos = nl + 1
                    if len(header) >= 3 and header[1] == "blob":
                        obj_sha = header[0]
                        size = int(header[2])
                        body = buf[pos : pos + size].decode("utf-8", errors="replace")
                        pos += size + 1
                        for rp in sha_to_paths.get(obj_sha, ()):
                            contents[rp] = body
        except Exception as err:
            logger.debug(f"git cat-file --batch failed in {workspace_path}: {err}")
    return contents


def _resolve_package_entrypoint(pkg_dir: str, all_files_set: set[str], candidates: list[str]) -> str:
    for raw in candidates:
        clean = (raw or "").strip().lstrip("./")
        if not clean:
            continue
        base = f"{pkg_dir}/{clean}".strip("/") if pkg_dir else clean
        base_no_js = base[:-3] if base.endswith(".js") else base
        for probe in (base, f"{base_no_js}.ts", f"{base_no_js}.tsx", f"{base_no_js}.js"):
            if probe in all_files_set:
                return probe
    for fb in ("src/index.ts", "src/index.tsx", "src/index.js", "index.ts", "index.tsx", "index.js"):
        full = f"{pkg_dir}/{fb}".strip("/") if pkg_dir else fb
        if full in all_files_set:
            return full
    return ""


def _xml_local_tag(elem) -> str:
    return elem.tag.rsplit("}", 1)[-1] if isinstance(elem.tag, str) else ""


def _resolve_pom_props(value: str, props: dict[str, str]) -> str:
    resolved = (value or "").strip()
    if not resolved or "${" not in resolved:
        return resolved
    for _ in range(3):
        updated = re.sub(
            r"\$\{([A-Za-z0-9_.-]+)\}",
            lambda m: props.get(m.group(1), m.group(0)),
            resolved,
        )
        if updated == resolved:
            break
        resolved = updated
    return resolved


def _detect_jvm_scripting_tokens(text: str) -> list[str]:
    low = (text or "").lower()
    return [label for needle, label in _JVM_SCRIPTING_SIGNATURES if needle in low]


def _parse_pom_metadata(raw_xml: str) -> dict:
    """Parses Maven `pom.xml` coordinates, parent relativePath, properties, modules, and deps."""
    empty = {
        "group_id": "",
        "artifact_id": "",
        "packaging": "jar",
        "parent": None,
        "modules": [],
        "dependencies": [],
        "scripting_engines": [],
    }
    try:
        root = ET.fromstring(raw_xml)
    except Exception:
        return empty

    group_id = ""
    artifact_id = ""
    packaging = "jar"
    parent_info: dict | None = None
    props: dict[str, str] = {}
    modules: list[str] = []
    raw_dep_nodes: list = []

    for child in root:
        cname = _xml_local_tag(child)
        if cname == "groupId" and child.text:
            group_id = child.text.strip()
        elif cname == "artifactId" and child.text:
            artifact_id = child.text.strip()
        elif cname == "packaging" and child.text:
            packaging = child.text.strip() or "jar"
        elif cname == "parent":
            p_gid = ""
            p_aid = ""
            rel_path = "../pom.xml"
            has_rel_tag = False
            for pchild in child:
                pname = _xml_local_tag(pchild)
                if pname == "groupId" and pchild.text:
                    p_gid = pchild.text.strip()
                elif pname == "artifactId" and pchild.text:
                    p_aid = pchild.text.strip()
                elif pname == "relativePath":
                    has_rel_tag = True
                    rel_path = (pchild.text or "").strip()
            if p_gid or p_aid or has_rel_tag:
                parent_info = {
                    "group_id": p_gid,
                    "artifact_id": p_aid,
                    "relative_path": rel_path,
                    "has_relative_path_tag": has_rel_tag,
                }
        elif cname == "properties":
            for prop in child:
                key = _xml_local_tag(prop)
                if key and prop.text is not None:
                    props[key] = prop.text.strip()
        elif cname == "modules":
            for mod in child:
                if _xml_local_tag(mod) == "module" and mod.text and mod.text.strip():
                    modules.append(mod.text.strip())
        elif cname == "dependencies":
            raw_dep_nodes.extend(dep for dep in child if _xml_local_tag(dep) == "dependency")
        elif cname == "dependencyManagement":
            for dm_child in child:
                if _xml_local_tag(dm_child) != "dependencies":
                    continue
                for dep in dm_child:
                    if _xml_local_tag(dep) != "dependency":
                        continue
                    dtype = ""
                    dscope = ""
                    for dchild in dep:
                        dn = _xml_local_tag(dchild)
                        if dn == "type" and dchild.text:
                            dtype = dchild.text.strip().lower()
                        elif dn == "scope" and dchild.text:
                            dscope = dchild.text.strip().lower()
                    if dtype == "pom" and dscope == "import":
                        raw_dep_nodes.append(dep)

    parent_gid = (parent_info or {}).get("group_id", "")
    effective_gid = group_id or parent_gid
    if effective_gid:
        props.setdefault("project.groupId", effective_gid)
        props.setdefault("pom.groupId", effective_gid)
    if parent_gid:
        props.setdefault("project.parent.groupId", parent_gid)
    if artifact_id:
        props.setdefault("project.artifactId", artifact_id)

    deps: list[tuple[str, str]] = []
    scripting: set[str] = set()
    for dep in raw_dep_nodes:
        d_gid = ""
        d_aid = ""
        for dchild in dep:
            dn = _xml_local_tag(dchild)
            if dn == "groupId" and dchild.text:
                d_gid = _resolve_pom_props(dchild.text, props)
            elif dn == "artifactId" and dchild.text:
                d_aid = _resolve_pom_props(dchild.text, props)
        if not d_aid or "${" in d_aid:
            continue
        if "${" in d_gid:
            d_gid = ""
        deps.append((d_gid, d_aid))
        scripting.update(_detect_jvm_scripting_tokens(f"{d_gid}:{d_aid}"))

    return {
        "group_id": _resolve_pom_props(effective_gid, props),
        "artifact_id": _resolve_pom_props(artifact_id, props),
        "packaging": packaging,
        "parent": parent_info,
        "modules": modules,
        "dependencies": deps,
        "scripting_engines": sorted(scripting),
    }


def _parse_pom_artifact_and_deps(raw_xml: str) -> tuple[str, list[str]]:
    """Backwards-compatible wrapper returning `(artifact_id, [dep_artifact_ids])`."""
    meta = _parse_pom_metadata(raw_xml)
    return meta["artifact_id"], [aid for _, aid in meta["dependencies"]]


def _extract_gradle_includes(raw_text: str) -> list[str]:
    paths: list[str] = []
    for match in re.finditer(r"\binclude\s*(?:\(([^)]*)\)|([^\n;]+))", raw_text):
        body = match.group(1) if match.group(1) is not None else match.group(2)
        for q in re.findall(r"""['"]([^'"]+)['"]""", body or ""):
            rel = q.strip().lstrip(":").replace(":", "/").strip("/")
            if rel:
                paths.append(rel)
    return paths


def _extract_gradle_project_deps(raw_text: str) -> list[str]:
    return [
        q.strip().lstrip(":").replace(":", "/").strip("/")
        for q in re.findall(r"""\bproject\s*\(\s*['"](:[^'"]+)['"]\s*\)""", raw_text)
        if q.strip().lstrip(":")
    ]


def extract_workspace_metadata(
    workspace_path: str,
    entries: list[tuple[str, str]] | None = None,
    manifest_entries: list[tuple[str, str]] | None = None,
) -> dict:
    """Extracts JS/TS aliases, Python/Go/Maven/Gradle roots, and 1-hop `package_deps`."""
    all_entries = entries if entries is not None else list_git_tree_entries(workspace_path)
    all_files_set = {p for p, _ in all_entries}
    manifest_set = set(_MANIFEST_NAMES) - {"yarn.lock", "pnpm-lock.yaml", "package-lock.json", "requirements.txt"}
    if manifest_entries is None:
        m_entries = [(p, sha) for p, sha in all_entries if os.path.basename(p) in manifest_set]
    else:
        m_entries = [(p, sha) for p, sha in manifest_entries if os.path.basename(p) in manifest_set]
    manifest_texts = read_manifest_blobs(workspace_path, m_entries)

    node_aliases: dict[str, str] = {}
    package_roots: dict[str, str] = {}
    python_roots: set[str] = set()
    go_modules: dict[str, str] = {}
    java_modules: dict[str, str] = {}
    java_coordinates: dict[str, str] = {}
    java_artifact_dirs: dict[str, list[str]] = {}
    java_parents: dict[str, str] = {}
    maven_build_roots: set[str] = set()
    jvm_scripting_engines: set[str] = set()
    raw_js_deps: dict[str, set[str]] = {}
    raw_kbn_deps: dict[str, set[str]] = {}
    raw_pom_deps: dict[str, list[tuple[str, str]]] = {}
    raw_pom_parents: dict[str, dict] = {}
    raw_gradle_deps: dict[str, list[str]] = {}
    gradle_modules: set[str] = set()

    for rel_path, raw in manifest_texts.items():
        if os.path.basename(rel_path) != "kibana.jsonc":
            continue
        pkg_dir = os.path.dirname(rel_path)
        try:
            data = json.loads(strip_jsonc_comments(raw))
        except Exception:
            continue
        if not isinstance(data, dict):
            continue
        mod_id = str(data.get("id") or "").strip()
        if not mod_id:
            continue
        package_roots[mod_id] = pkg_dir
        entry = _resolve_package_entrypoint(pkg_dir, all_files_set, [])
        if entry:
            node_aliases[mod_id] = entry
        for sub in ("server", "public", "common"):
            sub_idx = f"{pkg_dir}/{sub}/index.ts".strip("/")
            if sub_idx in all_files_set:
                node_aliases[f"{mod_id}/{sub}"] = sub_idx
        if pkg_dir:
            kdeps = raw_kbn_deps.setdefault(pkg_dir, set())
            for field in ("requiredPlugins", "optionalPlugins", "requiredBundles"):
                vals = data.get(field)
                if isinstance(vals, list):
                    for v in vals:
                        if isinstance(v, str) and v.strip():
                            kdeps.add(v.strip())

    for rel_path, raw in manifest_texts.items():
        if os.path.basename(rel_path) != "package.json":
            continue
        pkg_dir = os.path.dirname(rel_path)
        try:
            data = json.loads(raw)
        except Exception:
            continue
        if not isinstance(data, dict):
            continue
        name = str(data.get("name") or "").strip()
        if not name or not pkg_dir:
            continue
        package_roots.setdefault(name, pkg_dir)
        jdeps = raw_js_deps.setdefault(pkg_dir, set())
        for dep_field in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
            dep_obj = data.get(dep_field)
            if isinstance(dep_obj, dict):
                for dname in dep_obj.keys():
                    if isinstance(dname, str) and dname.strip():
                        jdeps.add(dname.strip())
        cands: list[str] = []
        exports_field = data.get("exports")
        if isinstance(exports_field, str):
            cands.append(exports_field)
        elif isinstance(exports_field, dict):
            dot = exports_field.get(".")
            if isinstance(dot, str):
                cands.append(dot)
            elif isinstance(dot, dict):
                for k in ("source", "types", "import", "default", "require"):
                    if isinstance(dot.get(k), str):
                        cands.append(dot[k])
        for field in ("source", "module", "main", "types"):
            if isinstance(data.get(field), str):
                cands.append(data[field])
        entry = _resolve_package_entrypoint(pkg_dir, all_files_set, cands)
        if entry and name not in node_aliases:
            node_aliases[name] = entry

    for ts_name in ("tsconfig.base.json", "tsconfig.json"):
        raw = manifest_texts.get(ts_name)
        if not raw:
            continue
        try:
            data = json.loads(strip_jsonc_comments(raw))
        except Exception:
            continue
        compiler_opts = (data or {}).get("compilerOptions") or {}
        base_url = str(compiler_opts.get("baseUrl") or ".").strip().strip("/")
        if base_url == ".":
            base_url = ""
        paths_map = compiler_opts.get("paths") or {}
        if not isinstance(paths_map, dict):
            continue
        for alias_pat, targets in paths_map.items():
            if not isinstance(targets, list) or not targets or "*" in alias_pat:
                continue
            target0 = str(targets[0] or "").strip().lstrip("./")
            if not target0:
                continue
            full_target = f"{base_url}/{target0}".strip("/") if base_url else target0
            if full_target in all_files_set:
                node_aliases.setdefault(alias_pat, full_target)
            else:
                entry = _resolve_package_entrypoint(full_target, all_files_set, [])
                if entry:
                    node_aliases.setdefault(alias_pat, entry)

    for rel_path, raw in manifest_texts.items():
        base = os.path.basename(rel_path)
        pkg_dir = os.path.dirname(rel_path)
        if base in ("pyproject.toml", "setup.py"):
            src_dir = f"{pkg_dir}/src".strip("/") if pkg_dir else "src"
            if any(f.startswith(src_dir + "/") for f in all_files_set):
                python_roots.add(src_dir)
            elif pkg_dir:
                python_roots.add(pkg_dir)
        elif base == "go.mod":
            m = re.search(r"^\s*module\s+(\S+)", raw, re.MULTILINE)
            if m:
                go_modules[m.group(1).strip()] = pkg_dir or "."
        elif base == "pom.xml":
            pmeta = _parse_pom_metadata(raw)
            gid = pmeta["group_id"]
            art_id = pmeta["artifact_id"]
            mod_dir = pkg_dir or "."
            if pmeta["modules"] or mod_dir == ".":
                maven_build_roots.add(mod_dir)
            if art_id and pkg_dir:
                java_modules.setdefault(art_id, pkg_dir)
                java_artifact_dirs.setdefault(art_id, []).append(pkg_dir)
                package_roots.setdefault(f"maven:{art_id}", pkg_dir)
            if gid and art_id:
                coord = f"{gid}:{art_id}"
                java_coordinates.setdefault(coord, mod_dir)
                if pkg_dir:
                    package_roots.setdefault(f"maven:{coord}", pkg_dir)
            if pkg_dir and pmeta["dependencies"]:
                raw_pom_deps[pkg_dir] = pmeta["dependencies"]
            if pkg_dir and pmeta["parent"]:
                raw_pom_parents[pkg_dir] = pmeta["parent"]
            jvm_scripting_engines.update(pmeta["scripting_engines"])
        elif base in ("settings.gradle", "settings.gradle.kts"):
            for mod_rel in _extract_gradle_includes(raw):
                full_mod = f"{pkg_dir}/{mod_rel}".strip("/") if pkg_dir else mod_rel
                gradle_modules.add(full_mod)
                java_modules.setdefault(f":{mod_rel.replace('/', ':')}", full_mod)
        elif base in ("build.gradle", "build.gradle.kts"):
            jvm_scripting_engines.update(_detect_jvm_scripting_tokens(raw))
            if pkg_dir:
                gdeps = _extract_gradle_project_deps(raw)
                if gdeps:
                    raw_gradle_deps[pkg_dir] = gdeps

    package_deps_sets: dict[str, set[str]] = {}

    def _add_dep(src_dir: str, dep_dir: str) -> None:
        if src_dir and dep_dir and dep_dir != src_dir and dep_dir != ".":
            package_deps_sets.setdefault(src_dir, set()).add(dep_dir)

    for src_dir, dnames in raw_js_deps.items():
        for dname in dnames:
            _add_dep(src_dir, package_roots.get(dname, ""))
    for src_dir, kids in raw_kbn_deps.items():
        for kid in kids:
            for cand_key in (kid, f"@kbn/{kid}", f"@kbn/{kid}-plugin"):
                dep_dir = package_roots.get(cand_key, "")
                if dep_dir:
                    _add_dep(src_dir, dep_dir)
                    break
    for src_dir, dep_coords in raw_pom_deps.items():
        for d_gid, d_aid in dep_coords:
            dep_dir = ""
            if d_gid:
                dep_dir = java_coordinates.get(f"{d_gid}:{d_aid}", "")
            if not dep_dir:
                candidates = java_artifact_dirs.get(d_aid) or []
                if len(candidates) == 1:
                    dep_dir = candidates[0]
                elif candidates and not d_gid:
                    dep_dir = java_modules.get(d_aid, "")
            _add_dep(src_dir, dep_dir)

    for src_dir, pinfo in raw_pom_parents.items():
        parent_dir = ""
        rel_path = (pinfo.get("relative_path") or "").strip().replace("\\", "/")
        if rel_path:
            joined = posixpath.normpath(posixpath.join(src_dir, rel_path))
            if not joined.startswith(".."):
                if joined == "pom.xml" or joined == ".":
                    if "pom.xml" in all_files_set:
                        parent_dir = "."
                elif joined.endswith("/pom.xml") and joined in all_files_set:
                    parent_dir = posixpath.dirname(joined)
                elif f"{joined}/pom.xml" in all_files_set:
                    parent_dir = joined
        if not parent_dir and pinfo.get("group_id") and pinfo.get("artifact_id"):
            parent_dir = java_coordinates.get(f"{pinfo['group_id']}:{pinfo['artifact_id']}", "")
        if not parent_dir and pinfo.get("artifact_id"):
            cands = java_artifact_dirs.get(pinfo["artifact_id"]) or []
            if len(cands) == 1:
                parent_dir = cands[0]
        if parent_dir:
            java_parents[src_dir] = parent_dir
            # Add non-ancestor sibling parent POM directories (e.g. ../parent-pom) to sparse deps.
            if parent_dir != "." and not src_dir.startswith(parent_dir.rstrip("/") + "/"):
                _add_dep(src_dir, parent_dir)

    for src_dir, g_rels in raw_gradle_deps.items():
        for g_rel in g_rels:
            if g_rel in gradle_modules or any(
                f"{g_rel}/{m}" in all_files_set for m in ("build.gradle", "build.gradle.kts")
            ):
                _add_dep(src_dir, g_rel)

    return {
        "node_aliases": dict(sorted(node_aliases.items())),
        "package_roots": dict(sorted(package_roots.items())),
        "package_deps": {k: sorted(v) for k, v in sorted(package_deps_sets.items()) if v},
        "python_roots": sorted(python_roots),
        "go_modules": dict(sorted(go_modules.items())),
        "java_modules": dict(sorted(java_modules.items())),
        "java_coordinates": dict(sorted(java_coordinates.items())),
        "java_parents": dict(sorted(java_parents.items())),
        "maven_build_roots": sorted(maven_build_roots),
        "jvm_scripting_engines": sorted(jvm_scripting_engines),
    }


def _build_neutral_context(
    languages: list[str],
    file_count: int,
    is_monorepo: bool,
    loader_path: str | None,
    scale_tier: str = "standard",
    node_alias_count: int = 0,
    python_roots: list[str] | None = None,
    java_module_count: int = 0,
    maven_build_roots: list[str] | None = None,
    jvm_scripting_engines: list[str] | None = None,
    profile_dir: str | None = None,
) -> str:
    parts = [
        f"Repository scale: {file_count} files (tier={scale_tier}, {'monorepo' if is_monorepo else 'standard'}).",
    ]
    if languages:
        parts.append(f"Detected languages: {', '.join(languages)}.")
    if is_monorepo:
        parts.append(
            "Prefer `git grep` or `rg` for code search and avoid full-history `git log -S` scans. "
            "In sparse-checkout workspaces, if an imported sibling package directory is absent, "
            "run `git sparse-checkout add <dir>` to materialize it."
        )
    if loader_path:
        alias_note = f" ({node_alias_count} mapped workspace aliases)" if node_alias_count else ""
        parts.append(
            f"Node 24 TS loader is pre-staged at {loader_path}{alias_note}; run standalone TypeScript targets with "
            f"`node --import={loader_path}` (and `CM_AUTO_STUB_MISSING=1` if third-party packages are absent)."
        )
    if java_module_count > 0 or any(lang in languages for lang in ("java", "kotlin")):
        mod_map_hint = f" (see {profile_dir}/module-map.json)" if profile_dir and java_module_count else ""
        root_hint = ""
        if maven_build_roots:
            root_hint = f" Reactor roots: {', '.join(maven_build_roots[:4])}."
        parts.append(
            f"Java/JVM workspace detected ({java_module_count} mapped Maven/Gradle modules{mod_map_hint}).{root_hint} "
            "Prefer scoped module compilation (`mvn -B -nsu -pl <module> -am test-compile -DskipTests`) "
            "or direct `javac` when offline without a populated ~/.m2 repository; avoid repo-wide `mvn install`."
        )
    if jvm_scripting_engines:
        parts.append(
            f"Embedded JVM scripting/template libraries declared ({', '.join(jvm_scripting_engines[:6])}); "
            "treat server-side scripts/templates as JVM-hosted rather than assuming Node.js/V8."
        )
    if python_roots:
        parts.append(f"Python source roots detected: {', '.join(python_roots[:8])}.")
    parts.append(
        "Use direct imports or lightweight reproduction scripts outside repository root; "
        "do not run repo-wide install or bundle commands."
    )
    return " ".join(parts)


def profile_workspace(
    workspace_path: str,
    repo_name: str | None = None,
    profile_root: str | None = None,
    use_gcs_cache: bool = True,
) -> dict:
    """Builds or hydrates a neutral runtime profile outside the git checkout for `workspace_path`."""
    ws = Path(workspace_path)
    threshold = int(os.getenv("CM_MONOREPO_FILE_THRESHOLD", str(_DEFAULT_MONOREPO_FILE_THRESHOLD)))
    entries = list_git_tree_entries(workspace_path)
    file_count = len(entries) if entries else count_workspace_files(workspace_path)
    pruned_prod_files = sum(1 for rel, _ in entries if is_pruned_production_file(rel))
    scale_info = classify_repo_scale(file_count, pruned_prod_files)
    is_monorepo = file_count >= threshold or scale_info["enable_sparse_checkout"]
    profile_hash = compute_profile_hash(workspace_path)

    slug = _safe_repo_slug(repo_name)
    profile_dir = _profile_base_dir(profile_root) / f"{slug}-{profile_hash[:12]}"
    profile_dir.mkdir(parents=True, exist_ok=True)
    meta_file = profile_dir / "profile.json"
    context_file = profile_dir / "context.txt"
    mod_map_file = profile_dir / "module-map.json"

    cache_hit = False
    if meta_file.is_file() and context_file.is_file():
        cache_hit = True
    elif use_gcs_cache and repo_name and os.getenv("MOCK_MODE") != "true":
        cache_hit = _hydrate_from_gcs(repo_name, profile_hash, profile_dir)

    if cache_hit and meta_file.is_file() and context_file.is_file():
        meta = json.loads(meta_file.read_text(encoding="utf-8"))
        extracted_loader = profile_dir / "node24-ts-loader.mjs"
        loader_path = str(extracted_loader) if extracted_loader.is_file() else meta.get("loader_path")
        context_summary = context_file.read_text(encoding="utf-8").strip()
        languages = meta.get("languages", [])
        node_alias_count = int(meta.get("node_alias_count", 0))
        java_module_count = int(meta.get("java_module_count", 0))
        package_deps_count = int(meta.get("package_deps_count", 0))
        maven_build_roots = list(meta.get("maven_build_roots") or [])
        jvm_scripting_engines = list(meta.get("jvm_scripting_engines") or [])
    else:
        languages = _detect_languages(ws) if ws.is_dir() else []
        workspace_meta = extract_workspace_metadata(workspace_path, entries=entries) if ws.is_dir() else {}
        mod_map_file.write_text(json.dumps(workspace_meta, indent=2, sort_keys=True), encoding="utf-8")
        node_alias_count = len(workspace_meta.get("node_aliases") or {})
        java_module_count = len(workspace_meta.get("java_modules") or {})
        package_deps_count = len(workspace_meta.get("package_deps") or {})
        maven_build_roots = list(workspace_meta.get("maven_build_roots") or [])
        jvm_scripting_engines = list(workspace_meta.get("jvm_scripting_engines") or [])

        loader_path: str | None = None
        if any(lang in languages for lang in ("typescript", "javascript")) or node_alias_count > 0:
            loader_file = profile_dir / "node24-ts-loader.mjs"
            loader_file.write_text(NODE24_TS_LOADER_SOURCE, encoding="utf-8")
            loader_path = str(loader_file)

        context_summary = _build_neutral_context(
            languages,
            file_count,
            is_monorepo,
            loader_path,
            scale_tier=scale_info["scale_tier"],
            node_alias_count=node_alias_count,
            python_roots=workspace_meta.get("python_roots") or [],
            java_module_count=java_module_count,
            maven_build_roots=workspace_meta.get("maven_build_roots") or [],
            jvm_scripting_engines=workspace_meta.get("jvm_scripting_engines") or [],
            profile_dir=str(profile_dir),
        )
        meta = {
            "repo_name": repo_name,
            "profile_hash": profile_hash,
            "file_count": file_count,
            "pruned_prod_files": pruned_prod_files,
            "scale_tier": scale_info["scale_tier"],
            "diff_max_neighbors": scale_info["diff_max_neighbors"],
            "recommended_deep_workers": scale_info["recommended_deep_workers"],
            "is_monorepo": is_monorepo,
            "languages": languages,
            "loader_path": loader_path,
            "node_alias_count": node_alias_count,
            "java_module_count": java_module_count,
            "package_deps_count": package_deps_count,
            "maven_build_roots": maven_build_roots,
            "jvm_scripting_engines": jvm_scripting_engines,
        }
        meta_file.write_text(json.dumps(meta, indent=2, sort_keys=True), encoding="utf-8")
        context_file.write_text(context_summary + "\n", encoding="utf-8")

        if use_gcs_cache and repo_name and os.getenv("MOCK_MODE") != "true":
            with tempfile.TemporaryDirectory(prefix="cm-prof-ul-") as tmp_dir:
                archive_path = _pack_archive(profile_dir, Path(tmp_dir))
                gcs_helpers.upload_repo_profile(repo_name, profile_hash, str(archive_path))

    _record_workspace_profile(workspace_path, str(profile_dir), profile_root=profile_root)
    return {
        "profile_hash": profile_hash,
        "file_count": file_count,
        "pruned_prod_files": pruned_prod_files,
        "scale_tier": scale_info["scale_tier"],
        "diff_max_neighbors": scale_info["diff_max_neighbors"],
        "recommended_deep_workers": scale_info["recommended_deep_workers"],
        "is_monorepo": is_monorepo,
        "profile_dir": str(profile_dir),
        "loader_path": loader_path,
        "context_summary": context_summary,
        "cache_hit": cache_hit,
        "languages": languages,
        "node_alias_count": node_alias_count,
        "java_module_count": java_module_count,
        "package_deps_count": package_deps_count,
        "maven_build_roots": maven_build_roots,
        "jvm_scripting_engines": jvm_scripting_engines,
    }


def load_workspace_profile_context(workspace_path: str, profile_root: str | None = None) -> str:
    """Returns cached neutral profile guidance for `workspace_path`, or '' if unavailable."""
    resolved_ws = str(Path(workspace_path).resolve())
    profile_dir = _WORKSPACE_PROFILE_DIRS.get(resolved_ws)
    if not profile_dir:
        map_path = _workspace_map_path(profile_root)
        if map_path.is_file():
            try:
                mapping = json.loads(map_path.read_text(encoding="utf-8") or "{}")
                profile_dir = mapping.get(resolved_ws)
            except Exception:
                profile_dir = None
    if not profile_dir:
        return ""
    context_file = Path(profile_dir) / "context.txt"
    if not context_file.is_file():
        return ""
    try:
        return context_file.read_text(encoding="utf-8").strip()
    except OSError:
        return ""


def _git_existing_paths(ws: Path, candidates: list[str]) -> set[str]:
    """Checks candidate paths against `HEAD` tree metadata without fetching promisor blobs."""
    if not candidates or not (ws / ".git").exists():
        return set()
    existing: set[str] = set()
    try:
        for i in range(0, len(candidates), 200):
            chunk = candidates[i : i + 200]
            res = subprocess.run(
                ["git", "ls-tree", "-z", "--name-only", "HEAD", "--", *chunk],
                cwd=ws,
                capture_output=True,
                timeout=15,
                check=False,
            )
            if res.returncode != 0:
                return set()
            for raw_path in res.stdout.split(b"\x00"):
                if raw_path:
                    existing.add(raw_path.decode("utf-8", errors="surrogateescape"))
    except Exception as err:
        logger.debug(f"git ls-tree candidate lookup failed in {ws}: {err}")
        return set()
    return existing


def _load_workspace_package_deps(workspace_path: str, profile_root: str | None = None) -> dict[str, list[str]]:
    resolved_ws = str(Path(workspace_path).resolve())
    profile_dir = _WORKSPACE_PROFILE_DIRS.get(resolved_ws)
    if not profile_dir:
        map_path = _workspace_map_path(profile_root)
        if map_path.is_file():
            try:
                profile_dir = (json.loads(map_path.read_text(encoding="utf-8") or "{}")).get(resolved_ws)
            except Exception:
                profile_dir = None
    if not profile_dir:
        return {}
    mod_map_file = Path(profile_dir) / "module-map.json"
    if not mod_map_file.is_file():
        return {}
    try:
        return (json.loads(mod_map_file.read_text(encoding="utf-8")) or {}).get("package_deps") or {}
    except Exception:
        return {}


def compute_sparse_paths(
    workspace_path: str,
    target_files: list[str],
    package_deps: dict[str, list[str]] | None = None,
    max_extra_dirs: int = 25,
    profile_root: str | None = None,
) -> list[str]:
    """Derives unique cone-mode directories for target files, nearest package roots, and 1-hop deps."""
    ws = Path(workspace_path)
    pkg_markers = (
        "package.json",
        "kibana.jsonc",
        "pyproject.toml",
        "go.mod",
        "pom.xml",
        "build.gradle",
        "build.gradle.kts",
        "Cargo.toml",
    )
    cleaned_targets = []
    for rel in target_files or ():
        clean = (rel or "").strip().replace("\\", "/")
        while clean.startswith("./"):
            clean = clean[2:]
        clean = clean.strip("/")
        if clean and clean != ".":
            cleaned_targets.append(clean)

    git_tree_targets: set[str] = set()
    off_disk = [c for c in cleaned_targets if not (ws / c).exists()]
    if off_disk and (ws / ".git").exists():
        try:
            for i in range(0, len(off_disk), 200):
                res = subprocess.run(
                    ["git", "ls-tree", "-z", "HEAD", "--", *off_disk[i : i + 200]],
                    cwd=ws,
                    capture_output=True,
                    timeout=15,
                    check=False,
                )
                if res.returncode == 0 and res.stdout:
                    for obj_type, _, rel_path in _parse_ls_tree_z(res.stdout):
                        if obj_type == "tree":
                            git_tree_targets.add(rel_path.strip("/"))
        except Exception:
            pass

    dirs: set[str] = set()
    pkg_roots_found: list[str] = []
    unresolved_parents: list[Path] = []
    for clean in cleaned_targets:
        if (ws / clean).is_dir() or clean in git_tree_targets:
            parent = Path(clean)
        else:
            parent = Path(clean).parent
        if parent == Path("."):
            continue
        dirs.add(parent.as_posix())
        found_on_disk = False
        cur = parent
        while cur != Path("."):
            candidate_dir = ws / cur
            if candidate_dir.is_dir() and any((candidate_dir / m).is_file() for m in pkg_markers):
                cur_posix = cur.as_posix()
                dirs.add(cur_posix)
                pkg_roots_found.append(cur_posix)
                found_on_disk = True
                break
            cur = cur.parent
        if not found_on_disk:
            unresolved_parents.append(parent)

    # On reused sparse or `--no-checkout` partial clones, target package roots may not be on disk yet.
    if unresolved_parents and (ws / ".git").exists():
        candidate_set: set[str] = set()
        for parent in unresolved_parents:
            cur = parent
            while cur != Path("."):
                cur_posix = cur.as_posix()
                for m in pkg_markers:
                    candidate_set.add(f"{cur_posix}/{m}")
                cur = cur.parent
        tracked = _git_existing_paths(ws, sorted(candidate_set))
        if tracked:
            for parent in unresolved_parents:
                cur = parent
                while cur != Path("."):
                    cur_posix = cur.as_posix()
                    if any(f"{cur_posix}/{m}" in tracked for m in pkg_markers):
                        dirs.add(cur_posix)
                        pkg_roots_found.append(cur_posix)
                        break
                    cur = cur.parent

    deps_map = package_deps if package_deps is not None else _load_workspace_package_deps(workspace_path, profile_root=profile_root)
    if deps_map and max_extra_dirs > 0:
        added = 0
        for root_dir in pkg_roots_found:
            for dep_dir in deps_map.get(root_dir) or ():
                dep_clean = str(dep_dir or "").strip().strip("/")
                if not dep_clean or dep_clean in dirs:
                    continue
                dirs.add(dep_clean)
                added += 1
                if added >= max_extra_dirs:
                    break
            if added >= max_extra_dirs:
                break

    # Include Maven (.mvn) or Gradle (gradle) wrapper/config dirs when present in the repo.
    jvm_wrapper_candidates: list[str] = []
    if pkg_roots_found:
        has_maven = any((ws / r / "pom.xml").is_file() for r in pkg_roots_found)
        has_gradle = any(
            (ws / r / g).is_file() for r in pkg_roots_found for g in ("build.gradle", "build.gradle.kts")
        )
        if not has_maven and not has_gradle and (ws / ".git").exists():
            probe = []
            for r in pkg_roots_found:
                probe.extend([f"{r}/pom.xml", f"{r}/build.gradle", f"{r}/build.gradle.kts"])
            tracked_markers = _git_existing_paths(ws, probe)
            has_maven = any(p.endswith("/pom.xml") for p in tracked_markers)
            has_gradle = any(p.endswith(("/build.gradle", "/build.gradle.kts")) for p in tracked_markers)
        if has_maven:
            jvm_wrapper_candidates.append(".mvn")
        if has_gradle:
            jvm_wrapper_candidates.append("gradle")
    if jvm_wrapper_candidates:
        tracked_wrappers = _git_existing_paths(ws, jvm_wrapper_candidates) if (ws / ".git").exists() else set()
        for wdir in jvm_wrapper_candidates:
            if wdir in tracked_wrappers or (ws / wdir).is_dir():
                dirs.add(wdir)

    return sorted(dirs)


def compute_maven_gradle_ancestor_files(workspace_path: str, target_paths: list[str]) -> list[str]:
    """Returns anchored `--no-cone` sparse patterns for root/ancestor POMs, Gradle files, and wrappers.

    Git cone mode materializes direct files in ancestor directories automatically, whereas
    `--no-cone` mode omits root and intermediate `pom.xml` / `settings.gradle` files unless
    explicitly listed. Only files tracked in `HEAD` (or present on disk) are returned.
    """
    ws = Path(workspace_path)
    root_files = (
        "pom.xml", "mvnw", "mvnw.cmd",
        "settings.gradle", "settings.gradle.kts",
        "build.gradle", "build.gradle.kts",
        "gradle.properties", "gradlew", "gradlew.bat",
        "build.xml",
    )
    ancestor_files = (
        "pom.xml", "build.gradle", "build.gradle.kts",
        "settings.gradle", "settings.gradle.kts",
    )
    candidates: set[str] = set(root_files)
    for raw in target_paths or ():
        clean = (raw or "").strip().replace("\\", "/").strip("/")
        if not clean or clean == ".":
            continue
        cur = Path(clean)
        while cur != Path("."):
            cpos = cur.as_posix()
            for fname in ancestor_files:
                candidates.add(f"{cpos}/{fname}")
            cur = cur.parent

    dir_candidates = [".mvn", "gradle"]
    if (ws / ".git").exists():
        present_files = _git_existing_paths(ws, sorted(candidates))
        present_dirs = _git_existing_paths(ws, dir_candidates)
    else:
        present_files = {c for c in candidates if (ws / c).is_file()}
        present_dirs = {d for d in dir_candidates if (ws / d).is_dir()}

    patterns = [f"/{p}" for p in sorted(present_files)]
    for wdir in sorted(present_dirs):
        patterns.append(f"/{wdir}/**")
    return patterns
