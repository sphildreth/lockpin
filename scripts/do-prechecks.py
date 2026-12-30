#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Run LockPin's local quality gates in fail-fast order.

Fast, dependency-free checks run first (toolchain, repository hygiene, SPDX
headers, gofmt, go vet, UI typecheck), then build gates (UI production build,
embedded SPA asset integrity, FOSS license audit, dual-engine and nodecentdb
Go builds), and finally test gates (race-enabled default tests, nodecentdb
tests, and optional PostgreSQL contract tests). Execution stops on the first
failure so cheap errors surface before expensive builds or tests run.

The script is intentionally stdlib-only. Rich is used for nicer formatting when
installed, with a clean plain-text fallback.

Examples:
    ./scripts/do-prechecks.py                 # every default gate
    ./scripts/do-prechecks.py --quick         # static gates + vet + UI typecheck
    ./scripts/do-prechecks.py --postgres      # require PostgreSQL contract tests
    ./scripts/do-prechecks.py --skip FOSS     # skip one gate by name fragment
    ./scripts/do-prechecks.py --list          # print the gate plan and exit
    ./scripts/do-prechecks.py --install-hook  # wire this script to git pre-commit
"""

from __future__ import annotations

import argparse
import os
import re
import shlex
import shutil
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Dict, List, Optional, Sequence, Tuple

REPO_ROOT = Path(__file__).resolve().parents[1]

TIER_STATIC = "static"
TIER_BUILD = "build"
TIER_TEST = "test"
TIER_ORDER = {
    TIER_STATIC: 0,
    TIER_BUILD: 1,
    TIER_TEST: 2,
}

ANSI_ESCAPE_PATTERN = re.compile(
    r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07]*(?:\x07|\x1b\\))"
)
MARKUP_PATTERN = re.compile(r"\[/?(?:[a-zA-Z#][a-zA-Z0-9_#.,;:=+ \-]*)\]")
VERSION_NUMBER_PATTERN = re.compile(r"(\d+)(?:\.(\d+))?(?:\.(\d+))?")
GO_MOD_VERSION_PATTERN = re.compile(r"^go\s+(\d+\.\d+(?:\.\d+)?)\s*$", re.MULTILINE)
SPDX_MARKER = "SPDX-License-Identifier: Apache-2.0"

SPDX_DIRS = ("cmd", "internal", "scripts")
SPDX_EXTENSIONS = {".go", ".py", ".sh"}
SPDX_EXCLUDED_PARTS = {"dist", "node_modules", ".git"}

SECRET_SUFFIXES = {".pem", ".key", ".p12", ".pfx", ".keystore", ".ddb", ".ddb-wal", ".ddb.lock"}
SECRET_NAMES = {".env", "id_rsa", "id_ed25519", ".netrc"}

HTML_ASSET_PATTERN = re.compile(r"""(?:src|href)=["'](/assets/[^"'?#]+)["']""")

try:  # pragma: no cover - presentation detail
    from rich import box  # type: ignore
    from rich.console import Console  # type: ignore
    from rich.markup import escape as rich_escape  # type: ignore
    from rich.panel import Panel  # type: ignore
    from rich.table import Table  # type: ignore
    from rich.text import Text  # type: ignore

    RICH = True
    _console = Console(highlight=False)
except ImportError:  # pragma: no cover - fallback presentation
    RICH = False

    def rich_escape(value: str) -> str:  # type: ignore[misc]
        return value

    class _PlainConsole:  # pragma: no cover - fallback presentation
        @staticmethod
        def print(value: object = "") -> None:
            print(strip_markup(str(value)))

        @staticmethod
        def rule(value: object = "") -> None:
            body = strip_markup(str(value))
            print(f"\n--- {body} " + "-" * max(0, 60 - len(body)))

    _console = _PlainConsole()  # type: ignore[assignment]


# --------------------------------------------------------------------------- #
# Presentation helpers
# --------------------------------------------------------------------------- #

def strip_markup(value: str) -> str:
    return MARKUP_PATTERN.sub("", value)


def render(value: str = "") -> None:
    _console.print(value)  # type: ignore[attr-defined]


def rule(value: str = "") -> None:
    _console.rule(value)  # type: ignore[attr-defined]


def panel(body: str, title: str) -> None:
    if RICH:
        _console.print(Panel(body, title=title, border_style="cyan"))  # type: ignore[attr-defined]
    else:  # pragma: no cover - fallback presentation
        _console.print(f"=== {title} ===\n{body}")  # type: ignore[attr-defined]


# --------------------------------------------------------------------------- #
# Data structures
# --------------------------------------------------------------------------- #

@dataclass(frozen=True)
class Check:
    name: str
    detail: str
    tier: str
    command: Optional[Tuple[str, ...]] = None
    env: Optional[Dict[str, str]] = None
    func: Optional[Callable[[], Sequence[str]]] = None
    skip_reason: Optional[str] = None


@dataclass(frozen=True)
class CheckResult:
    check: Check
    elapsed_seconds: float
    returncode: int = 0
    problems: Tuple[str, ...] = ()

    @property
    def skipped(self) -> bool:
        return self.check.skip_reason is not None

    @property
    def passed(self) -> bool:
        return self.returncode == 0 and not self.problems


# --------------------------------------------------------------------------- #
# Small helpers
# --------------------------------------------------------------------------- #

def run_command(args: Sequence[str], *, env: Optional[Dict[str, str]] = None) -> subprocess.CompletedProcess:
    merged_env = os.environ.copy()
    if env:
        merged_env.update(env)
    return subprocess.run(
        list(args),
        cwd=REPO_ROOT,
        env=merged_env,
        capture_output=True,
        text=True,
        check=False,
    )


def git(args: Sequence[str]) -> Optional[str]:
    if shutil.which("git") is None:
        return None
    try:
        completed = run_command(["git", *args])
    except OSError:
        return None
    return completed.stdout if completed.returncode == 0 else None


def pending_files() -> Optional[List[str]]:
    output = git(["ls-files", "--cached", "--others", "--exclude-standard", "-z"])
    if output is None:
        return None
    return [name for name in output.split("\0") if name]


def version_tuple(value: str) -> Tuple[int, int, int]:
    match = VERSION_NUMBER_PATTERN.search(value)
    if not match:
        return (0, 0, 0)
    major, minor, patch = match.groups()
    return (int(major), int(minor or 0), int(patch or 0))


def tool_version(args: Sequence[str]) -> Optional[str]:
    if shutil.which(args[0]) is None:
        return None
    try:
        completed = run_command(args)
    except OSError:
        return None
    if completed.returncode != 0:
        return None
    match = VERSION_NUMBER_PATTERN.search(completed.stdout)
    return match.group(0) if match else None


def render_command(command: Sequence[str], env: Optional[Dict[str, str]] = None) -> str:
    prefix = ""
    if env:
        prefix = " ".join(f"{k}={shlex.quote(v)}" for k, v in env.items()) + " "
    return prefix + shlex.join(str(part) for part in command)


# --------------------------------------------------------------------------- #
# Static in-process gates
# --------------------------------------------------------------------------- #

def check_toolchain() -> List[str]:
    problems: List[str] = []
    for binary in ("go", "node", "npm", "git"):
        if shutil.which(binary) is None:
            problems.append(f"{binary} is not on PATH")

    go_mod = REPO_ROOT / "go.mod"
    if not go_mod.is_file():
        problems.append(f"go.mod was not found under {REPO_ROOT}")
    else:
        match = GO_MOD_VERSION_PATTERN.search(go_mod.read_text(encoding="utf-8"))
        installed_go = tool_version(["go", "version"])
        if match and installed_go:
            required = match.group(1)
            if version_tuple(installed_go) < version_tuple(required):
                problems.append(
                    f"Go {installed_go} is older than go.mod requirement ({required})"
                )

    if not (REPO_ROOT / "go.sum").is_file():
        problems.append("go.sum is missing")
    if not (REPO_ROOT / "ui" / "package-lock.json").is_file():
        problems.append("ui/package-lock.json is missing; the lockfile must be committed")
    if not (REPO_ROOT / "ui" / "node_modules").is_dir():
        problems.append("ui/node_modules is missing; run `npm --prefix ui ci` first")
    return problems


def check_repo_hygiene() -> List[str]:
    problems: List[str] = []
    if not (REPO_ROOT / ".dockerignore").is_file():
        problems.append(".dockerignore is missing")

    if shutil.which("git") is not None:
        diff_check = run_command(["git", "diff", "--check"])
        if diff_check.returncode != 0:
            lines = [line.strip() for line in diff_check.stdout.splitlines() if line.strip()]
            problems.append("git diff --check reported whitespace/conflict issues:")
            problems.extend(f"  {line}" for line in lines[:20])

    files = pending_files()
    if files is not None:
        for rel in files:
            path = Path(rel)
            name = path.name
            if name in SECRET_NAMES or (name.startswith(".env.") and name != ".env.example"):
                problems.append(f"Potentially sensitive file is not gitignored: {rel}")
            elif any(rel.endswith(suffix) for suffix in SECRET_SUFFIXES):
                problems.append(f"Key/database file is not gitignored: {rel}")
    return problems


def check_spdx_headers() -> List[str]:
    problems: List[str] = []
    missing: List[str] = []
    for base_name in SPDX_DIRS:
        base = REPO_ROOT / base_name
        if not base.is_dir():
            continue
        for path in sorted(base.rglob("*")):
            if not path.is_file():
                continue
            if path.suffix not in SPDX_EXTENSIONS:
                continue
            rel = path.relative_to(REPO_ROOT)
            if any(part in SPDX_EXCLUDED_PARTS for part in rel.parts):
                continue
            try:
                head = "\n".join(path.read_text(encoding="utf-8", errors="replace").splitlines()[:5])
            except OSError as exc:
                problems.append(f"Could not read {rel}: {exc}")
                continue
            if SPDX_MARKER not in head:
                missing.append(str(rel))
    if missing:
        problems.append(f"{len(missing)} file(s) missing `{SPDX_MARKER}` in first 5 lines:")
        problems.extend(f"  {rel}" for rel in missing[:30])
    return problems


def check_gofmt() -> List[str]:
    if shutil.which("gofmt") is None:
        return ["gofmt is not on PATH"]
    completed = run_command(["gofmt", "-l", "cmd", "internal"])
    if completed.returncode != 0:
        return [f"gofmt failed: {completed.stderr.strip() or completed.stdout.strip()}"]
    unformatted = [line.strip() for line in completed.stdout.splitlines() if line.strip()]
    if not unformatted:
        return []
    return [
        "Unformatted Go files (run `gofmt -w cmd internal`):",
        *(f"  {rel}" for rel in unformatted),
    ]


def check_embedded_spa() -> List[str]:
    dist_dir = REPO_ROOT / "internal" / "web" / "dist"
    index_html = dist_dir / "index.html"
    if not index_html.is_file():
        return ["internal/web/dist/index.html is missing; run `npm --prefix ui run build`"]

    content = index_html.read_text(encoding="utf-8")
    refs = sorted(set(HTML_ASSET_PATTERN.findall(content)))
    if not refs:
        return ["internal/web/dist/index.html references no /assets/* bundles"]

    problems: List[str] = []
    for ref in refs:
        target = dist_dir / ref.lstrip("/")
        if not target.is_file():
            problems.append(f"Missing embedded asset referenced by index.html: {ref}")
    return problems


# --------------------------------------------------------------------------- #
# Gate plan
# --------------------------------------------------------------------------- #

def decentdb_cgo_env() -> Dict[str, str]:
    """Return CGO_LDFLAGS/LD_LIBRARY_PATH for a local libdecentdb.so when unset."""
    env: Dict[str, str] = {}
    candidates: List[Path] = []
    explicit = os.environ.get("DECENTDB_LIB_DIR", "").strip()
    if explicit:
        candidates.append(Path(explicit))
    candidates.append(REPO_ROOT.parent / "decentdb" / "target" / "release")
    lib_dir: Optional[Path] = None
    for cand in candidates:
        resolved = cand.resolve()
        if (resolved / "libdecentdb.so").is_file():
            lib_dir = resolved
            break
    if lib_dir is None:
        return env
    if not os.environ.get("CGO_LDFLAGS", "").strip():
        env["CGO_LDFLAGS"] = f"-L{lib_dir} -Wl,-rpath,{lib_dir}"
    existing_ld = os.environ.get("LD_LIBRARY_PATH", "").strip()
    parts = [p for p in existing_ld.split(":") if p] if existing_ld else []
    if str(lib_dir) not in parts:
        env["LD_LIBRARY_PATH"] = ":".join([str(lib_dir), *parts])
    return env


def build_checks(*, quick: bool, require_postgres: bool) -> List[Check]:
    cgo_env = decentdb_cgo_env() or None
    pg_dsn = os.environ.get("LOCKPIN_TEST_POSTGRES_DSN", "").strip()
    pg_skip: Optional[str] = None
    pg_func: Optional[Callable[[], Sequence[str]]] = None
    pg_cmd: Optional[Tuple[str, ...]] = ("go", "test", "-race", "-count=1", "./internal/storage/postgres/...")
    if pg_dsn:
        pass
    elif require_postgres:
        pg_cmd = None
        pg_func = lambda: ["LOCKPIN_TEST_POSTGRES_DSN is not set (--postgres requires it)"]  # noqa: E731
    else:
        pg_skip = "LOCKPIN_TEST_POSTGRES_DSN is unset (pass --postgres to enforce)"

    all_checks = [
        Check(
            name="Toolchain",
            detail="Verify go (matching go.mod), node, npm, git, lockfiles, and ui/node_modules.",
            tier=TIER_STATIC,
            func=check_toolchain,
        ),
        Check(
            name="Repository hygiene",
            detail="Check .dockerignore, whitespace/conflict markers, and untracked secret/DB files.",
            tier=TIER_STATIC,
            func=check_repo_hygiene,
        ),
        Check(
            name="SPDX headers",
            detail="Verify SPDX-License-Identifier: Apache-2.0 across cmd/, internal/, and scripts/.",
            tier=TIER_STATIC,
            func=check_spdx_headers,
        ),
        Check(
            name="Go formatting",
            detail="Ensure Go source files under cmd/ and internal/ are gofmt-clean.",
            tier=TIER_STATIC,
            func=check_gofmt,
        ),
        Check(
            name="Go vet (default)",
            detail="Run go vet on the default dual-engine build.",
            tier=TIER_STATIC,
            command=("go", "vet", "./..."),
        ),
        Check(
            name="Go vet (nodecentdb)",
            detail="Run go vet on the pure-Go PostgreSQL-only build.",
            tier=TIER_STATIC,
            command=("go", "vet", "-tags", "nodecentdb", "./..."),
            env={"CGO_ENABLED": "0"},
        ),
        Check(
            name="UI typecheck",
            detail="Type-check the React + TypeScript + Mantine frontend.",
            tier=TIER_STATIC,
            command=("npm", "--prefix", "ui", "run", "typecheck"),
        ),
        Check(
            name="UI production build",
            detail="Build the embedded SPA into internal/web/dist/ with Vite.",
            tier=TIER_BUILD,
            command=("npm", "--prefix", "ui", "run", "build"),
        ),
        Check(
            name="Embedded SPA assets",
            detail="Verify every /assets/* bundle referenced by index.html exists in internal/web/dist/.",
            tier=TIER_BUILD,
            func=check_embedded_spa,
        ),
        Check(
            name="FOSS license audit",
            detail="Verify all compiled Go modules and npm dependencies use OSI-approved licenses.",
            tier=TIER_BUILD,
            command=("./scripts/generate-notices.sh",),
        ),
        Check(
            name="Go build (default)",
            detail="Compile the default dual-engine binary.",
            tier=TIER_BUILD,
            command=("go", "build", "-o", "/dev/null", "./cmd/lockpin"),
            env=cgo_env,
        ),
        Check(
            name="Go build (nodecentdb)",
            detail="Compile the pure-Go PostgreSQL-only static binary.",
            tier=TIER_BUILD,
            command=("go", "build", "-tags", "nodecentdb", "-o", "/dev/null", "./cmd/lockpin"),
            env={"CGO_ENABLED": "0"},
        ),
        Check(
            name="Go race tests (default)",
            detail="Run the full Go test suite with -race against the dual-engine build.",
            tier=TIER_TEST,
            command=("go", "test", "-race", "-count=1", "./..."),
            env=cgo_env,
        ),
        Check(
            name="Go tests (nodecentdb)",
            detail="Run the Go test suite under -tags nodecentdb (DecentDB tests skip cleanly).",
            tier=TIER_TEST,
            command=("go", "test", "-tags", "nodecentdb", "-count=1", "./..."),
            env={"CGO_ENABLED": "0"},
        ),
        Check(
            name="PostgreSQL contract tests",
            detail="Run storage contract tests against LOCKPIN_TEST_POSTGRES_DSN.",
            tier=TIER_TEST,
            command=pg_cmd,
            func=pg_func,
            skip_reason=pg_skip,
        ),
    ]

    max_tier = TIER_ORDER[TIER_STATIC] if quick else TIER_ORDER[TIER_TEST]
    return [c for c in all_checks if TIER_ORDER[c.tier] <= max_tier]


# --------------------------------------------------------------------------- #
# Execution
# --------------------------------------------------------------------------- #

def print_process_line(line: str) -> None:
    value = line.rstrip("\r\n")
    if RICH:
        if value:
            _console.print(Text.from_ansi(value), soft_wrap=True)  # type: ignore[attr-defined]
        else:
            _console.print()
    else:  # pragma: no cover - fallback presentation
        print(value)


def run_check(check: Check, *, position: int, total: int) -> CheckResult:
    rule(f"[bold cyan]{position}/{total} · {rich_escape(check.name)}[/bold cyan]")
    render(check.detail)

    started_at = time.monotonic()

    if check.skip_reason:
        render(f"[yellow]SKIP[/yellow] {rich_escape(check.skip_reason)}")
        return CheckResult(check=check, elapsed_seconds=0.0)

    if check.func is not None:
        render("[dim](in-process check)[/dim]")
        problems = tuple(check.func())
        return CheckResult(
            check=check, elapsed_seconds=time.monotonic() - started_at, problems=problems
        )

    assert check.command is not None
    render(f"[dim]$ {rich_escape(render_command(check.command, check.env))}[/dim]")

    merged_env = os.environ.copy()
    if check.env:
        merged_env.update(check.env)

    process: Optional[subprocess.Popen] = None
    try:
        process = subprocess.Popen(
            list(check.command),
            cwd=REPO_ROOT,
            env=merged_env,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
        )
        assert process.stdout is not None
        for line in process.stdout:
            print_process_line(line)
        returncode = process.wait()
    except KeyboardInterrupt:  # pragma: no cover - interactive
        if process is not None and process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
        render("\n[yellow]Prechecks interrupted.[/yellow]")
        raise SystemExit(130)

    return CheckResult(
        check=check,
        elapsed_seconds=time.monotonic() - started_at,
        returncode=returncode,
    )


def print_failure(result: CheckResult, *, remaining: Sequence[Check]) -> None:
    reasons: List[str] = []
    if result.returncode != 0:
        reasons.append(f"Command exited with status {result.returncode}.")
    reasons.extend(rich_escape(problem) for problem in result.problems)
    if remaining:
        reasons.append(
            "Fail-fast mode did not run: " + ", ".join(check.name for check in remaining)
        )
    render()
    panel(
        "\n".join(reasons),
        title=f"[bold red]Failed · {rich_escape(result.check.name)}[/bold red]",
    )


def print_summary(results: Sequence[CheckResult]) -> None:
    rows = [
        (
            result.check.name,
            "SKIP" if result.skipped else "PASS",
            f"{result.elapsed_seconds:.1f}s",
        )
        for result in results
    ]
    if RICH:
        table = Table(box=box.SIMPLE, show_header=True, header_style="bold")
        table.add_column("Gate")
        table.add_column("Result", justify="center")
        table.add_column("Time", justify="right")
        for name, outcome, elapsed in rows:
            table.add_row(
                name,
                f"[green]{outcome}[/green]" if outcome == "PASS" else f"[yellow]{outcome}[/yellow]",
                elapsed,
            )
        _console.print(table)  # type: ignore[attr-defined]
    else:  # pragma: no cover - fallback presentation
        for name, outcome, elapsed in rows:
            print(f"{name:<30} {outcome:<6} {elapsed}")

    skipped = [result for result in results if result.skipped]
    passed = len(results) - len(skipped)
    total_seconds = sum(result.elapsed_seconds for result in results)
    body = (
        f"[bold green]{passed} precheck(s) passed[/bold green]"
        + (f", {len(skipped)} skipped" if skipped else "")
        + f" in {total_seconds:.1f}s."
    )
    if skipped:
        body += "\nSkipped: " + ", ".join(
            f"{result.check.name} ({result.check.skip_reason})" for result in skipped
        )
    render()
    panel(body, title="Precheck summary")


def select_checks(checks: Sequence[Check], skips: Sequence[str]) -> List[Check]:
    if not skips:
        return list(checks)
    names = [check.name for check in checks]
    unmatched = [
        pattern for pattern in skips
        if not any(pattern.lower() in name.lower() for name in names)
    ]
    if unmatched:
        raise SystemExit(
            f"No gate matches --skip {', '.join(unmatched)}.\n"
            "Available gates: " + ", ".join(names)
        )
    return [
        check
        for check in checks
        if not any(pattern.lower() in check.name.lower() for pattern in skips)
    ]


def install_hook(*, quick: bool, force: bool) -> int:
    hooks_dir = REPO_ROOT / ".git" / "hooks"
    if not hooks_dir.is_dir():
        print("This checkout is not a git repository; cannot install a hook.", file=sys.stderr)
        return 2
    hook = hooks_dir / "pre-commit"
    if hook.exists() and not force:
        print(f"{hook} already exists; re-run with --force to replace it.", file=sys.stderr)
        return 2

    default_args = "--quick" if quick else ""
    hook.write_text(
        "#!/bin/sh\n"
        "# SPDX-License-Identifier: Apache-2.0\n"
        "# Installed by scripts/do-prechecks.py --install-hook.\n"
        "# Bypass once with: git commit --no-verify\n"
        "set -e\n"
        'root="$(git rev-parse --show-toplevel)"\n'
        'exec python3 "$root/scripts/do-prechecks.py" '
        "${LOCKPIN_PRECHECKS_ARGS:-" + default_args + "}\n",
        encoding="utf-8",
    )
    hook.chmod(0o755)
    print(f"Installed pre-commit hook -> {hook}")
    print(
        f"Default arguments: {default_args or '(full run)'}. "
        "Override with LOCKPIN_PRECHECKS_ARGS."
    )
    return 0


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Run LockPin's local quality gates in fail-fast order: static checks, "
            "SPA and Go builds, FOSS license audit, and Go test suites."
        )
    )
    parser.add_argument(
        "--quick",
        action="store_true",
        help="Run only static checks, go vet, and UI typecheck (skips builds and tests).",
    )
    parser.add_argument(
        "--postgres",
        action="store_true",
        help="Require PostgreSQL contract tests (fails if LOCKPIN_TEST_POSTGRES_DSN is unset).",
    )
    parser.add_argument(
        "--skip",
        action="append",
        default=[],
        metavar="GATE",
        help="Skip a gate by name fragment (repeatable), e.g. --skip FOSS.",
    )
    parser.add_argument(
        "--list",
        action="store_true",
        help="Print the planned gates and exit without running them.",
    )
    parser.add_argument(
        "--install-hook",
        action="store_true",
        help="Install a git pre-commit hook that runs these gates.",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="With --install-hook, replace an existing hook.",
    )
    return parser.parse_args()


def main() -> int:
    options = parse_args()

    if options.install_hook:
        return install_hook(quick=options.quick, force=options.force)

    checks = select_checks(
        build_checks(quick=options.quick, require_postgres=options.postgres),
        options.skip,
    )

    if options.list:
        for index, check in enumerate(checks, start=1):
            target = render_command(check.command, check.env) if check.command else "in-process"
            print(f"{index:>2}. [{check.tier:<6}] {check.name:<28} -> {target}")
        return 0

    panel(
        "Fast gates run first and execution stops on the first failure. "
        + (
            "Build and test gates are disabled (--quick)."
            if options.quick
            else "Build, FOSS audit, and test gates are included."
        ),
        title="[bold]LockPin prechecks[/bold]",
    )

    results: List[CheckResult] = []
    for index, check in enumerate(checks):
        result = run_check(check, position=index + 1, total=len(checks))
        results.append(result)
        if result.skipped:
            continue
        if not result.passed:
            print_failure(result, remaining=checks[index + 1 :])
            return result.returncode if result.returncode else 1
        render(
            f"[bold green]PASS[/bold green] {rich_escape(check.name)} "
            f"[dim]({result.elapsed_seconds:.1f}s)[/dim]"
        )

    print_summary(results)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
