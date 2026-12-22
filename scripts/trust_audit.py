#!/usr/bin/env python3
"""Anti-Goodhart Dual-TCB boundary auditor and hard-negative self-test for CurlCodeCert.

Enforces:
- Strict 4-strata project-owned partition:
    Stratum 1 (Tier-1 SecuritySpec): lean/CurlCodeCert/Spec/SecuritySpec.lean (<= 5.0% project LOC)
    Stratum 2 (Tier-2 Models):       lean/CurlCodeCert/Spec/{Memory,Auth,CookieHsts,Tls,Imap}.lean
    Stratum 3 (Disjoint Proofs):     lean/CurlCodeCert/Proofs/*.lean,
                                     lean/CurlCodeCert/BugInjection/**/*.lean,
                                     lean/CurlCodeCert.lean, lean/Challenge.lean,
                                     lean/VerifyAxioms.lean, lean/EmitGoldenVectors.lean
    Stratum 4 (Safe Host Code):      harness/*.c, harness/*.py, scripts/*.py,
                                     comparator/*.py, tests/*.py
- Stratum 5 (Vendored Shared Proof Canon): lean/Vendor/ConstellationCoreSingle.lean
  STRICTLY EXCLUDED from both project-owned Tier-1 numerator and denominator
  (anti_goodhart_vendor_excluded = true) and reported transparently in the 5-strata sum.
- String- and char-literal-aware Lean & C11 comment strippers (immune to `"/*"` / `"/-"` bypasses
  and Lean primed identifiers like `s'`, `bad'`, `gotTab'`).
- Hard-negative self-test verifying 6 fail-closed invariants:
  1. anti_goodhart_vendor_excluded
  2. reject_lean_hole_after_string_literal
  3. reject_c_comment_string_literal_mask
  4. reject_silent_pass_mirage (FAIL_SILENT_PASS_MIRAGE on rc == 0)
  5. reject_corrupt_patch_apply (fail-closed git apply --check)
  6. reject_lean_hole_after_primed_ident (primed `s'` must not mask `sorry`)
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

TIER1_FILES = {"lean/CurlCodeCert/Spec/SecuritySpec.lean"}
TIER2_FILES = {
    "lean/CurlCodeCert/Spec/Memory.lean",
    "lean/CurlCodeCert/Spec/Auth.lean",
    "lean/CurlCodeCert/Spec/CookieHsts.lean",
    "lean/CurlCodeCert/Spec/Tls.lean",
    "lean/CurlCodeCert/Spec/Imap.lean",
}
VENDOR_PREFIX = "lean/Vendor/"
EXCLUDED_DIRS = {
    "third_party",
    ".git",
    ".lake",
    "__pycache__",
    ".pytest_cache",
    ".ruff_cache",
    ".venv",
    "out",
    "tmp",
    "bin",
}
LEAN_HOLE_RE = re.compile(r"\b(sorry|sorryAx|admit|native_decide)\b")
LEAN_CHAR_LIT_RE = re.compile(r"'(?:\\(?:x[0-9a-fA-F]{2}|u[0-9a-fA-F]{4}|[^\n])|[^'\\\n])'")
C_DANGEROUS_RE = re.compile(r"\b(system|popen|execve|execl|execlp|execvp)\s*\(")


def _is_lean_ident_char(ch: str) -> bool:
    return ch.isalnum() or ch in ("_", "'")


def strip_lean_comments(src: str) -> str:
    """Strip Lean line (--) and nested block (/- ... -/) comments while preserving string/char literals."""
    out: list[str] = []
    i = 0
    n = len(src)
    depth = 0
    in_str = False
    while i < n:
        ch = src[i]
        nxt = src[i + 1] if i + 1 < n else ""
        if in_str:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(nxt)
                i += 2
                continue
            if ch == '"':
                in_str = False
            i += 1
            continue
        if depth > 0:
            if ch == "/" and nxt == "-":
                depth += 1
                i += 2
            elif ch == "-" and nxt == "/":
                depth -= 1
                i += 2
            else:
                if ch == "\n":
                    out.append("\n")
                i += 1
            continue
        if ch == '"':
            in_str = True
            out.append(ch)
            i += 1
        elif ch == "'" and (i == 0 or not _is_lean_ident_char(src[i - 1])):
            m = LEAN_CHAR_LIT_RE.match(src, i)
            if m:
                out.append(m.group(0))
                i = m.end()
            else:
                out.append(ch)
                i += 1
        elif ch == "/" and nxt == "-":
            depth = 1
            i += 2
        elif ch == "-" and nxt == "-":
            while i < n and src[i] != "\n":
                i += 1
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def strip_c_comments(src: str) -> str:
    """String- and char-literal-aware C11 comment stripper (handles `\"/*\"` and `'/'`)."""
    out: list[str] = []
    i = 0
    n = len(src)
    in_block = False
    in_str = False
    in_char = False
    while i < n:
        ch = src[i]
        nxt = src[i + 1] if i + 1 < n else ""
        if in_block:
            if ch == "*" and nxt == "/":
                in_block = False
                i += 2
            else:
                if ch == "\n":
                    out.append("\n")
                i += 1
            continue
        if in_str:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(nxt)
                i += 2
                continue
            if ch == '"':
                in_str = False
            i += 1
            continue
        if in_char:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(nxt)
                i += 2
                continue
            if ch == "'":
                in_char = False
            i += 1
            continue
        if ch == '"':
            in_str = True
            out.append(ch)
            i += 1
        elif ch == "'":
            in_char = True
            out.append(ch)
            i += 1
        elif ch == "/" and nxt == "*":
            in_block = True
            i += 2
        elif ch == "/" and nxt == "/":
            while i < n and src[i] != "\n":
                i += 1
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def strip_py_comments(src: str) -> str:
    """Count non-blank, non-comment Python lines (simple line-comment stripper)."""
    lines: list[str] = []
    for line in src.splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        lines.append(line)
    return "\n".join(lines)


def count_nonempty_lines(text: str) -> int:
    return sum(1 for ln in text.splitlines() if ln.strip())


def strip_string_literals_for_scan(code: str) -> str:
    """Replace C double/single-quoted literal bodies with spaces so scans check code only."""
    out: list[str] = []
    i = 0
    n = len(code)
    while i < n:
        ch = code[i]
        if ch in ('"', "'"):
            q = ch
            out.append(q)
            i += 1
            while i < n:
                if code[i] == "\\" and i + 1 < n:
                    out.append("  ")
                    i += 2
                    continue
                if code[i] == q:
                    out.append(q)
                    i += 1
                    break
                out.append("\n" if code[i] == "\n" else " ")
                i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def strip_lean_literals_for_scan(code: str) -> str:
    """Mask Lean double-quoted strings and single-line char literals without matching primed idents."""
    out: list[str] = []
    i = 0
    n = len(code)
    while i < n:
        ch = code[i]
        if ch == '"':
            out.append('"')
            i += 1
            while i < n:
                if code[i] == "\\" and i + 1 < n:
                    out.append("  ")
                    i += 2
                    continue
                if code[i] == '"':
                    out.append('"')
                    i += 1
                    break
                out.append("\n" if code[i] == "\n" else " ")
                i += 1
            continue
        if ch == "'" and (i == 0 or not _is_lean_ident_char(code[i - 1])):
            m = LEAN_CHAR_LIT_RE.match(code, i)
            if m:
                inner_len = (m.end() - i) - 2
                out.append("'" + (" " * inner_len) + "'")
                i = m.end()
                continue
        out.append(ch)
        i += 1
    return "".join(out)


def scan_lean_holes(src: str) -> list[str]:
    stripped = strip_lean_literals_for_scan(strip_lean_comments(src))
    return sorted(set(LEAN_HOLE_RE.findall(stripped)))


def scan_c_dangerous_calls(src: str) -> list[str]:
    stripped = strip_string_literals_for_scan(strip_c_comments(src))
    return sorted(set(C_DANGEROUS_RE.findall(stripped)))


def evaluate_reintro_verdict(return_code: int, output_text: str, expected_token: str) -> str:
    """Fail-closed verdict evaluator: rc == 0 is ALWAYS FAIL_SILENT_PASS_MIRAGE."""
    if return_code == 0:
        return "FAIL_SILENT_PASS_MIRAGE"
    if expected_token and expected_token in output_text:
        return "PASS_BUG_CAUGHT"
    if "AddressSanitizer" in output_text or "UndefinedBehaviorSanitizer" in output_text:
        return "PASS_BUG_CAUGHT"
    return "FAIL_UNEXPECTED_NONZERO"


def scan_trust_boundary(repo_root: Path, tier1_cap_pct: float = 5.0) -> dict[str, Any]:
    strata: dict[str, list[dict[str, Any]]] = {
        "stratum1_tier1_security_spec": [],
        "stratum2_tier2_models": [],
        "stratum3_disjoint_proofs": [],
        "stratum4_safe_host_code": [],
        "stratum5_vendored_canon": [],
    }
    lean_holes: dict[str, list[str]] = {}
    c_dangerous: dict[str, list[str]] = {}

    for p in sorted(repo_root.rglob("*")):
        if not p.is_file():
            continue
        rel_parts = p.relative_to(repo_root).parts
        if any(part in EXCLUDED_DIRS for part in rel_parts):
            continue
        rel = p.relative_to(repo_root).as_posix()
        if rel.startswith("lean/neg/"):
            continue

        if p.suffix == ".lean":
            raw = p.read_text(encoding="utf-8")
            loc = count_nonempty_lines(strip_lean_comments(raw))
            holes = scan_lean_holes(raw)
            if holes:
                lean_holes[rel] = holes
            entry = {"path": rel, "loc": loc}
            if rel.startswith(VENDOR_PREFIX):
                strata["stratum5_vendored_canon"].append(entry)
            elif rel in TIER1_FILES:
                strata["stratum1_tier1_security_spec"].append(entry)
            elif rel in TIER2_FILES:
                strata["stratum2_tier2_models"].append(entry)
            else:
                strata["stratum3_disjoint_proofs"].append(entry)
        elif p.suffix in (".c", ".h") and rel_parts[0] in ("harness", "patches", "scripts"):
            raw = p.read_text(encoding="utf-8")
            loc = count_nonempty_lines(strip_c_comments(raw))
            bad = scan_c_dangerous_calls(raw)
            if bad:
                c_dangerous[rel] = bad
            strata["stratum4_safe_host_code"].append({"path": rel, "loc": loc})
        elif p.suffix == ".py" and rel_parts[0] in ("harness", "scripts", "comparator", "tests"):
            raw = p.read_text(encoding="utf-8")
            loc = count_nonempty_lines(strip_py_comments(raw))
            strata["stratum4_safe_host_code"].append({"path": rel, "loc": loc})

    s1 = sum(x["loc"] for x in strata["stratum1_tier1_security_spec"])
    s2 = sum(x["loc"] for x in strata["stratum2_tier2_models"])
    s3 = sum(x["loc"] for x in strata["stratum3_disjoint_proofs"])
    s4 = sum(x["loc"] for x in strata["stratum4_safe_host_code"])
    s5 = sum(x["loc"] for x in strata["stratum5_vendored_canon"])

    project_owned_total = s1 + s2 + s3 + s4
    five_strata_total = project_owned_total + s5
    tier1_pct_owned = round((100.0 * s1 / project_owned_total), 4) if project_owned_total else 0.0
    tier1_pct_5strata = round((100.0 * s1 / five_strata_total), 4) if five_strata_total else 0.0

    ok = (
        project_owned_total > 0
        and s1 > 0
        and tier1_pct_owned <= tier1_cap_pct
        and not lean_holes
        and not c_dangerous
    )
    return {
        "schema_version": "anti-goodhart-dual-tcb-v1",
        "anti_goodhart_vendor_excluded": True,
        "tier1_cap_pct": tier1_cap_pct,
        "ok": ok,
        "four_strata_project_owned": {
            "stratum1_tier1_security_spec_loc": s1,
            "stratum2_tier2_models_loc": s2,
            "stratum3_disjoint_proofs_loc": s3,
            "stratum4_safe_host_code_loc": s4,
            "project_owned_total_loc": project_owned_total,
            "tier1_pct_project_owned": tier1_pct_owned,
            "partition_sum_exact": (s1 + s2 + s3 + s4) == project_owned_total,
        },
        "five_strata_repo_sum": {
            "stratum5_vendored_canon_loc": s5,
            "five_strata_total_loc": five_strata_total,
            "tier1_pct_five_strata": tier1_pct_5strata,
        },
        "security_scans": {
            "lean_holes_found": lean_holes,
            "c_dangerous_calls_found": c_dangerous,
        },
        "files_by_stratum": {k: len(v) for k, v in strata.items()},
        "strata": strata,
    }


def run_hard_negative_self_tests(repo_root: Path) -> dict[str, Any]:
    results: dict[str, bool] = {}

    # 1. anti_goodhart_vendor_excluded: adding massive vendor file must NOT reduce Tier-1% owned
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        (tmp / "lean/CurlCodeCert/Spec").mkdir(parents=True)
        (tmp / "lean/Vendor").mkdir(parents=True)
        (tmp / "lean/CurlCodeCert/Spec/SecuritySpec.lean").write_text(
            "\n".join(f"def spec{i} : Prop := True" for i in range(10)) + "\n", encoding="utf-8"
        )
        (tmp / "lean/CurlCodeCert/Spec/Memory.lean").write_text(
            "\n".join(f"def mod{i} : Nat := {i}" for i in range(90)) + "\n", encoding="utf-8"
        )
        r_before = scan_trust_boundary(tmp, tier1_cap_pct=5.0)
        (tmp / "lean/Vendor/ConstellationCoreSingle.lean").write_text(
            "\n".join(f"def canon{i} : Nat := {i}" for i in range(10000)) + "\n", encoding="utf-8"
        )
        r_after = scan_trust_boundary(tmp, tier1_cap_pct=5.0)
        results["anti_goodhart_vendor_excluded"] = (
            r_before["four_strata_project_owned"]["tier1_pct_project_owned"] == 10.0
            and r_after["four_strata_project_owned"]["tier1_pct_project_owned"] == 10.0
            and not r_after["ok"]
            and r_after["five_strata_repo_sum"]["stratum5_vendored_canon_loc"] == 10000
        )

    # 2. reject_lean_hole_after_string_literal: `"/-"` must not mask a real `sorry`
    tricky_lean = 'def s := "/-"\ntheorem bad : False := sorry\n'
    results["reject_lean_hole_after_string_literal"] = "sorry" in scan_lean_holes(tricky_lean)

    # 3. reject_c_comment_string_literal_mask: `"/*"` must not mask a real `system(...)`
    tricky_c = 'const char *p = "/*";\nint f(void) { return system("id"); }\n'
    results["reject_c_comment_string_literal_mask"] = "system" in scan_c_dangerous_calls(tricky_c)

    # 4. reject_silent_pass_mirage: rc == 0 ALWAYS fails closed even if token appears in stdout
    verdict = evaluate_reintro_verdict(0, "WITNESS_H01_MIME_HTTPHEADER_UAF", "WITNESS_H01_MIME_HTTPHEADER_UAF")
    results["reject_silent_pass_mirage"] = verdict == "FAIL_SILENT_PASS_MIRAGE"

    # 5. reject_corrupt_patch_apply: git apply --check must fail closed on corrupt diff
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        (tmp / "target.c").write_text("int ok = 1;\n", encoding="utf-8")
        bad_patch = tmp / "bad.diff"
        bad_patch.write_text(
            "--- a/target.c\n+++ b/target.c\n@@ -1,1 +1,1 @@\n-int nonexistent = 999;\n+int ok = 0;\n",
            encoding="utf-8",
        )
        proc = subprocess.run(
            ["git", "apply", "--check", str(bad_patch)],
            cwd=str(tmp),
            capture_output=True,
            text=True,
            check=False,
        )
        results["reject_corrupt_patch_apply"] = proc.returncode != 0

    # 6. reject_lean_hole_after_primed_ident: primed identifier `s'` must not mask a real `sorry`
    primed_lean = "theorem foo (s s' : Nat) : s = s := rfl\ntheorem evil : False := sorry\n"
    results["reject_lean_hole_after_primed_ident"] = "sorry" in scan_lean_holes(primed_lean)

    all_pass = all(results.values())
    return {
        "ok": all_pass,
        "total_checks": len(results),
        "passed_checks": sum(1 for v in results.values() if v),
        "checks": results,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="CurlCodeCert Anti-Goodhart Dual-TCB Auditor")
    ap.add_argument("--repo", default=".", help="Repository root path")
    ap.add_argument("--self-test", action="store_true", help="Run hard-negative self-test suite")
    ap.add_argument("--write", type=str, default="", help="Write JSON report to path")
    ap.add_argument("--pretty", action="store_true", help="Pretty-print JSON output")
    args = ap.parse_args()

    repo = Path(args.repo).resolve()
    payload: dict[str, Any] = scan_trust_boundary(repo)
    if args.self_test:
        st = run_hard_negative_self_tests(repo)
        payload["self_test"] = st
        payload["ok"] = bool(payload["ok"] and st["ok"])

    out_str = json.dumps(payload, indent=2 if args.pretty else None) + "\n"
    if args.write:
        Path(args.write).write_text(out_str, encoding="utf-8", newline="\n")
    sys.stdout.write(out_str)
    return 0 if payload["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
