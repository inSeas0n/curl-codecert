#!/usr/bin/env python3
"""Comprehensive fail-closed pytest suite for CurlCodeCert (curl/curl curl-8_24_0)."""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scripts.trust_audit import run_hard_negative_self_tests, scan_trust_boundary  # noqa: E402
from scripts.verify_all import (  # noqa: E402
    EXPECTED_CORE_BYTES,
    EXPECTED_CORE_SHA256,
    EXPECTED_GOLDEN_SHA256,
    EXPECTED_MODULE_AXIOMS,
    EXPECTED_TARBALL_SHA256,
    EXPECTED_UPSTREAM_COMMIT,
    EXPECTED_UPSTREAM_TAG,
    FORBIDDEN_LABELS,
    HOST_LEAK_RE,
    SKIP_DIRS,
    TEXT_EXTS,
    base_env,
    classify_axiom_bucket,
    sha256_lf,
)


def test_upstream_pin_all_18_files() -> None:
    pin = json.loads((REPO_ROOT / "artifacts" / "upstream_pin.json").read_text(encoding="utf-8"))
    assert pin["upstream_tag"] == EXPECTED_UPSTREAM_TAG
    assert pin["upstream_commit"] == EXPECTED_UPSTREAM_COMMIT
    assert pin["tarball"]["sha256"] == EXPECTED_TARBALL_SHA256
    assert pin["pinned_files_count"] == 18
    assert len(pin["pinned_files"]) == 18
    assert "lib/sendf.c" in pin["pinned_files"]

    up_dir = REPO_ROOT / "third_party" / "curl-8.24.0"
    for rel, meta in pin["pinned_files"].items():
        assert re.fullmatch(r"[0-9a-f]{64}", meta["sha256_lf"]), f"Bad hash for {rel}"
        if up_dir.is_dir():
            fp = up_dir / rel
            assert fp.is_file(), f"Missing pinned upstream file: {rel}"
            got_sha, got_len = sha256_lf(fp)
            assert got_sha == meta["sha256_lf"], f"SHA-256 drift on {rel}"
            assert got_len == meta["bytes"], f"Byte-length drift on {rel}"


def test_constellation_core_pin_verbatim() -> None:
    pin = json.loads((REPO_ROOT / "artifacts" / "constellation_core_pin.json").read_text(encoding="utf-8"))
    assert pin["package"] == "ConstellationCore"
    assert pin["version"] == "1.1.0"
    assert pin["tag_commit"] == "fc174be30d1d9115a3c5b394aefad132afc44045"
    assert pin["bytes"] == EXPECTED_CORE_BYTES
    assert pin["sha256"] == EXPECTED_CORE_SHA256

    vpath = REPO_ROOT / pin["vendored_path"]
    raw = vpath.read_bytes()
    assert b"\r\n" not in raw
    assert len(raw) == EXPECTED_CORE_BYTES
    assert hashlib.sha256(raw).hexdigest() == EXPECTED_CORE_SHA256


def test_golden_vectors_144_and_lean_bit_exact_replay() -> None:
    gv_path = REPO_ROOT / "artifacts" / "golden_vectors.json"
    raw = gv_path.read_bytes()
    assert hashlib.sha256(raw).hexdigest() == EXPECTED_GOLDEN_SHA256

    data = json.loads(raw.decode("utf-8"))
    assert data["total_vectors"] == 144
    assert data["expected_ones"] == 72
    assert data["expected_zeros"] == 72
    assert len(data["vectors"]) == 144

    by_bug: dict[str, list[int]] = {}
    by_id: dict[str, dict[str, Any]] = {}
    for row in data["vectors"]:
        by_bug.setdefault(row["bug_id"], []).append(int(row["expected_bit"]))
        by_id[row["id"]] = row

    assert sorted(by_bug.keys()) == [f"H{i:02d}" for i in range(1, 13)]
    for bug_id, bits in by_bug.items():
        assert len(bits) == 12, f"{bug_id} vector count != 12"
        assert sum(bits) == 6, f"{bug_id} accept count != 6"
        assert sum(1 - b for b in bits) == 6, f"{bug_id} reject count != 6"

    # Differential spec discovery boundary vectors (lib/sendf.c:1150 clen == 0 vs > 0)
    assert by_id["H12-02"]["expected_bit"] == 1
    assert by_id["H12-02"]["inputs"]["infilesize"] == 0
    assert by_id["H12-02"]["inputs"]["enable_crlf"] is True
    assert by_id["H12-08"]["expected_bit"] == 0
    assert by_id["H12-08"]["inputs"]["infilesize"] == 1
    assert by_id["H12-08"]["inputs"]["enable_crlf"] is True

    with tempfile.TemporaryDirectory(prefix="curl_pytest_gv_") as td:
        out_p = Path(td) / "gv.json"
        proc = subprocess.run(
            ["lake", "exe", "emit_golden_vectors", "--out", str(out_p)],
            cwd=str(REPO_ROOT / "lean"),
            capture_output=True,
            text=True,
            env=base_env(),
            check=False,
        )
        assert proc.returncode == 0, f"emit_golden_vectors failed: {proc.stderr}"
        assert out_p.read_bytes() == raw


def test_c11_parity_receipt_144_of_144() -> None:
    rep = json.loads((REPO_ROOT / "artifacts" / "c11_parity_receipt.json").read_text(encoding="utf-8"))
    assert rep["upstream_commit"] == EXPECTED_UPSTREAM_COMMIT
    assert rep["tarball_sha256"] == EXPECTED_TARBALL_SHA256
    assert rep["golden_vectors_sha256"] == EXPECTED_GOLDEN_SHA256
    assert rep["total_vectors"] == 144
    assert rep["matched_vectors"] == 144
    assert float(rep["agreement_rate"]) == 1.0
    assert float(rep["pearson_r"]) == 1.0
    assert rep["asan_ubsan_errors"] == 0
    assert rep["zero_day_embargo_triggered"] is False
    assert rep["verdict"] == "PASS_EXACT_PARITY"
    assert rep["mismatches"] == []
    assert rep["sanitizer_error_details"] == []
    assert rep["harness_binaries"] == {
        "c11_public_eval": ["H01", "H03", "H05", "H08"],
        "c11_loopback_eval": ["H02", "H04", "H06", "H12"],
        "c11_whitebox_eval": ["H07", "H09", "H10", "H11"],
    }
    assert rep["boundary_tiers"] == {
        "pure_public_api": ["H02", "H03", "H04", "H05", "H06", "H08", "H12"],
        "linked_libcurl_internal": ["H01", "H07", "H09", "H10"],
        "sole_tu_include": ["H11"],
    }
    for i in range(1, 13):
        cid = f"H{i:02d}"
        assert rep["per_case"][cid] == {"total": 12, "matched": 12, "accept": 6, "reject": 6}


def test_cve_reintro_patches_git_apply_and_receipt() -> None:
    spec = json.loads((REPO_ROOT / "artifacts" / "cve_reintro_spec.json").read_text(encoding="utf-8"))
    assert spec["upstream_tag"] == EXPECTED_UPSTREAM_TAG
    assert spec["upstream_commit"] == EXPECTED_UPSTREAM_COMMIT
    assert len(spec["cases"]) == 12

    up_dir = REPO_ROOT / spec["patch_cwd"]
    for idx, case in enumerate(spec["cases"], start=1):
        cid = f"H{idx:02d}"
        assert case["case_id"] == cid
        pp = REPO_ROOT / case["patch"]
        assert pp.is_file()
        raw = pp.read_bytes()
        assert b"\r\n" not in raw
        assert hashlib.sha256(raw).hexdigest() == case["patch_sha256"]
        if up_dir.is_dir():
            chk = subprocess.run(
                ["git", "apply", "--check", str(pp.resolve())],
                cwd=str(up_dir),
                capture_output=True,
                text=True,
                env=base_env(),
                check=False,
            )
            assert chk.returncode == 0, f"git apply --check failed on {cid}: {chk.stderr}"

    rec = json.loads((REPO_ROOT / "artifacts" / "rc_cve_reintro_receipt.json").read_text(encoding="utf-8"))
    assert rec["total_cases"] == 12
    assert rec["passed_cases"] == 12
    assert rec["silent_pass_mirages"] == 0
    assert rec["compile_errors"] == 0
    assert rec["live_repo_unchanged"] is True
    assert rec["verdict"] == "PASS_ALL_BUGS_CAUGHT"
    assert [c["case_id"] for c in rec["cases"]] == [f"H{i:02d}" for i in range(1, 13)]
    for c in rec["cases"]:
        assert c["passed"] is True
        assert c["verdict"] == "PASS_BUG_CAUGHT"
        assert int(c["exit_code"]) != 0
        assert len(c["matched_tokens"]) >= 1


def test_verify_axioms_exact_per_module_and_report_table_lock() -> None:
    proc = subprocess.run(
        ["lake", "env", "lean", "-D", "warningAsError=true", "-D", "warn.sorry=true", "VerifyAxioms.lean"],
        cwd=str(REPO_ROOT / "lean"),
        capture_output=True,
        text=True,
        env=base_env(),
        check=False,
    )
    assert proc.returncode == 0, f"VerifyAxioms.lean failed: {proc.stderr}"

    counts: dict[str, list[int]] = {k: [0, 0] for k in EXPECTED_MODULE_AXIOMS}
    total = 0
    for line in (proc.stdout + "\n" + proc.stderr).splitlines():
        m = re.match(r"^'([^']+)'\s+(does not depend on any axioms|depends on axioms:\s*\[([^\]]*)\])$", line.strip())
        if not m:
            continue
        name, status, ax_list = m.group(1), m.group(2), m.group(3)
        total += 1
        bucket = classify_axiom_bucket(name)
        assert bucket in counts, f"Unclassified declaration: {name}"
        if status == "does not depend on any axioms":
            counts[bucket][0] += 1
        else:
            axioms = [a.strip() for a in (ax_list or "").split(",") if a.strip()]
            assert axioms == ["propext"], f"Forbidden axioms on {name}: {axioms}"
            counts[bucket][1] += 1

    assert total == 109
    assert sum(v[0] for v in counts.values()) == 103
    assert sum(v[1] for v in counts.values()) == 6
    for mod, expected_pair in EXPECTED_MODULE_AXIOMS.items():
        assert tuple(counts[mod]) == expected_pair, f"Module {mod}: {counts[mod]} != {expected_pair}"

    # Lock exact per-module axiom split in docs/REPORT.md
    report_md = (REPO_ROOT / "docs" / "REPORT.md").read_text(encoding="utf-8")
    expected_rows = [
        ("`CurlCodeCert.Proofs.Memory`", "`14`", "`14` `[]`, `0` `[propext]`"),
        ("`CurlCodeCert.Proofs.Auth`", "`12`", "`12` `[]`, `0` `[propext]`"),
        ("`CurlCodeCert.Proofs.CookieHsts`", "`9`", "`9` `[]`, `0` `[propext]`"),
        ("`CurlCodeCert.Proofs.Tls`", "`12`", "`10` `[]`, `2` `[propext]`"),
        ("`CurlCodeCert.Proofs.Imap`", "`6`", "`5` `[]`, `1` `[propext]`"),
        ("`CurlCodeCert.Proofs.Compositional`", "`7`", "`5` `[]`, `2` `[propext]`"),
        ("`CurlCodeCert.BugInjection.Historical.*`", "`48`", "`47` `[]`, `1` `[propext]`"),
        ("`CurlCodeCert.BugInjection` (`All.lean`)", "`1`", "`1` `[]`, `0` `[propext]`"),
    ]
    for mod_cell, total_cell, split_cell in expected_rows:
        assert mod_cell in report_md, f"docs/REPORT.md missing module row {mod_cell}"
        assert split_cell in report_md, f"docs/REPORT.md missing exact axiom split {split_cell} for {mod_cell}"
        assert total_cell in report_md


def test_challenge_comparator_and_neg_controls() -> None:
    ch_text = (REPO_ROOT / "lean" / "Challenge.lean").read_text(encoding="utf-8")
    examples = re.findall(r"(?m)^example\b", ch_text)
    pins = re.findall(r"(?m)^#print axioms\s+([A-Za-z0-9_.']+)", ch_text)
    assert len(examples) == 28
    assert len(pins) == 36
    assert len(re.findall(r"does not depend on any axioms -/", ch_text)) == 33
    assert len(re.findall(r"depends on axioms: \[propext\] -/", ch_text)) == 3
    guard_txt = "\n".join(ln for ln in ch_text.splitlines() if ln.strip().startswith("/-- info:"))
    assert not any(b in guard_txt for b in ("Classical.choice", "Quot.sound", "sorryAx", "ofReduceBool"))

    comp_root = json.loads((REPO_ROOT / "comparator.json").read_text(encoding="utf-8"))
    comp_sub = json.loads((REPO_ROOT / "comparator" / "curl.json").read_text(encoding="utf-8"))
    assert comp_root == comp_sub
    assert comp_root["theorem_names"] == pins
    assert comp_root["permitted_axioms"] == ["propext"]
    assert comp_root["lake_dir"] == "lean"
    assert comp_root["paranoid_kernel_receipt"]["lean_check_level"] == "KERNEL_PARANOID"
    assert len(comp_root["paranoid_kernel_receipt"]["kernels_passed"]) == 5

    neg_files = sorted((REPO_ROOT / "lean" / "neg").glob("Neg*.lean"))
    assert [p.name for p in neg_files] == [f"Neg{i:02d}.lean" for i in range(1, 13)]


def test_dual_tcb_boundary_self_test_and_doc_lock() -> None:
    live = scan_trust_boundary(REPO_ROOT, tier1_cap_pct=5.0)
    assert live["ok"] is True
    assert live["anti_goodhart_vendor_excluded"] is True
    assert live["security_scans"]["lean_holes_found"] == {}
    assert live["security_scans"]["c_dangerous_calls_found"] == {}

    four = live["four_strata_project_owned"]
    five = live["five_strata_repo_sum"]
    assert four["partition_sum_exact"] is True
    assert four["tier1_pct_project_owned"] <= 5.0
    assert four["project_owned_total_loc"] + five["stratum5_vendored_canon_loc"] == five["five_strata_total_loc"]

    st = run_hard_negative_self_tests(REPO_ROOT)
    assert st["ok"] is True
    assert st["passed_checks"] == 6
    assert st["total_checks"] == 6
    assert st["checks"]["reject_lean_hole_after_primed_ident"] is True

    saved = json.loads((REPO_ROOT / "artifacts" / "trust_boundary_report.json").read_text(encoding="utf-8"))
    assert saved["ok"] is True
    assert saved["four_strata_project_owned"] == four
    assert saved["five_strata_repo_sum"] == five
    assert saved["self_test"]["ok"] is True

    # Lock exact frozen Dual-TCB numbers across README.md, docs/TRUSTED_BASE.md, and docs/REPORT.md
    t1_loc = str(four["stratum1_tier1_security_spec_loc"])
    proj_loc = f"{four['project_owned_total_loc']:,}"
    t1_pct = f"{four['tier1_pct_project_owned']:.4f}%"
    vendor_loc = f"{five['stratum5_vendored_canon_loc']:,}"
    full_loc = f"{five['five_strata_total_loc']:,}"
    full_pct = f"{five['tier1_pct_five_strata']:.4f}%"

    for doc_rel in ("README.md", "docs/TRUSTED_BASE.md", "docs/REPORT.md"):
        txt = (REPO_ROOT / doc_rel).read_text(encoding="utf-8")
        assert t1_loc in txt, f"{doc_rel} missing Tier-1 LOC {t1_loc}"
        assert proj_loc in txt, f"{doc_rel} missing project-owned LOC {proj_loc}"
        assert t1_pct in txt, f"{doc_rel} missing project-owned Tier-1 % {t1_pct}"
        assert vendor_loc in txt, f"{doc_rel} missing vendored canon LOC {vendor_loc}"
        assert full_loc in txt, f"{doc_rel} missing 5-strata full LOC {full_loc}"
        assert full_pct in txt, f"{doc_rel} missing 5-strata Tier-1 % {full_pct}"


def test_hf_export_and_harbor_seeds_zero_overlap() -> None:
    hf = json.loads((REPO_ROOT / "artifacts" / "hf_bug_injection_export.json").read_text(encoding="utf-8"))
    seeds = json.loads((REPO_ROOT / "artifacts" / "codecert_bench_seeds.json").read_text(encoding="utf-8"))
    assert hf["row_count"] == 12
    assert len(hf["rows"]) == 12
    assert seeds["seed_count"] == 4
    assert len(seeds["seeds"]) == 4
    assert seeds["hf_export_overlap_count"] == 0

    hf_cves = {r["advisory_id"] for r in hf["rows"]}
    seed_cves = {s["advisory_id"] for s in seeds["seeds"]}
    assert hf_cves.isdisjoint(seed_cves)

    for row in hf["rows"]:
        pp = REPO_ROOT / row["patch"]
        assert pp.is_file()
        raw_lf = pp.read_bytes().replace(b"\r\n", b"\n")
        assert hashlib.sha256(raw_lf).hexdigest() == row["patch_sha256"]
        assert raw_lf.decode("utf-8") == row["patch_diff"]

    up_dir = REPO_ROOT / "third_party" / "curl-8.24.0"
    if up_dir.is_dir():
        sym_count = 0
        for seed in seeds["seeds"]:
            combined = "\n".join(
                (up_dir / rel).read_text(encoding="utf-8", errors="replace") for rel in seed["target_files"]
            )
            for sym in seed["target_symbols"]:
                assert sym in combined, f"Seed {seed['seed_id']} symbol {sym} missing"
                sym_count += 1
        assert sym_count == 7


def test_verify_all_report_passing_and_deterministic() -> None:
    rep_path = REPO_ROOT / "artifacts" / "verify_all_report.json"
    assert rep_path.is_file(), "Run `python scripts/verify_all.py --strict` first"
    raw = rep_path.read_text(encoding="utf-8")
    assert "elapsed_sec" not in raw
    assert "timestamp" not in raw

    rep = json.loads(raw)
    assert rep["ok"] is True
    assert rep["verdict"] == "PASS_ALL_VERIFIED"
    assert rep["lean"]["audited_public_theorems"] == 109
    assert rep["lean"]["zero_axiom_theorems"] == 103
    assert rep["lean"]["propext_only_theorems"] == 6
    assert rep["lean"]["neg_controls_rejected"] == 12
    assert rep["c11_and_exports"]["c11_matched_vectors"] == 144
    assert rep["c11_and_exports"]["cve_reintro_passed_cases"] == 12
    assert rep["dual_tcb"]["self_test_passed"] == 6
    assert rep["dual_tcb"]["self_test_total"] == 6


def test_lf_bom_and_zero_host_path_pii_hygiene() -> None:
    bom: list[str] = []
    crlf: list[str] = []
    leaks: list[str] = []
    forbidden: list[str] = []

    for root, dirs, filenames in os.walk(REPO_ROOT):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for fn in sorted(filenames):
            p = Path(root) / fn
            if p.suffix.lower() not in TEXT_EXTS and fn not in {".gitignore", ".gitattributes", "lean-toolchain"}:
                continue
            rel = p.relative_to(REPO_ROOT).as_posix()
            raw = p.read_bytes()
            if raw.startswith(b"\xef\xbb\xbf"):
                bom.append(rel)
            if b"\r\n" in raw:
                crlf.append(rel)
            txt = raw.decode("utf-8", errors="replace")
            if HOST_LEAK_RE.search(txt):
                leaks.append(rel)
            if any(lbl in txt for lbl in FORBIDDEN_LABELS):
                forbidden.append(rel)

    assert bom == [], f"UTF-8 BOM detected: {bom}"
    assert crlf == [], f"CRLF line endings detected: {crlf}"
    assert leaks == [], f"Host-path/username leak detected: {leaks}"
    assert forbidden == [], f"Forbidden label detected: {forbidden}"


def test_metadata_docs_ux_and_total_vectors_lock() -> None:
    required_files = [
        "LICENSE",
        "LICENSE-DATA-CC0",
        "LICENSE-DOCS-CC-BY-4.0",
        "SECURITY.md",
        "CITATION.cff",
        "codemeta.json",
        ".zenodo.json",
        "formalization.yaml",
        "comparator.json",
        "comparator/curl.json",
        "docs/TRUSTED_BASE.md",
        "docs/REPORT.md",
        "assets/hero-light.svg",
        "assets/hero-dark.svg",
        "README.md",
        "llms.txt",
        "AGENTS.md",
        ".github/workflows/ci.yml",
    ]
    for rel in required_files:
        assert (REPO_ROOT / rel).is_file(), f"Missing required archival/UX file: {rel}"

    readme_bytes = (REPO_ROOT / "README.md").read_bytes()
    llms_bytes = (REPO_ROOT / "llms.txt").read_bytes()
    assert len(readme_bytes) <= 8192, f"README.md exceeds 8192 B: {len(readme_bytes)}"
    assert len(llms_bytes) <= 2560, f"llms.txt exceeds 2560 B: {len(llms_bytes)}"

    readme_txt = readme_bytes.decode("utf-8")
    assert "assets/hero-dark.svg" in readme_txt
    assert "assets/hero-light.svg" in readme_txt
    assert "<!-- fleet:constellation:start -->" in readme_txt
    assert "<!-- fleet:constellation:end -->" in readme_txt
    badge_count = len(re.findall(r"https://img\.shields\.io/badge/", readme_txt))
    assert 1 <= badge_count <= 6, f"README badge count {badge_count} outside 1..6"

    cm = json.loads((REPO_ROOT / "codemeta.json").read_text(encoding="utf-8"))
    zn = json.loads((REPO_ROOT / ".zenodo.json").read_text(encoding="utf-8"))
    cff = (REPO_ROOT / "CITATION.cff").read_text(encoding="utf-8")
    fyaml = (REPO_ROOT / "formalization.yaml").read_text(encoding="utf-8")

    assert cm["version"] == zn["version"] == "1.0.0"
    assert cm["datePublished"] == cm["dateModified"] == zn["publication_date"]
    assert f'version: "{cm["version"]}"' in cff
    assert f'date-released: "{cm["datePublished"]}"' in cff
    assert zn["license"] == "MIT"
    assert zn["creators"][0]["orcid"] == "0009-0007-1081-324X"
    assert "affiliation" not in zn["creators"][0]
    for rid in zn.get("related_identifiers", []):
        if rid.get("identifier", "").startswith("10."):
            assert rid.get("scheme") == "doi"

    assert 'version: "v0.4"' in fyaml
    assert 'verification_command: "python scripts/verify_all.py --strict"' in fyaml

    # Lock total_vectors == 144 across README.md, docs/REPORT.md, formalization.yaml
    for doc_rel in ("README.md", "docs/REPORT.md", "formalization.yaml"):
        txt = (REPO_ROOT / doc_rel).read_text(encoding="utf-8")
        assert "144" in txt, f"{doc_rel} missing total_vectors=144"
