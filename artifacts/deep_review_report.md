Status: PASS
CRITICAL: 0 | MAJOR: 0 | MINOR: 0 | NIT: 0

# Independent Blind Deep Review Sign-Off — `CurlCodeCert` (`v1.0.0`, `curl/curl` `curl-8_24_0` @ `e84766b621302deca6061aa5687a24e73bfaabbe`)

All **10/10** prior findings (`2 MAJOR`, `4 MINOR`, `4 NIT`) raised in Pass 1 of the independent blind review were remediated and independently re-verified directly from disk (read-only) with zero remaining defects and zero regressions.

## Remediation Verification Matrix (`10 / 10` Verified Closed)

| Prior ID | Scope | Independent Verification Evidence | Verdict |
| :---: | :--- | :--- | :---: |
| **MAJOR-1** | `scripts/trust_audit.py` Lean primed-identifier bypass | Verified split `strip_lean_literals_for_scan` (masks `"..."` and single-line char literals only when not preceded by `[A-Za-z0-9_']`) + `strip_lean_comments` char-literal handling. Passed **8/8** adversarial lexer edge cases (`s'`, `x''`, `'"'`, `'\''`, `"/-"`, `"sorry"`, `a'b`, `/- sorry -/`); **0** Lean declarations masked across all 54 positive `.lean` files; **`6/6`** hard-negative self-tests pass live (`reject_lean_hole_after_primed_ident = true`). | **CLOSED** |
| **MAJOR-2** | `harness/c11_{parity_runner.py,public_eval.c,loopback_eval.c}` dropped string inputs & `H08` early return | Verified `format_vector_line` wires verbatim `initial_proxy_userpwd`/`second_proxy_userpwd` (`H05`), `creds_a`/`creds_b` (`H06`), `parent_host`/`child_host` (`H08`), and `mailbox` (`H12`) via `__NULL__`/`__EMPTY__` tokens. Confirmed **12/12 distinct C-harness payloads for every single CVE (`144/144` distinct total, `0` duplicates)**, including `":onlypass"`, `""`, `NULL`, password-only (`alice:pass1 -> alice:pass2`) vs username-only (`alice:pass1 -> bob:pass1`), `"."`, `"a.b.example.com"`, `"corp.test"`, and `"INBOX/Sub"`. Verified early return removed from `run_hsts_roundtrip`, genuinely checking `wctx`. `c11_parity_receipt.json` locks `144/144` (`r = 1.0`, `0` sanitizer errors). | **CLOSED** |
| **MINOR-1** | `lean/CurlCodeCert/Proofs/Tls.lean:30` docstring | Updated verbatim to ``(axioms: `[propext]`)``, matching live `VerifyAxioms.lean` output. | **CLOSED** |
| **MINOR-2** | `artifacts/upstream_pin.json` & `formalization.yaml` missing `lib/sendf.c` | `lib/sendf.c` (`41,354 B`, `sha256_lf = d17f5bb5f6175de84245e2e85f3bae398c8ade1e3c6ba791c93f69b5b674b8c6`) added; **18/18** pinned files live-verified against `third_party/curl-8.24.0/`; `formalization.yaml`, `docs/TRUSTED_BASE.md`, `docs/REPORT.md`, `README.md`, `llms.txt`, `scripts/verify_all.py`, and `tests/test_curl_codecert.py` consistently lock `18`. | **CLOSED** |
| **MINOR-3** | `c11_parity_receipt.json` `"public_api"` bucket | Replaced with explicit `harness_binaries` (`c11_public_eval`, `c11_loopback_eval`, `c11_whitebox_eval`) and `boundary_tiers` (`pure_public_api` `7/12`, `linked_libcurl_internal` `4/12` incl. `H01`, `sole_tu_include` `1/12` `H11`), locked by `verify_all.py` and `test_curl_codecert.py` and matching `docs/TRUSTED_BASE.md` §5. | **CLOSED** |
| **MINOR-4** | `scripts/emit_exports.py` fallback tokens & `.github/workflows/ci.yml` | All **12/12** `CORE_ROWS` fallback `witness_token` values match `artifacts/cve_reintro_spec.json` verbatim; `.github/workflows/ci.yml` passes `--write-receipt --out /tmp/ci_cve_reintro.json`. | **CLOSED** |
| **NIT-1** | Unused imports in `Witness.lean` & `Challenge.lean` | Removed unused imports from `H01..H06,H08..H12/Witness.lean` (retained `H07/Witness.lean`) and unused `open ConstellationCore.ByteSec` from `Challenge.lean`; `comparator.json` & `comparator/curl.json` hashes recomputed and verified byte-identical. | **CLOSED** |
| **NIT-2** | `SECURITY.md` naming consistency | Normalized to `H01`–`H12` and `zero_day_embargo_triggered == true`. | **CLOSED** |
| **NIT-3** | `scripts/trust_audit.py` self-test #4 token | Updated to canonical `WITNESS_H01_MIME_HTTPHEADER_UAF`. | **CLOSED** |
| **NIT-4** | `"MIT/X derivate"` typo | Corrected to `"MIT/X-derivative"` across `artifacts/upstream_pin.json`, `artifacts/codecert_bench_seeds.json`, and `scripts/emit_exports.py`. | **CLOSED** |

## Post-Freeze Regression & Consistency Sweep

- **Live Pure-`Init` Lean `4.37.0` Checks:** `VerifyAxioms.lean` (`rc = 0`, `109` public = `103 []` + `6 [propext]`), `Challenge.lean` (`rc = 0`, `28` examples, `36` `#guard_msgs` pins), `Neg01..Neg12.lean` (`12/12` genuinely rejected with `rc = 1`), `comparator.json == comparator/curl.json`.
- **Anti-Goodhart Dual-TCB Lock (`65` Code Files, `6/6` Self-Tests):** `67` (Tier-1, **`0.9558%`** `<= 5.00%`) + `288` (Tier-2, `4.1084%`) + `2,133` (Proofs, `30.4280%`) + `4,522` (Safe Host, `64.5078%`) = **`7,010`** project-owned LOC; `+ 2,036` vendored `ConstellationCore v1.1.0` excluded = **`9,046`** full-repo LOC (`0.7407%`).
- **Lint & Hygiene:** `ruff check` (`rc = 0`), `README.md` (`7,743 B <= 8,192 B`), `llms.txt` (`2,486 B <= 2,560 B`), `0` BOMs, `0` CRLF, `0` host-path/username leaks, `0` forbidden labels, `0` volatile timing keys in tracked `artifacts/`.
