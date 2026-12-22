# Trusted Computing Base & Human-Audit Boundary (`docs/TRUSTED_BASE.md`)

`CurlCodeCert` partitions human-audited security specifications, line-anchored executable models,
machine-checked Pure-`Init` Lean `4.37.0` proofs, safe host verification harnesses, and vendored
shared proof libraries under a strict **post-freeze Anti-Goodhart Dual-TCB accounting contract**
computed directly from [`artifacts/trust_boundary_report.json`](../artifacts/trust_boundary_report.json)
after freezing all `.lean`, `.c`, and `.py` source files.

## 1. Anti-Goodhart Dual-TCB Partition (`65` Frozen Code Files)

To prevent TCB denominator inflation ("Goodharting") via vendored shared libraries,
[`scripts/trust_audit.py`](../scripts/trust_audit.py) enforces **`anti_goodhart_vendor_excluded = true`**:
the verbatim vendored `ConstellationCore v1.1.0` canon (`2,036` stripped code LOC) is **strictly
excluded** from both the numerator and denominator of the project-owned Tier-1 audit budget
(`<= 5.00%`). Both the strict 4-strata project-owned partition and the 5-strata full-repository
sum are reported transparently below.

### 1.1 Strict 4-Strata Project-Owned Partition (`7,010` LOC across `64` Project Files)

| Stratum | Scope & Files | Code LOC | Share of Project LOC | Human Audit Role |
| :--- | :--- | :---: | :---: | :--- |
| **Stratum 1 — Tier-1 Security Spec** | [`lean/CurlCodeCert/Spec/SecuritySpec.lean`](../lean/CurlCodeCert/Spec/SecuritySpec.lean) (`1` file, `H01`–`H12` + `AllTwelveCurlInvariantsHold`) | **67** | **0.9558%** (`<= 5.00%`) | Direct line-by-line human review (`2.6929%` of `2,488` project Lean LOC; `0` imports, `0` forbidden holes) |
| **Stratum 2 — Tier-2 Executable Models** | `lean/CurlCodeCert/Spec/{Memory,Auth,CookieHsts,Tls,Imap}.lean` (`5` files) | **288** | **4.1084%** | Line-anchored semantic correspondence vs. pinned `curl-8_24_0` + `144/144` live ASan+UBSan golden-vector parity |
| **Stratum 3 — Disjoint Lean Proofs** | `Proofs/*.lean` (`6` files, `922` LOC), `BugInjection/{All,Historical/H01..H12/*}.lean` (`37` files, `536` LOC), `{CurlCodeCert,Challenge,VerifyAxioms,EmitGoldenVectors}.lean` (`4` files, `675` LOC) (`47` files) | **2,133** | **30.4280%** | Machine-checked by **5/5** independent Lean `4.37.0` kernels (`109` project public theorems: `103 []`, `6 [propext]`; `0 sorry`, `0 native_decide`, `0 Classical.choice`, `0 Quot.sound`) |
| **Stratum 4 — Safe Host Code** | `3` C11 harnesses (`1,378` LOC) + `8` Python runner/audit/verifier/test files (`3,144` LOC) (`11` files) | **4,522** | **64.5078%** | Live WSL2 GCC `13.3.0` ASan+UBSan parity (`144/144`), isolated `TemporaryDirectory()` CVE-reintro (`12/12`), deterministic replay & `6/6` hard-negative self-tests |
| **Project-Owned Disjoint Sum** | **`67 + 288 + 2,133 + 4,522 = 7,010` LOC (`64` project files)** | **7,010** | **100.0000%** | **Combined Tier-1 + Tier-2 manual audit surface: `355 / 7,010 = 5.0642%`** (`partition_sum_exact = true`) |

### 1.2 Full 5-Strata Repository Total (`9,046` LOC across `65` Code Files)

| Stratum | Scope & Files | Code LOC | Share of Full Repo | Audit Role |
| :--- | :--- | :---: | :---: | :--- |
| **Strata 1–4 — Project-Owned Code** | All `64` project-owned `.lean`, `.c`, and `.py` files | **7,010** | **77.4928%** | Tier-1 (`67`), Tier-2 (`288`), Disjoint Proofs (`2,133`), Safe Host (`4,522`) |
| **Stratum 5 — Vendored Canon (Excluded from Tier-1 Denominator)** | [`lean/Vendor/ConstellationCoreSingle.lean`](../lean/Vendor/ConstellationCoreSingle.lean) (`ConstellationCore v1.1.0`, verbatim unmodified, `121,482 B`, `2,466` raw lines, `102` public canon theorems) | **2,036** | **22.5072%** | SHA-256 pinned in [`artifacts/constellation_core_pin.json`](../artifacts/constellation_core_pin.json) (`b0d56d27...0623`, commit `fc174be3...4045`); machine-checked under the same `5/5` Lean `4.37.0` kernels |
| **5-Strata Full-Repo Sum** | **`7,010 + 2,036 = 9,046` LOC (`65` frozen code files)** | **9,046** | **100.0000%** | **Full-repo Tier-1 ratio: `67 / 9,046 = 0.7407%`** (informational only; gate enforced on `0.9558%`) |

- **Security Scans (`artifacts/trust_boundary_report.json`):** `lean_holes_found = {}` (`0` occurrences of `sorry`, `sorryAx`, `admit`, `native_decide` across all `54` positive `.lean` modules) and `c_dangerous_calls_found = {}` (`0` occurrences of `system`, `popen`, `execve`, `execl`, `execlp`, `execvp` across all C11 harnesses).
- **Hard-Negative Self-Test (`6/6` Passed):** `anti_goodhart_vendor_excluded`, `reject_lean_hole_after_string_literal`, `reject_c_comment_string_literal_mask`, `reject_silent_pass_mirage` (`FAIL_SILENT_PASS_MIRAGE` on `rc == 0`), `reject_corrupt_patch_apply`, and `reject_lean_hole_after_primed_ident`.

## 2. Literal-Aware Lean & C11 Lexer Design

Naive regex-based TCB scanners can be bypassed by placing comment-opening tokens inside string or
character literals (for example, `const char *p = "/*"; system("id");` in C11 or
`def s := "/-"\ntheorem bad : False := sorry` in Lean 4), or by misparsing Lean primed identifiers
(`s'`, `bad'`, `gotTab'`, `hasNonBlank'`) as single-quoted character literals spanning across lines.
[`scripts/trust_audit.py`](../scripts/trust_audit.py) eliminates both bypass classes via explicit
language-specific finite-state lexers:

1. **`strip_lean_comments`:** Tracks double-quoted string literals (with `\` escapes), single-line
   Lean character literals (only when not preceded by an identifier character), arbitrarily nested
   Lean block comments (`/- ... -/`), and `--` line comments while preserving newlines.
2. **`strip_c_comments`:** Tracks C11 double-quoted string literals (`"..."`), single-quoted
   character literals (`'...'`), escape sequences, `/* ... */` block comments, and `//` line
   comments, ensuring `"/*"` never starts a comment block.
3. **`strip_lean_literals_for_scan` & `strip_string_literals_for_scan`:** Split Lean and C literal
   maskers run after comment stripping: `strip_lean_literals_for_scan` masks Lean double-quoted
   strings and single-line character literals only when not preceded by `[A-Za-z0-9_']` (so primed
   identifiers never open a literal), while `strip_string_literals_for_scan` masks C11 string/char
   literals for `scan_c_dangerous_calls`. These masking invariants are continuously enforced by
   `self_test` checks `#2`, `#3`, and `#6`.

## 3. Line-Anchored Tier-2 Model Breakdown (`288` LOC)

| Tier-2 Model File | Code LOC | Pinned `curl-8_24_0` Source Anchor | Covered CVEs |
| :--- | :---: | :--- | :--- |
| [`lean/CurlCodeCert/Spec/Memory.lean`](../lean/CurlCodeCert/Spec/Memory.lean) | **102** | `lib/setopt.c:1362-1371`, `lib/easy.c`, `lib/transfer.c:579-586`, `lib/mime.c:1116-1140` | `H01`, `H02`, `H03` |
| [`lean/CurlCodeCert/Spec/Auth.lean`](../lean/CurlCodeCert/Spec/Auth.lean) | **70** | `lib/http.c:299-310,683-695,739-748,796-806`, `lib/setopt.c:1631-1662`, `lib/http_digest.c:38-63,142-150` | `H04`, `H05`, `H06` |
| [`lean/CurlCodeCert/Spec/CookieHsts.lean`](../lean/CurlCodeCert/Spec/CookieHsts.lean) | **50** | `lib/cookie.c:605-663,684-691`, `lib/hsts.c:493-502` | `H07`, `H08` |
| [`lean/CurlCodeCert/Spec/Tls.lean`](../lean/CurlCodeCert/Spec/Tls.lean) | **50** | `lib/vtls/vtls_scache.c:248-256`, `lib/vtls/openssl.c:4817-4827`, `lib/url.c:749-772,2220` | `H09`, `H10`, `H11` |
| [`lean/CurlCodeCert/Spec/Imap.lean`](../lean/CurlCodeCert/Spec/Imap.lean) | **16** | `lib/imap.c:849,858-861,891-901`, `lib/sendf.c:1147-1156` | `H12` |
| **Tier-2 Subtotal** | **288** | **18 SHA-256-Locked Upstream Files (`artifacts/upstream_pin.json`)** | **`144 / 144` Parity (`r = 1.0`)** |

## 4. Safe Host Surface Breakdown (`4,522` LOC across `11` Files)

| File | Language | Code LOC | Verification Role |
| :--- | :---: | :---: | :--- |
| [`harness/c11_public_eval.c`](../harness/c11_public_eval.c) | C11 | **467** | Live ASan+UBSan evaluator & witnesses for `H01`, `H03`, `H05`, `H08` |
| [`harness/c11_loopback_eval.c`](../harness/c11_loopback_eval.c) | C11 | **416** | 100% pure `<curl/curl.h>` loopback evaluator & witnesses for `H02`, `H04`, `H06`, `H12` |
| [`harness/c11_whitebox_eval.c`](../harness/c11_whitebox_eval.c) | C11 | **495** | Direct `libcurl.a` + OpenSSL `3.0.13` unit harness (`H07`, `H09`, `H10`) & sole `url.c` TU include (`H11`) |
| [`harness/c11_parity_runner.py`](../harness/c11_parity_runner.py) | Python | **729** | Hybrid WSL2/Linux GCC `13.3.0` ASan+UBSan build, parity scoring, and zero-day auto-embargo latch |
| [`harness/loopback_servers.py`](../harness/loopback_servers.py) | Python | **350** | Ephemeral `127.0.0.1:0` / `127.0.0.2:0` HTTP, Proxy, Digest, and IMAP loopback protocol servers |
| [`scripts/build_comparator.py`](../scripts/build_comparator.py) | Python | **89** | Deterministic Palomar `comparator.json` & `comparator/curl.json` generator |
| [`scripts/cve_reintro_runner.py`](../scripts/cve_reintro_runner.py) | Python | **212** | Isolated `TemporaryDirectory()` `12/12` CVE-reintroduction runner (`live_repo_unchanged` check) |
| [`scripts/emit_exports.py`](../scripts/emit_exports.py) | Python | **310** | Emits `hf_bug_injection_export.json` (`12` rows) and disjoint `codecert_bench_seeds.json` (`4` seeds) |
| [`scripts/trust_audit.py`](../scripts/trust_audit.py) | Python | **416** | Anti-Goodhart Dual-TCB scanner, literal-aware Lean/C11 lexers, and `6/6` hard-negative self-test |
| [`scripts/verify_all.py`](../scripts/verify_all.py) | Python | **652** | Deterministic single-entry `--strict` verifier (`artifacts/verify_all_report.json`) |
| [`tests/test_curl_codecert.py`](../tests/test_curl_codecert.py) | Python | **386** | Fail-closed `pytest` suite locking pins, Lean axioms, parity, CVE-reintro, Dual-TCB, and metadata |

## 5. Explicit White-Box Instrumentation Boundary (`7 + 4 + 1 = 12` CVEs)

All C11 harnesses link directly against ASan+UBSan-compiled `lib/.libs/libcurl.a` built from
unmodified `third_party/curl-8.24.0/` (`0` edits to upstream source, `0` hardcoded C test tables,
`0` harness pre-checks). To keep the boundary between public API driving and internal symbol
invocation completely auditable, every CVE is classified below:

| Boundary Tier | Count | CVEs | Harness File | Exact Mechanism & Upstream Interface |
| :--- | :---: | :--- | :--- | :--- |
| **Tier A — 100% Pure Public `<curl/curl.h>` API** | **7 / 12** | `H02`, `H03`, `H04`, `H05`, `H06`, `H08`, `H12` | `c11_loopback_eval.c` (`H02`, `H04`, `H06`, `H12`), `c11_public_eval.c` (`H03`, `H05`, `H08`) | Strictly public `curl_easy_*` and `curl_mime_*` APIs driven over real ephemeral loopback HTTP/Proxy/Digest/IMAP servers (`H02`, `H04`, `H05`, `H06`, `H12`), bounded-stack `pthread` inside `fork()` (`H03`), and public `CURLOPT_HSTSREADFUNCTION`/`CURLOPT_HSTSWRITEFUNCTION` callbacks (`H08`). Zero internal headers in `c11_loopback_eval.c`. |
| **Tier B — Directly Linked `libcurl.a` Internal Symbols (No `.c` `#include`)** | **4 / 12** | `H01`, `H07`, `H09`, `H10` | `c11_public_eval.c` (`H01`), `c11_whitebox_eval.c` (`H07`, `H09`, `H10`) | Links real compiled `libcurl.a` object code with zero `.c` inclusion: `H01` invokes `Curl_mime_frzn_headers` (same path as `lib/imap.c:872`) and inspects `mimepostp->userheaders` via `urldata.h`/`mime.h`; `H07` calls `Curl_cookie_init`/`Curl_cookie_add`/`Curl_cookie_cleanup`; `H09` calls `Curl_ssl_peer_key_make`; `H10` drives `Curl_ossl_check_peer_cert` with a live OpenSSL `3.0.13` RSA-2048 `BIO_new_bio_pair` TLS handshake and SPKI SHA-256 pin. |
| **Tier C — Sole `#include "url.c"` Translation Unit Inclusion** | **1 / 12** | `H11` | `c11_whitebox_eval.c` (`H11`) | Includes unmodified `"url.c"` solely to invoke file-`static` `url_match_ssl_use` (`lib/url.c:749-772`) with zero modifications to `third_party/curl-8.24.0/`. |

## 6. Residual TCB Assumptions & Explicit Non-Claims

1. **Lean `4.37.0` Kernel & Palomar Replay:** All `109` project public theorems (`103 []`, `6 [propext]`)
   and `102` vendored canon theorems compile with `0` Mathlib, `0 sorryAx`, `0 native_decide`,
   `0 Classical.choice`, and `0 Quot.sound`; all `36` headline pins in `lean/Challenge.lean`
   replay across `5/5` independent kernels (`con-leche`, `con-ron`, `lean-kernel-challenge`,
   `leanchecker-paranoid`, `nanoda_bin`).
2. **Compiler, Sanitizer & Library Runtime TCB:** We trust GCC `13.3.0`, OpenSSL `3.0.13`, `zlib 1.3`,
   and the x86_64 LP64 Linux libc/pthread runtime (`artifacts/lp64_abi_probe.json`); machine-code
   compilation is not formally verified.
3. **Out-of-Scope Backends & Side Channels:** External protocol/TLS backends excluded in
   `artifacts/upstream_pin.json` (`libnghttp2`, `libgsasl`, `libpsl`, wolfSSL, GnuTLS, Schannel,
   SecTrust, GSSAPI, LDAP, SSH), microarchitectural timing side channels, and multi-threaded
   `libcurl` share-handle concurrency are outside the verified scope.
