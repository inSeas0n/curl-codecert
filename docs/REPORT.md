# CurlCodeCert: Pure-Init Lean 4.37.0 & C11 ASan/UBSan Real-Code Formal Verification Suite for `curl/curl` (`curl-8_24_0`)

**Author:** Jordan D. Endres (Independent Researcher, Madison, WI · ORCID [`0009-0007-1081-324X`](https://orcid.org/0009-0007-1081-324X) · [`jordanendres.com`](https://jordanendres.com))  
**Date:** `2026-12-22` · **Version:** `1.0.0` · **Target:** `curl/curl` tag `curl-8_24_0` (commit `e84766b621302deca6061aa5687a24e73bfaabbe`, released `2026-12-09`, `curl` MIT/X-derivative `COPYING`)  
**Audit Status:** **`CLEAR_PUBLIC_PATCHED_UPSTREAM`** (`zero_day_embargo_triggered = false`; `144/144` live ASan+UBSan parity, `12/12` isolated TempDir CVE-reintroduction kills; see [`SECURITY.md`](../SECURITY.md))

---

## Abstract

We present **CurlCodeCert**, a Pure-`Init` Lean `4.37.0` [1] real-code formal verification,
`BugInjection/` non-vacuity disproof, and live C11 AddressSanitizer [2] + UndefinedBehaviorSanitizer
differential verification campaign targeting **`curl/curl`** pinned read-only at official release
tag **`curl-8_24_0`** (commit `e84766b621302deca6061aa5687a24e73bfaabbe`, `curl-8.24.0.tar.xz`
SHA-256 `fc2186817a3966cc99567da5d7284bcd5ed0538d654a634f666ebeeeebe4b174`, `18` SHA-256-locked
files in `artifacts/upstream_pin.json`). Spanning five security pillars—Memory & Resource Safety,
Authentication & Credential Isolation, Cookie & HSTS Integrity, TLS & Connection Reuse, and IMAP
Protocol Framing—the campaign formalizes twelve historical 2026 C11 advisories (`H01`–`H12`) atop
the verbatim vendored **`ConstellationCore v1.1.0`** canon (`ByteSec`, `Protocol`, and `CertComb`).

Across `54` positive Pure-`Init` Lean `4.37.0` modules under `lean/` (`53` project-owned + `1`
verbatim vendored `ConstellationCoreSingle.lean`, `117/117` Lake jobs, `0` Mathlib, `0 sorry`,
`0 native_decide`, `0 grind`), `lean/VerifyAxioms.lean` audits **109** project-owned public
theorems (**103** zero-axiom `[]`, **6** `[propext]`, `0` `Classical.choice`, `0` `Quot.sound`)
alongside **102** vendored canon theorems (**211** public theorems total). In `lean/Challenge.lean`,
**28** anonymous `example` restatements and **36** `#guard_msgs` axiom pins (`33 []`, `3 [propext]`)
replay cleanly across **5/5** independent Lean `4.37.0` kernels (`con-leche`, `con-ron`,
`lean-kernel-challenge`, `leanchecker-paranoid`, `nanoda_bin`), while **12/12** negative controls
(`lean/neg/Neg01..Neg12.lean`) are refuted by the kernel (`rc = 1`). Driving unmodified `curl-8_24_0`
compiled under WSL2 GCC `13.3.0` (`-std=c11 -O1 -g -fsanitize=address,undefined`) with OpenSSL
`3.0.13` and `zlib 1.3`, we obtain **144/144** bit-exact golden-vector parity (`agreement_rate = 1.0`,
`pearson_r = 1.0`, `72` accept / `72` reject, `0` sanitizer errors), **12/12 `PASS_BUG_CAUGHT`** in
isolated `TemporaryDirectory()` CVE-reintroduction runs (`live_repo_unchanged = true`), and an
Anti-Goodhart Dual-TCB Tier-1 boundary of **0.9558%** (`67 / 7,010` project-owned code LOC
`<= 5.00%`, strictly excluding `2,036` LOC of vendored canon; `9,046` full-repo LOC, full-repo
ratio `0.7407%`). During initial differential execution, zero-pre-check testing surfaced a genuine
specification boundary refinement on `H12-08` (`lib/sendf.c:1147-1156`, zero-length IMAP `APPEND`
under `CURLOPT_CRLF`), demonstrating the practical bug-finding value of executable formal-to-C11
parity checking.

---

## 1. Motivation & Protocol Scope

`libcurl` is a ubiquitous C11 multi-protocol network transfer library handling HTTP semantics [3],
Digest challenge-response authentication [4], cookie jar parsing [5], HTTP Strict Transport
Security (HSTS) enforcement [6], TLS session management and certificate verification [7], and IMAP
message submission [8]. Because `libcurl` manages long-lived reusable easy handles, connection
pools, TLS session caches, MIME trees, and byte-level wire parsers in manual-memory C11, subtle
state-reset omissions, parser edge cases, and cache-key collisions can cause use-after-free bugs,
stack exhaustion, cross-origin credential leaks, cookie smuggling, TLS verification bypasses, or
malformed protocol framing.

Dynamic memory checkers such as AddressSanitizer [2] detect use-after-free and out-of-bounds
accesses during execution, whereas interactive theorem provers such as Lean 4 [1] verify universal
state-machine and byte-level properties across all inputs. **CurlCodeCert** joins both techniques
on pinned `curl-8_24_0` (`e84766b`) without rewriting `libcurl`:

1. **Two-Tier Pure-`Init` Lean `4.37.0` Proof Tower:** Separates a `67`-LOC human-auditable Tier-1
   specification (`SecuritySpec.lean`) from `288` LOC of line-anchored Tier-2 executable models and
   `2,133` LOC of disjoint soundness proofs and `BugInjection/` non-vacuity disproofs.
2. **Executable Differential Parity (`144` Golden Vectors):** Evaluates every Tier-2 Lean model into
   `artifacts/golden_vectors.json` and runs all `144` vectors against live ASan+UBSan-instrumented
   `libcurl.a` across real loopback HTTP/Proxy/Digest/IMAP servers, live OpenSSL `3.0.13` TLS
   handshakes, and explicit unit harnesses.
3. **Isolated `TemporaryDirectory()` CVE-Reintroduction (`12/12`):** Reverts each historical 2026
   fix one surgical `.diff` at a time inside ephemeral directories, recompiles `libcurl.a` under
   ASan+UBSan, and confirms every reversion triggers a concrete non-zero failure with its canonical
   `WITNESS_*` token (`live_repo_unchanged = true`).

---

## 2. Complete `H01`–`H12` Coverage Matrix (`curl-8_24_0`)

| ID | Advisory | Pillar & Protocol Spec | Upstream C11 Guard Site (`curl-8_24_0`) | Harness Boundary | Tier-1 Predicate & Canonical `WITNESS_*` Token (`12/12` Caught) |
| :---: | :--- | :--- | :--- | :---: | :--- |
| `H01` | `CVE-2026-125700` | P1 Memory (MIME / HTTP [3]) | `lib/setopt.c:1368-1371`, `lib/easy.c` (`CURLOPT_HTTPHEADER` clears `mimepostp->userheaders`) | Linked `libcurl.a` | `MimeHeaderLifetimeSafe` · `WITNESS_H01_MIME_HTTPHEADER_UAF` |
| `H02` | `CVE-2026-111954` | P1 Memory (HTTP `307` [3]) | `lib/transfer.c:582-583` (`Curl_pretransfer` resets `rewind_read` & reader stack) | Pure public API | `RewindResetSafe` · `WITNESS_H02_PRETRANSFER_REWIND_STALE` |
| `H03` | `CVE-2026-92391` | P1 Memory (MIME tree) | `lib/mime.c:1116-1140` (iterative `O(1)`-stack `curl_mime_free`) | Pure public API | `IterativeMimeFreeBounded` · `WITNESS_H03_MIME_FREE_RECURSION` |
| `H04` | `CVE-2026-3783` | P2 Auth (HTTP redirects [3]) | `lib/http.c:685-692,798-804` (origin-scoped `CURLAUTH_BEARER` across redirects) | Pure public API | `BearerCrossOriginBlocked` · `WITNESS_H04_BEARER_CROSS_ORIGIN_LEAK` |
| `H05` | `CVE-2026-9079` | P2 Auth (HTTP proxy [3]) | `lib/setopt.c:1642-1643` (`CURLOPT_PROXYUSERPWD` clears prior user/password) | Pure public API | `ProxyCredClearedOnReset` · `WITNESS_H05_PROXYUSERPWD_STALE_PASS` |
| `H06` | `CVE-2026-11856` | P2 Auth (Digest [4]) | `lib/http_digest.c:38-63,145` (`digest_flush_stale` on origin/credential change) | Pure public API | `DigestStateFlushedOnOriginChange` · `WITNESS_H06_DIGEST_STALE_ORIGIN_REUSE` |
| `H07` | `CVE-2026-80255` | P3 Cookie (RFC 6265 [5]) | `lib/cookie.c:605-663` (rejects CTL octets and embedded `HTAB` in cookie pairs) | Linked `libcurl.a` | `CookieBytesSanitized` · `WITNESS_H07_COOKIE_TAB_CTL_ACCEPTED` |
| `H08` | `CVE-2026-87862` | P3 HSTS (RFC 6797 [6]) | `lib/hsts.c:496` (exact-match `hsts_check(..., FALSE)` preserves subdomain entries) | Pure public API | `HstsExactMatchPreserved` · `WITNESS_H08_HSTS_SUBDOMAIN_SHADOW` |
| `H09` | `CVE-2026-111950` | P4 TLS (RFC 8446 [7]) | `lib/vtls/vtls_scache.c:251-253` (`KEY-V3` scheme-qualified session cache key) | Linked `libcurl.a` | `TlsCacheKeyIncludesScheme` · `WITNESS_H09_SCACHE_KEY_SCHEME_COLLISION` |
| `H10` | `CVE-2026-80230` | P4 TLS (RFC 8446 [7]) | `lib/vtls/openssl.c:4818-4827` (`!conn_config->pinned_key` guard on missing peer cert) | Linked `libcurl.a` | `PinnedKeyRequiresPeerCert` · `WITNESS_H10_PINNED_KEY_NOCERT_BYPASS` |
| `H11` | `CVE-2026-4873` | P4 TLS (STARTTLS reuse [7]) | `lib/url.c:749-772,2220` (`url_match_ssl_use` enforces `m->require_tls`) | `#include "url.c"` | `ConnReuseEnforcesRequireTls` · `WITNESS_H11_STARTTLS_CLEARTEXT_REUSE` |
| `H12` | `CVE-2026-87864` | P5 IMAP (RFC 9051 [8]) | `lib/imap.c:849,891-901`, `lib/sendf.c:1147-1156` (`imap_perform_append` known length) | Pure public API | `ImapCrlfKnownLengthRequired` · `WITNESS_H12_IMAP_APPEND_CRLF_LEN` |

External-backend advisories (`CVE-2026-92392` in `libnghttp2`, `CVE-2026-8925` in `libgsasl`,
`CVE-2026-8924` in `libpsl`, and non-OpenSSL TLS/auth backends) are explicitly recorded as
out-of-scope exclusions in `artifacts/upstream_pin.json` to keep every theorem anchored directly
to core C11 `curl/curl` code.

---

## 3. Pure-`Init` Lean `4.37.0` Architecture & Exact Per-Module Axiom Audit

All `54` positive Lean modules under `lean/` (`53` project-owned + `1` verbatim vendored
`lean/Vendor/ConstellationCoreSingle.lean`, `117/117` Lake jobs) build under `leanprover/lean4:v4.37.0` [1]
with `moreLeanArgs = ["-DwarningAsError=true", "-Dwarn.sorry=true"]`, `0` Mathlib dependencies,
`0 sorry`, `0 native_decide`, and `0 grind`.

### 3.1 Consuming `ConstellationCore v1.1.0`

`lean/Vendor/ConstellationCoreSingle.lean` (`v1.1.0`, commit `fc174be30d1d9115a3c5b394aefad132afc44045`,
`121,482 B`, `2,466` raw lines / `2,036` stripped code LOC, SHA-256 `b0d56d27bb430b7f0c67a993888b2a38a86057e965a201764f13cbce04540623`)
is vendored verbatim and consumed across three pillars:

- **`ConstellationCore.Protocol` (`TransSys`, `Reachable`, `inv_holds_all_reachable`, `epoch_no_rollback`):**
  Establishes reachable invariant preservation and monotone generation epochs for MIME header
  lifetimes (`H01`), `Curl_pretransfer` rewind state (`H02`), `CURLOPT_PROXYUSERPWD` clearing
  (`H05`), Digest origin flushing (`H06`), and STARTTLS connection-pool reuse (`H11`).
- **`ConstellationCore.ByteSec` (`isHeaderCtl`, `noCtlHeader_sound`, `noCrLfInject_sound`, `headerSanitized_rejects_smuggling`, `sliceInBounds_sound`, `clTeExclusive`):**
  Proves iterative MIME stack budgets (`H03`), control-octet and embedded-tab rejection on cookies
  (`H07`, aligning with RFC 6265 [5] cookie-pair octet restrictions), and mutual exclusion between
  active CRLF line conversion and exact IMAP literal `{N}` framing (`H12`, RFC 9051 [8]).
- **`ConstellationCore.CertComb` (`checkAll_sound`):** Certifies batch depth/redirect/subdomain/TLS
  verdict tables (`H03`, `H04`, `H08`, `H11`) and the compositional verdict gate in
  `Proofs/Compositional.lean`.

### 3.2 Exact Per-Module Axiom Table (`lean/VerifyAxioms.lean`)

Every single project-owned public theorem is audited via `lake env lean -D warningAsError=true -D warn.sorry=true VerifyAxioms.lean`
and locked verbatim against this table in `tests/test_curl_codecert.py`:

| Module / Namespace | Public Theorems | Exact Axiom Footprint (`0 Classical.choice`, `0 Quot.sound`, `0 sorryAx`) |
| :--- | :---: | :--- |
| `CurlCodeCert.Proofs.Memory` | `14` | `14` `[]`, `0` `[propext]` |
| `CurlCodeCert.Proofs.Auth` | `12` | `12` `[]`, `0` `[propext]` |
| `CurlCodeCert.Proofs.CookieHsts` | `9` | `9` `[]`, `0` `[propext]` |
| `CurlCodeCert.Proofs.Tls` | `12` | `10` `[]`, `2` `[propext]` (`peerKeyV3Eq_iff`, `evalH09_satisfies_spec`) |
| `CurlCodeCert.Proofs.Imap` | `6` | `5` `[]`, `1` `[propext]` (`evalH12_implies_nonneg_length`) |
| `CurlCodeCert.Proofs.Compositional` | `7` | `5` `[]`, `2` `[propext]` (`pillar4_tls_sound`, `allTwelveCurlInvariants_sound`) |
| `CurlCodeCert.BugInjection.Historical.*` (`H01`–`H12`, 4 thms × 12) | `48` | `47` `[]`, `1` `[propext]` (`H09.h09_patched_satisfies_spec`) |
| `CurlCodeCert.BugInjection` (`All.lean`) | `1` | `1` `[]`, `0` `[propext]` (`allTwelveHistoricalBugsDisproved`) |
| **Project-Owned Public Total (`VerifyAxioms.lean`)** | **109** | **103** `[]` · **6** `[propext]` · **0** other (`+16` private helper lemmas) |
| Vendored `ConstellationCoreSingle.lean` (`v1.1.0`) | `102` | Pure-`Init` shared canon (`+26` private canon lemmas) |
| **Repository Public Theorem Total** | **211** | `0` Mathlib, `0 sorry`, `0 native_decide`, `0 grind` |
| Palomar `lean/Challenge.lean` (`comparator.json`) | `28` `example`s · `36` pins | `33` `[]`, `3` `[propext]`; **5/5** kernels `KERNEL_PARANOID` (`con-leche`, `con-ron`, `lean-kernel-challenge`, `leanchecker-paranoid`, `nanoda_bin`) |
| Negative Controls (`lean/neg/Neg01..Neg12.lean`) | **12 / 12** rejected (`rc = 1`) | Genuine kernel type/tactic refutations (`0` syntax/import errors) |

---

## 4. Live C11 ASan+UBSan Differential Parity & `H12-08` Spec Discovery

### 4.1 `144/144` Bit-Exact Parity Against Compiled `curl-8_24_0`

`lean/EmitGoldenVectors.lean` evaluates `evalH01`..`evalH12` directly inside Lean `4.37.0` and
emits `144` deterministic golden vectors (`12` CVEs × `12` cases = `6` accept + `6` reject per CVE,
`72` ones / `72` zeros) to `artifacts/golden_vectors.json` (SHA-256 `83238c3742c8614bcd18d1f29b13a52a3266880631f706090d84ad52020cc111`).
`harness/c11_parity_runner.py` compiles unmodified `curl-8_24_0` (`lib/.libs/libcurl.a`) and the
three C11 harnesses (`c11_public_eval.c`, `c11_loopback_eval.c`, `c11_whitebox_eval.c`) under WSL2
GCC `13.3.0` (`-std=c11 -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer -Werror=implicit-function-declaration`)
with OpenSSL `3.0.13` and `zlib 1.3`, measuring exact x86_64 LP64 ABI layout
(`sizeof(struct Curl_easy) = 2952`, `sizeof(curl_off_t) = 8`, `MAX_COOKIE_LINE = 5000`;
`artifacts/lp64_abi_probe.json`).

Across all `144` vectors (`artifacts/c11_parity_receipt.json`):
- **Agreement:** **`144 / 144`** (`agreement_rate = 1.0`, `pearson_r = 1.0`, `0` mismatches).
- **Runtime Sanitizers & Zero-Day Latch:** **`0`** ASan [2] errors, **`0`** UBSan errors,
  **`zero_day_embargo_triggered = false`**, verdict **`PASS_EXACT_PARITY`**.
- **Transparent White-Box Boundary:** `7/12` CVEs (`H02`, `H03`, `H04`, `H05`, `H06`, `H08`, `H12`)
  execute strictly through public `<curl/curl.h>` APIs (including real loopback HTTP/Proxy/Digest/IMAP
  servers and bounded-stack `pthread` inside `fork()`); `4/12` (`H01`, `H07`, `H09`, `H10`) link
  real `libcurl.a` symbols with zero `.c` `#include` (including live OpenSSL `3.0.13` RSA-2048
  `BIO_new_bio_pair` TLS handshakes with SPKI SHA-256 pinning for `H10`); and `1/12` (`H11`) uses a
  sole `#include "url.c"` to reach file-`static` `url_match_ssl_use` with zero edits to upstream
  (full details in [`docs/TRUSTED_BASE.md`](TRUSTED_BASE.md) §5).

### 4.2 Genuine Differential Spec Discovery on `H12-08` (`lib/sendf.c:1147-1156`)

Because our C11 harnesses contain **zero harness pre-checks**, the very first live parity run
against real `curl-8_24_0` scored **`143 / 144`**, flagging a single discrepancy on **`H12-08`**
(`enable_crlf = true`, `has_mailbox = true`, `infilesize_known = true`, `infilesize = 0`). Our
initial Tier-1/Tier-2 Lean model rejected every IMAP `APPEND` with `CURLOPT_CRLF = 1`, predicting
`CURLE_UPLOAD_FAILED` even for a zero-byte upload. Inspecting `lib/sendf.c:1147-1156` revealed why
live `curl-8_24_0` accepted `infilesize = 0`: `do_init_reader_stack` (`lib/sendf.c:1150`) only
installs the `cr-lineconv` content-reader filter when `clen != 0`. For an empty payload
(`clen == 0`), no LF-to-CRLF expansion can occur, so `Curl_creader_total_length(data)` remains
exact (`0`) and `APPEND INBOX {0}` is valid IMAP4rev2 [8] literal framing with zero size ambiguity.
Refining `SecuritySpec.lean` (`ImapCrlfKnownLengthRequired`) and `Spec/Imap.lean` (`creaderTotalLength`)
to guard `enableCrlf && 0 < infilesize` closed differential parity to **`144 / 144` (`r = 1.0`)**
while explicitly testing both sides of the boundary live in `artifacts/golden_vectors.json`
(`H12-02`: `infilesize = 0`, `enable_crlf = true` -> `1`; `H12-08`: `infilesize = 1`,
`enable_crlf = true` -> `0`).

### 4.3 Isolated `TemporaryDirectory()` `12/12` CVE-Reintroduction & Disjoint Harbor Seeds

`scripts/cve_reintro_runner.py` copies each target `.c` file from pinned `curl-8_24_0` into a
disposable `TemporaryDirectory()`, checks `patch_sha256`, applies `patches/H01..H12_*.diff`,
rebuilds the mutated `libcurl.a` + ASan+UBSan witness binary, and enforces fail-closed detection
(`FAIL_SILENT_PASS_MIRAGE` on `rc == 0`). All **`12 / 12`** cases pass with **`PASS_BUG_CAUGHT`**
(`silent_pass_mirages = 0`, `compile_errors = 0`, `live_repo_unchanged = true`;
`artifacts/rc_cve_reintro_receipt.json`).

In addition, `scripts/emit_exports.py` emits:
- **`artifacts/hf_bug_injection_export.json`:** `12` v1.3 historical C11 bug-injection rows
  (`H01`–`H12`, `embargo_status = "clear_public_patched_upstream"`).
- **`artifacts/codecert_bench_seeds.json`:** `4` strictly disjoint Harbor `1.3` (`no-network`)
  benchmark seeds (`0` CVE overlap with `H01`–`H12`, all `7` `target_symbols` live-grep verified in
  `curl-8_24_0`):
  - **`S1` (`R1`, `CVE-2026-11586`, `lib/ws.c`):** Single-pending WebSocket Auto-PONG control-frame bound (`ws_enc_add_cntrl`, `ws_auto_pong`).
  - **`S2` (`R2`, `CVE-2026-92387`, `lib/pingpong.c`):** `Curl_pp_readresp` `maxloops = 10` termination guard.
  - **`S3` (`R3`, `CVE-2026-9546`, `lib/transfer.c`):** `Curl_pretransfer` `NULL` referer reset (`Curl_bufref_free`).
  - **`S4` (`R4`, `CVE-2026-86409`, `lib/setopt.c`):** `CURLOPT_AWS_SIGV4` `NULL` reset clearing `CURLAUTH_AWS_SIGV4`.

---

## 5. Anti-Goodhart Dual-TCB Summary & Limitations

Post-freeze Dual-TCB auditing (`scripts/trust_audit.py --repo . --self-test --write artifacts/trust_boundary_report.json`,
`65` code files; full breakdown in [`docs/TRUSTED_BASE.md`](TRUSTED_BASE.md)) establishes:
- **Stratum 1 — Tier-1 Security Spec (`SecuritySpec.lean`):** **`67`** LOC (**`0.9558%`** of `7,010`
  project-owned LOC `<= 5.00%`; `0` Lean holes, `0` dangerous C calls).
- **Stratum 2 — Tier-2 Executable Models (`5` files):** **`288`** LOC (`4.1084%`; combined
  Tier-1 + Tier-2 manual audit surface = `355 / 7,010 = 5.0642%`).
- **Stratum 3 — Disjoint Lean Proofs (`47` files):** **`2,133`** LOC (`30.4280%`).
- **Stratum 4 — Safe Host Code (`3` C11 `1,378` LOC + `8` Python `3,144` LOC):** **`4,522`** LOC (`64.5078%`).
- **4-Strata Project-Owned Sum:** `67 + 288 + 2,133 + 4,522 = 7,010` LOC (`100.0000%`,
  `anti_goodhart_vendor_excluded = true`).
- **5-Strata Full-Repo Sum (+ Stratum 5 Vendored Canon `2,036` LOC):** **`9,046`** LOC (full-repo
  Tier-1 ratio `0.7407%`, informational only), plus `6/6` hard-negative self-test checks passing.

**Limitations & Threats to Validity:** (1) Lean proofs verify source-level models rather than
machine code produced by GCC `13.3.0`; compiler code generation, OpenSSL `3.0.13`, `zlib 1.3`, and
the Linux libc/pthread runtime remain in the execution TCB. (2) Differential testing (`144` vectors)
and isolated CVE-reintroduction (`12` guard reversions) provide strong empirical grounding of the
Tier-2 models against live `curl-8_24_0` but are not an automatic syntactic refinement proof from
full C11 semantics. (3) One invariant (`H11`, `url_match_ssl_use`) requires `#include "url.c"` to
reach a file-`static` C function without modifying `third_party/curl-8.24.0/`. (4) External library
backends (`libnghttp2`, `libgsasl`, `libpsl`, non-OpenSSL TLS backends), timing side channels, and
multi-threaded share-handle data races are explicitly outside scope.

---

## References

[1] L. de Moura and S. Ullrich, "The Lean 4 Theorem Prover and Programming Language," in *Automated Deduction – CADE 28*, Lecture Notes in Computer Science, vol. 12699, pp. 625–635, 2021. DOI: `https://doi.org/10.1007/978-3-030-79876-5_37`

[2] K. Serebryany, D. Bruening, A. Potapenko, and D. Vyukov, "AddressSanitizer: A Fast Address Sanity Checker," in *Proceedings of the 2012 USENIX Annual Technical Conference (USENIX ATC '12)*, pp. 309–318, 2012.

[3] R. Fielding, M. Nottingham, and J. Reschke, "HTTP Semantics," IETF RFC 9110 (STD 97), June 2022. DOI: `https://doi.org/10.17487/RFC9110`

[4] D. Ahrens and S. Bremer, "HTTP Digest Access Authentication," IETF RFC 7616 (R. Shekh-Yusef, Ed.), September 2015. DOI: `https://doi.org/10.17487/RFC7616`

[5] A. Barth, "HTTP State Management Mechanism," IETF RFC 6265, April 2011. DOI: `https://doi.org/10.17487/RFC6265`

[6] J. Hodges, C. Jackson, and A. Barth, "HTTP Strict Transport Security (HSTS)," IETF RFC 6797, November 2012. DOI: `https://doi.org/10.17487/RFC6797`

[7] E. Rescorla, "The Transport Layer Security (TLS) Protocol Version 1.3," IETF RFC 8446, August 2018. DOI: `https://doi.org/10.17487/RFC8446`

[8] A. Melnikov and B. Leiba, "Internet Message Access Protocol (IMAP) - Version 4rev2," IETF RFC 9051, August 2021. DOI: `https://doi.org/10.17487/RFC9051`

---

## Attribution & Non-Affiliation Disclaimer

Independent personal research by **Jordan D. Endres** (`Independent Researcher`, Madison, WI ·
ORCID `0009-0007-1081-324X` · [`jordanendres.com`](https://jordanendres.com)) with AI verification
assistance from **Gemini 4 Neon xHigh**; all Pure-`Init` Lean `4.37.0` proofs, `BugInjection/`
disproofs, `lean/neg/` kernel refutations, live C11 ASan+UBSan differential parity runs, isolated
`TemporaryDirectory()` CVE-reintroduction runs, and `5/5` independent kernel replays were
independently machine-verified. Not affiliated with, endorsed by, or sponsored by Daniel Stenberg,
the curl Project, Google LLC, Google DeepMind, Alphabet Inc., or Springer Nature / Nature Portfolio.
Preprints are self-published independent technical reports; any references to Gemini or Google
products denote third-party tools used or evaluated, and all trademarks belong to their respective
owners.
