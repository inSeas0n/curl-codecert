<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/hero-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="assets/hero-light.svg">
    <img alt="CurlCodeCert v1.0.0: Pure-Init Lean 4.37.0 and C11 ASan/UBSan Real-Code Formal Verification Suite for curl/curl curl-8_24_0" src="assets/hero-light.svg" width="100%">
  </picture>
</p>

<!-- fleet:constellation:start -->
> **[@inSeas0n Research Constellation](https://github.com/inSeas0n)** · [Pillar III · Formal Verification & Silicon](https://jordanendres.com/systems) · Related: [`constellation-core`](https://doi.org/10.5281/zenodo.25484247) · [`valkey-codecert`](https://doi.org/10.5281/zenodo.25482274) · [Agent Index](llms.txt) · [Security Policy](SECURITY.md)
<!-- fleet:constellation:end -->

# CurlCodeCert: Pure-Init Lean 4.37.0 & C11 ASan/UBSan Real-Code Formal Verification Suite for `curl/curl` (`curl-8_24_0`)

[![Lean 4.37.0](https://img.shields.io/badge/Lean-4.37.0%20Pure--Init-1A73E8)](lean/lean-toolchain)
[![Palomar 5/5](https://img.shields.io/badge/Palomar-5%2F5%20Kernels-0D7A44)](comparator.json)
[![C11 Parity](https://img.shields.io/badge/C11%20ASan%2BUBSan-144%2F144%20(r%3D1.0)-7C3AED)](artifacts/c11_parity_receipt.json)
[![CVE Reintro](https://img.shields.io/badge/TempDir%20CVE--Reintro-12%2F12%20Caught-0D7A44)](artifacts/rc_cve_reintro_receipt.json)
[![Dual TCB](https://img.shields.io/badge/Tier--1%20Dual%20TCB-0.9558%25-C5221F)](docs/TRUSTED_BASE.md)
[![License](https://img.shields.io/badge/License-MIT%20%7C%20CC0%20%7C%20CC--BY--4.0-465366)](LICENSE)

Pure-`Init` Lean `4.37.0` (`0` Mathlib, `0 sorry`, `0 native_decide`, `0 Classical.choice`, `0 Quot.sound`)
real-code formal verification and non-vacuity disproof suite targeting **`curl/curl`** pinned read-only at
release tag **`curl-8_24_0`** (`e84766b621302deca6061aa5687a24e73bfaabbe`, `2026-12-09`, `curl` MIT/X-derivative
`COPYING`). Part of the `@inSeas0n` Research Constellation alongside [`valkey-codecert`](https://doi.org/10.5281/zenodo.25482274),
consuming verbatim vendored **`ConstellationCore v1.1.0`** (`ByteSec`, `Protocol`, `CertComb`) and bridging
Lean `4.37.0` models directly to live C11 `libcurl.a` compiled under WSL2 GCC `13.3.0` ASan+UBSan with OpenSSL `3.0.13`
and `zlib 1.3` (`zero_day_embargo_triggered = false`).

## Key Verified Results

| Gate | Measured Result | Artifact / Command |
|---|---|---|
| **Lean 4.37.0 Proof Tower (`lean/`)** | **117 / 117** Lake jobs (`54` positive modules: `53` project + `1` vendored `ConstellationCore v1.1.0`), **109** project public theorems (`103 []`, `6 [propext]`, `0` choice/`Quot.sound`/`sorryAx`) + **102** canon = **211** public total | `cd lean && lake build` · [`lean/VerifyAxioms.lean`](lean/VerifyAxioms.lean) |
| **Palomar `Challenge.lean` 5-Kernel Replay** | **5 / 5 kernels** (`con-leche`, `con-ron`, `lean-kernel-challenge`, `leanchecker-paranoid`, `nanoda_bin`), **28** anonymous `example`s, **36** `#guard_msgs` pins (`33 []`, `3 [propext]`) | [`comparator.json`](comparator.json) · [`lean/Challenge.lean`](lean/Challenge.lean) |
| **Live C11 ASan+UBSan Parity** | **144 / 144** Lean-emitted vectors (`12 × 12`, `72` accept / `72` reject, `agreement_rate = 1.0`, `pearson_r = 1.0`, `0` ASan/UBSan errors); caught real `H12-08` `lib/sendf.c:1150` `clen == 0` spec boundary | [`artifacts/c11_parity_receipt.json`](artifacts/c11_parity_receipt.json) · [`harness/c11_parity_runner.py`](harness/c11_parity_runner.py) |
| **`BugInjection/` & Isolated CVE-Reintro** | **12 / 12** constructive disproofs (`0 sorry`) + **12 / 12 `PASS_BUG_CAUGHT`** in isolated `TemporaryDirectory()` (`live_repo_unchanged = true`; `7` pure `<curl/curl.h>` API, `4` linked `libcurl.a`, `1` `#include "url.c"`) | [`artifacts/rc_cve_reintro_receipt.json`](artifacts/rc_cve_reintro_receipt.json) · [`patches/`](patches/) |
| **Anti-Goodhart Dual TCB (`65` Code Files)** | **Tier-1:** `67` LOC (**`0.9558%`** `<= 5.00%` of `7,010` project LOC) · **Tier-2:** `288` LOC (`5.0642%` combined) · **Proofs:** `2,133` LOC · **Safe Host:** `4,522` LOC · **Vendor (`2,036` LOC):** excluded (`9,046` full-repo, `0.7407%`) | [`docs/TRUSTED_BASE.md`](docs/TRUSTED_BASE.md) · [`artifacts/trust_boundary_report.json`](artifacts/trust_boundary_report.json) |
| **Negative Controls & Disjoint Exports** | **12 / 12** `lean/neg/Neg01..Neg12.lean` kernel refutations (`rc = 1`); **6 / 6** hard-negative `trust_audit` self-tests; **18** pinned upstream files; **12** v1.3 HF rows + **4** disjoint Harbor `1.3` seeds (`S1`–`S4`, `0` overlap) | [`scripts/verify_all.py`](scripts/verify_all.py) · [`docs/REPORT.md`](docs/REPORT.md) |

## `12 / 12` Certified Advisory Matrix (`curl-8_24_0`)

| ID | Advisory | Upstream C11 Target | Harness Boundary | Canonical `WITNESS_*` Token (`12/12` Caught) |
| :---: | :--- | :--- | :---: | :--- |
| `H01` | `CVE-2026-125700` | `lib/setopt.c:1368-1371`, `lib/easy.c` | Linked `libcurl.a` | `WITNESS_H01_MIME_HTTPHEADER_UAF` |
| `H02` | `CVE-2026-111954` | `lib/transfer.c:582-583` | Pure public API | `WITNESS_H02_PRETRANSFER_REWIND_STALE` |
| `H03` | `CVE-2026-92391` | `lib/mime.c:1116-1140` | Pure public API | `WITNESS_H03_MIME_FREE_RECURSION` |
| `H04` | `CVE-2026-3783` | `lib/http.c:685-692,798-804` | Pure public API | `WITNESS_H04_BEARER_CROSS_ORIGIN_LEAK` |
| `H05` | `CVE-2026-9079` | `lib/setopt.c:1642-1643` | Pure public API | `WITNESS_H05_PROXYUSERPWD_STALE_PASS` |
| `H06` | `CVE-2026-11856` | `lib/http_digest.c:38-63,145` | Pure public API | `WITNESS_H06_DIGEST_STALE_ORIGIN_REUSE` |
| `H07` | `CVE-2026-80255` | `lib/cookie.c:605-663` | Linked `libcurl.a` | `WITNESS_H07_COOKIE_TAB_CTL_ACCEPTED` |
| `H08` | `CVE-2026-87862` | `lib/hsts.c:496` | Pure public API | `WITNESS_H08_HSTS_SUBDOMAIN_SHADOW` |
| `H09` | `CVE-2026-111950` | `lib/vtls/vtls_scache.c:251-253` | Linked `libcurl.a` | `WITNESS_H09_SCACHE_KEY_SCHEME_COLLISION` |
| `H10` | `CVE-2026-80230` | `lib/vtls/openssl.c:4818-4827` | Linked `libcurl.a` | `WITNESS_H10_PINNED_KEY_NOCERT_BYPASS` |
| `H11` | `CVE-2026-4873` | `lib/url.c:749-772,2220` | `#include "url.c"` | `WITNESS_H11_STARTTLS_CLEARTEXT_REUSE` |
| `H12` | `CVE-2026-87864` | `lib/imap.c:891-901`, `lib/sendf.c:1147-1156` | Pure public API | `WITNESS_H12_IMAP_APPEND_CRLF_LEN` |

## Quick Local Verification (`0 B` GPU)

```powershell
# Run from the repository root (`curl-codecert/`)
$env:CUDA_VISIBLE_DEVICES = '-1'; $env:HIPPO_TELEMETRY = '0'; $env:CONNECTOME_DISABLE_LEDGER = '1'; $env:ELAN_NO_UPDATE = '1'; $env:PYTHONUTF8 = '1'
Push-Location lean; lake build; Pop-Location
python scripts/trust_audit.py --repo . --self-test --pretty
python scripts/verify_all.py --strict
pytest tests/ -v
```

## Attribution, Licensing & Non-Affiliation

- **Author:** Jordan D. Endres (`Independent Researcher`, Madison, WI · ORCID [`0009-0007-1081-324X`](https://orcid.org/0009-0007-1081-324X) · [`jordanendres.com`](https://jordanendres.com))
- **AI Verification Assistance:** Developed with AI verification assistance from **Gemini 4 Neon xHigh**; all Lean `4.37.0` proofs, disproofs, negative controls, C11 ASan+UBSan parity checks, isolated TempDir CVE-reintroduction runs, and `5/5` kernel replays were independently machine-verified.
- **Licenses:** Code: [`MIT`](LICENSE) · Data & receipts: [`CC0-1.0`](LICENSE-DATA-CC0) · Documentation: [`CC-BY-4.0`](LICENSE-DOCS-CC-BY-4.0). Upstream `curl/curl` remains under its `curl` MIT/X-derivative `COPYING` license.
- **Affiliation Disclaimer:** Independent personal research by Jordan D. Endres; not affiliated with, endorsed by, or sponsored by Daniel Stenberg, the curl Project, Google LLC, Google DeepMind, Alphabet Inc., or Springer Nature / Nature Portfolio.
