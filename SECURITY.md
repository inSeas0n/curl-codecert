# Security Policy & Coordinated Disclosure (`CurlCodeCert`)

## Scope of Verification

`CurlCodeCert` formally verifies **already-patched historical advisories** in the pinned upstream release **`curl/curl` tag `curl-8_24_0`** (commit `e84766b621302deca6061aa5687a24e73bfaabbe`, released `2026-12-09`) across `12` core C11 advisories (`H01`–`H12`) and `4` disjoint benchmark seeds (`S1`–`S4`).

- No zero-day exploits, weaponized payloads, or unpatched denial-of-service scripts are shipped in this repository.
- All historical bug-reintroduction patches under `patches/` revert already-patched historical CVEs exclusively inside ephemeral `TemporaryDirectory()` copies during local audit verification (`live_repo_unchanged == true`).

## Upstream `curl` Vulnerability Disclosure Policy

If any verification run or downstream user ever encounters a previously undisclosed security defect in `curl/curl`:

1. **Follow `curl/curl`'s official vulnerability disclosure process verbatim:**
   - Security & disclosure guide: <https://curl.se/dev/vuln-disclosure.html>
   - Official security advisories & vulnerability database: <https://curl.se/docs/security.html>
   - Upstream HackerOne security program (as linked from `curl`'s official policy): <https://hackerone.com/curl>
   - OpenSSF Best Practices record: <https://www.bestpractices.dev/projects/63>
2. **Respect `curl`'s anti-slop disclosure standard:** Submit only human-verified, reproducible root-cause reports with minimal reproduction steps and a concrete patch; never submit unverified automated scanner output or AI-generated speculation.
3. **Defensive Auto-Embargo Policy in `CurlCodeCert`:** If local parity verification against clean `curl-8_24_0` detects any unexpected sanitizer failure or invariant breach (`zero_day_embargo_triggered == true`), this project immediately halts public export (`hf_n == 0`, `remotes == 0`, zero `git push`) and retains only a benign minimal witness and remediation diff locally pending human review and coordinated upstream disclosure.

## Reporting Issues in `CurlCodeCert` Itself

For bugs, soundness issues, or TCB discrepancies in `CurlCodeCert`'s Lean 4 proofs, C11 harnesses, or audit scripts, contact **Jordan D. Endres** (`jdendres93@gmail.com`).

---

*Independent personal research by Jordan D. Endres (`Independent Researcher`, Madison, WI; ORCID `0009-0007-1081-324X`). Not affiliated with, endorsed by, or sponsored by Daniel Stenberg, the curl Project, Google LLC, Google DeepMind, Alphabet Inc., or Springer Nature / Nature Portfolio.*
