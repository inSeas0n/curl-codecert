/-
  Neg04 — Negative Control for H04 (`CVE-2026-3783`)
  False claim: historical buggy `evalH04Buggy` blocks cross-origin 302 Bearer leak.
  Must fail Lean kernel typechecking with a genuine refutation error (`rc != 0`).
-/
import CurlCodeCert

open CurlCodeCert.BugInjection.Historical.H04

theorem neg04_false_claim :
    evalH04Buggy h04WitnessSameHostRedirect h04WitnessUnrestrictedAuth
      h04WitnessHasBearerToken h04WitnessStatusCode = false := rfl
