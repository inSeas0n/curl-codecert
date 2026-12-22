/-
  Neg07 — Negative Control for H07 (`CVE-2026-80255`)
  False claim: historical buggy `evalH07Buggy` rejects embedded HTAB cookie witness `"a\tb=1"`.
  Must fail Lean kernel typechecking with a genuine refutation error (`rc != 0`).
-/
import CurlCodeCert

open CurlCodeCert.BugInjection.Historical.H07

theorem neg07_false_claim :
    evalH07Buggy h07WitnessNameBytes h07WitnessValBytes
      h07WitnessHasSecureAttr h07WitnessSecureOrigin = false := rfl
