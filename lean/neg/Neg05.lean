/-
  Neg05 — Negative Control for H05 (`CVE-2026-9079`)
  False claim: historical buggy `evalH05Buggy` clears stale proxy password on username-only reset.
  Must fail Lean kernel typechecking with a genuine refutation error (`rc != 0`).
-/
import CurlCodeCert

open CurlCodeCert.BugInjection.Historical.H05

theorem neg05_false_claim :
    evalH05Buggy h05WitnessInitHasPass h05WitnessSecondSetsPass
      h05WitnessSecondIsNull h05WitnessDoSecondSet = false := rfl
