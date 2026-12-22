/-
  Neg10 — Negative Control for H10 (`CVE-2026-80230`)
  False claim: historical buggy `evalH10Buggy` rejects missing peer cert when pinned key is active.
  Must fail Lean kernel typechecking with a genuine refutation error (`rc != 0`).
-/
import CurlCodeCert

open CurlCodeCert.BugInjection.Historical.H10

theorem neg10_false_claim :
    evalH10Buggy h10WitnessHasPeerCert h10WitnessVerifypeer h10WitnessVerifyhost
      h10WitnessHasPinnedKey h10WitnessCertMatchesHost h10WitnessCertMatchesPin = false := rfl
