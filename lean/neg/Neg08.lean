/-
  Neg08 — Negative Control for H08 (`CVE-2026-87862`)
  False claim: historical buggy `evalH08Buggy` preserves distinct subdomain under wildcard parent.
  Must fail Lean kernel typechecking with a genuine refutation error (`rc != 0`).
-/
import CurlCodeCert

open CurlCodeCert.BugInjection.Historical.H08

theorem neg08_false_claim :
    evalH08Buggy h08WitnessParentSubdomains h08WitnessParentExpire h08WitnessChildExpire
      h08WitnessNowTs h08WitnessChildIsSubdomain h08WitnessChildHostNonEmpty = true := rfl
