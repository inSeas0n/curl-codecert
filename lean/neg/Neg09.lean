/-
  Neg09 — Negative Control for H09 (`CVE-2026-111950`)
  False claim: historical buggy `evalH09Buggy` separates `https://example.com:443` from `ftps://example.com:443`.
  Must fail Lean kernel typechecking with a genuine refutation error (`rc != 0`).
-/
import CurlCodeCert

open CurlCodeCert.BugInjection.Historical.H09

theorem neg09_false_claim :
    evalH09Buggy h09WitnessSchemeA h09WitnessSchemeB
      h09WitnessHostA h09WitnessHostB h09WitnessPortA h09WitnessPortB = false := rfl
