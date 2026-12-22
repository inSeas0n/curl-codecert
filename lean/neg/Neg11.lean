/-
  Neg11 — Negative Control for H11 (`CVE-2026-4873`)
  False claim: historical buggy `evalH11Buggy` rejects cleartext connection reuse when `useSsl = 3`.
  Must fail Lean kernel typechecking with a genuine refutation error (`rc != 0`).
-/
import CurlCodeCert

open CurlCodeCert.BugInjection.Historical.H11

theorem neg11_false_claim :
    evalH11Buggy h11WitnessNeedleProtoSsl h11WitnessConnIsSsl h11WitnessSslReuseAllowed
      h11WitnessSameFamily h11WitnessSslCfgMatch h11WitnessUseSsl = false := rfl
