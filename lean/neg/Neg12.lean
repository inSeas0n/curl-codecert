/-
  Neg12 — Negative Control for H12 (`CVE-2026-87864`)
  False claim: historical buggy `evalH12Buggy` rejects IMAP APPEND when `CURLOPT_CRLF = true`.
  Must fail Lean kernel typechecking with a genuine refutation error (`rc != 0`).
-/
import CurlCodeCert

open CurlCodeCert.BugInjection.Historical.H12

theorem neg12_false_claim :
    evalH12Buggy h12WitnessEnableCrlf h12WitnessHasMailbox
      h12WitnessInfilesizeKnown h12WitnessInfilesize = false := rfl
