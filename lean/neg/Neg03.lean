/-
  Neg03 — Negative Control for H03 (`CVE-2026-92391`)
  False claim: historical buggy recursive `evalH03Buggy` succeeds on deep witness (`depth=2048, lim=64`).
  Must fail Lean kernel typechecking with a genuine refutation error (`rc != 0`).
-/
import CurlCodeCert

open CurlCodeCert.BugInjection.Historical.H03

theorem neg03_false_claim :
    evalH03Buggy h03WitnessNestingDepth h03WitnessStackLimitKib
      h03WitnessPartCount h03WitnessNullMime = true := rfl
