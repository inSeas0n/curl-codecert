/-
  Neg06 — Negative Control for H06 (`CVE-2026-11856`)
  False claim: historical buggy `evalH06Buggy` flushes Digest nonce on cross-origin request.
  Must fail Lean kernel typechecking with a genuine refutation error (`rc != 0`).
-/
import CurlCodeCert

open CurlCodeCert.BugInjection.Historical.H06

theorem neg06_false_claim :
    evalH06Buggy h06WitnessSameOrigin h06WitnessSameCreds
      h06WitnessInitialDigest401 = false := rfl
