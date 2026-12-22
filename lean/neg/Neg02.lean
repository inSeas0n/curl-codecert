/-
  Neg02 — Negative Control for H02 (`CVE-2026-111954`)
  False claim: historical buggy `evalH02Buggy` satisfies Tier-1 `RewindResetSafe`.
  Must fail Lean kernel typechecking with a genuine refutation error (`rc != 0`).
-/
import CurlCodeCert

open CurlCodeCert.Spec
open CurlCodeCert.BugInjection.Historical.H02

theorem neg02_false_claim : RewindResetSafe evalH02Buggy := by
  intro priorRedirectFail uploadBodyLen isPut serverStatusOk
  rfl
