/-
  Neg01 — Negative Control for H01 (`CVE-2026-125700`)
  False claim: historical buggy `evalH01Buggy` satisfies Tier-1 `MimeHeaderLifetimeSafe`.
  Must fail Lean kernel typechecking with a genuine refutation error (`rc != 0`).
-/
import CurlCodeCert

open CurlCodeCert.Spec
open CurlCodeCert.BugInjection.Historical.H01

theorem neg01_false_claim : MimeHeaderLifetimeSafe evalH01Buggy := by
  intro hasMimepost initialHdrCount replaceHttpHeader replaceWithNull dupHandle
  constructor
  · intro _
    rfl
  · intro _ _ _
    rfl
