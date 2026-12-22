/-
  CurlCodeCert.BugInjection.Historical.H04.Disproof
  Disproves Tier-1 `BearerCrossOriginBlocked` for the historical CVE-2026-3783 buggy model.
-/
import CurlCodeCert.Spec.SecuritySpec
import CurlCodeCert.BugInjection.Historical.H04.Witness

namespace CurlCodeCert.BugInjection.Historical.H04

open CurlCodeCert.Spec

theorem h04_buggy_violates_witness :
    evalH04Buggy h04WitnessSameHostRedirect h04WitnessUnrestrictedAuth
      h04WitnessHasBearerToken h04WitnessStatusCode = true := rfl

theorem h04_buggy_disproof : ¬ BearerCrossOriginBlocked evalH04Buggy := by
  intro hspec
  have hfalse :=
    (hspec h04WitnessSameHostRedirect h04WitnessUnrestrictedAuth
      h04WitnessHasBearerToken h04WitnessStatusCode).1 (by decide) rfl rfl
  exact Bool.noConfusion (Eq.trans h04_buggy_violates_witness.symm hfalse)

end CurlCodeCert.BugInjection.Historical.H04
