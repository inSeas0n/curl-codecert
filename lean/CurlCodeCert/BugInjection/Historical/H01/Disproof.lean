/-
  CurlCodeCert.BugInjection.Historical.H01.Disproof
  Disproves Tier-1 `MimeHeaderLifetimeSafe` for the historical CVE-2026-125700 buggy model.
-/
import CurlCodeCert.Spec.SecuritySpec
import CurlCodeCert.BugInjection.Historical.H01.Witness

namespace CurlCodeCert.BugInjection.Historical.H01

open CurlCodeCert.Spec

theorem h01_buggy_violates_witness :
    evalH01Buggy h01WitnessHasMimepost h01WitnessInitialHdrCount
      h01WitnessReplaceHttpHeader h01WitnessReplaceWithNull h01WitnessDupHandle = true := rfl

theorem h01_buggy_disproof : ¬ MimeHeaderLifetimeSafe evalH01Buggy := by
  intro hspec
  have hfalse :=
    (hspec h01WitnessHasMimepost h01WitnessInitialHdrCount
      h01WitnessReplaceHttpHeader h01WitnessReplaceWithNull h01WitnessDupHandle).1 rfl
  exact Bool.noConfusion (Eq.trans h01_buggy_violates_witness.symm hfalse)

end CurlCodeCert.BugInjection.Historical.H01
