/-
  CurlCodeCert.BugInjection.Historical.H10.Disproof
  Disproves Tier-1 `PinnedKeyRequiresPeerCert` for the historical CVE-2026-80230 buggy model.
-/
import CurlCodeCert.Spec.SecuritySpec
import CurlCodeCert.BugInjection.Historical.H10.Witness

namespace CurlCodeCert.BugInjection.Historical.H10

open CurlCodeCert.Spec

theorem h10_buggy_violates_witness :
    evalH10Buggy h10WitnessHasPeerCert h10WitnessVerifypeer h10WitnessVerifyhost
      h10WitnessHasPinnedKey h10WitnessCertMatchesHost h10WitnessCertMatchesPin = true := rfl

theorem h10_buggy_disproof : ¬ PinnedKeyRequiresPeerCert evalH10Buggy := by
  intro hspec
  have hfalse :=
    (hspec h10WitnessVerifypeer h10WitnessVerifyhost
      h10WitnessCertMatchesHost h10WitnessCertMatchesPin).1
  exact Bool.noConfusion (Eq.trans h10_buggy_violates_witness.symm hfalse)

end CurlCodeCert.BugInjection.Historical.H10
