/-
  CurlCodeCert.BugInjection.Historical.H05.Disproof
  Disproves Tier-1 `ProxyCredClearedOnReset` for the historical CVE-2026-9079 buggy model.
-/
import CurlCodeCert.Spec.SecuritySpec
import CurlCodeCert.BugInjection.Historical.H05.Witness

namespace CurlCodeCert.BugInjection.Historical.H05

open CurlCodeCert.Spec

theorem h05_buggy_violates_witness :
    evalH05Buggy h05WitnessInitHasPass h05WitnessSecondSetsPass
      h05WitnessSecondIsNull h05WitnessDoSecondSet = true := rfl

theorem h05_buggy_disproof : ¬ ProxyCredClearedOnReset evalH05Buggy := by
  intro hspec
  have hfalse :=
    (hspec h05WitnessInitHasPass h05WitnessSecondSetsPass
      h05WitnessSecondIsNull h05WitnessDoSecondSet).1 rfl (Or.inr rfl)
  exact Bool.noConfusion (Eq.trans h05_buggy_violates_witness.symm hfalse)

end CurlCodeCert.BugInjection.Historical.H05
