/-
  CurlCodeCert.BugInjection.Historical.H02.Disproof
  Disproves Tier-1 `RewindResetSafe` for the historical CVE-2026-111954 buggy model.
-/
import CurlCodeCert.Spec.SecuritySpec
import CurlCodeCert.BugInjection.Historical.H02.Witness

namespace CurlCodeCert.BugInjection.Historical.H02

open CurlCodeCert.Spec

theorem h02_buggy_violates_witness :
    evalH02Buggy h02WitnessPriorRedirectFail h02WitnessUploadBodyLen
      h02WitnessIsPut h02WitnessServerStatusOk = false := rfl

theorem h02_buggy_disproof : ¬ RewindResetSafe evalH02Buggy := by
  intro hspec
  have htrue :=
    hspec h02WitnessPriorRedirectFail h02WitnessUploadBodyLen
      h02WitnessIsPut h02WitnessServerStatusOk
  rw [h02_buggy_violates_witness] at htrue
  exact Bool.noConfusion htrue

end CurlCodeCert.BugInjection.Historical.H02
