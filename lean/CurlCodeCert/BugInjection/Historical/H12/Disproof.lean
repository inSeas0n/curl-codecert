/-
  CurlCodeCert.BugInjection.Historical.H12.Disproof
  Disproves Tier-1 `ImapCrlfKnownLengthRequired` for the historical CVE-2026-87864 buggy model.
-/
import CurlCodeCert.Spec.SecuritySpec
import CurlCodeCert.BugInjection.Historical.H12.Witness

namespace CurlCodeCert.BugInjection.Historical.H12

open CurlCodeCert.Spec

theorem h12_buggy_violates_witness :
    evalH12Buggy h12WitnessEnableCrlf h12WitnessHasMailbox
      h12WitnessInfilesizeKnown h12WitnessInfilesize = true := rfl

theorem h12_buggy_disproof : ¬ ImapCrlfKnownLengthRequired evalH12Buggy := by
  intro hspec
  have hfalse :=
    (hspec h12WitnessEnableCrlf h12WitnessHasMailbox
      h12WitnessInfilesizeKnown h12WitnessInfilesize).1 (Or.inl ⟨rfl, by decide⟩)
  rw [h12_buggy_violates_witness] at hfalse
  exact Bool.noConfusion hfalse

end CurlCodeCert.BugInjection.Historical.H12
