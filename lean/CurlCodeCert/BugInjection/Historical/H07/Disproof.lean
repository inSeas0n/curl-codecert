/-
  CurlCodeCert.BugInjection.Historical.H07.Disproof
  Disproves Tier-1 `CookieBytesSanitized` for the historical CVE-2026-80255 buggy model.
-/
import CurlCodeCert.Spec.SecuritySpec
import CurlCodeCert.BugInjection.Historical.H07.Witness

namespace CurlCodeCert.BugInjection.Historical.H07

open CurlCodeCert.Spec

theorem h07_buggy_violates_witness :
    evalH07Buggy h07WitnessNameBytes h07WitnessValBytes
      h07WitnessHasSecureAttr h07WitnessSecureOrigin = true := rfl

theorem h07_buggy_disproof : ¬ CookieBytesSanitized evalH07Buggy := by
  intro hspec
  have hfalse :=
    hspec.2.1 [] [] 97 98 h07WitnessValBytes h07WitnessHasSecureAttr h07WitnessSecureOrigin
      (by decide) (by decide) (by decide) (by decide)
  exact Bool.noConfusion (Eq.trans h07_buggy_violates_witness.symm hfalse)

end CurlCodeCert.BugInjection.Historical.H07
