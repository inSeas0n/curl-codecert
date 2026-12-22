/-
  CurlCodeCert.BugInjection.Historical.H08.Disproof
  Disproves Tier-1 `HstsExactMatchPreserved` for the historical CVE-2026-87862 buggy model.
-/
import CurlCodeCert.Spec.SecuritySpec
import CurlCodeCert.BugInjection.Historical.H08.Witness

namespace CurlCodeCert.BugInjection.Historical.H08

open CurlCodeCert.Spec

theorem h08_buggy_violates_witness :
    evalH08Buggy h08WitnessParentSubdomains h08WitnessParentExpire h08WitnessChildExpire
      h08WitnessNowTs h08WitnessChildIsSubdomain h08WitnessChildHostNonEmpty = false := rfl

theorem h08_buggy_disproof : ¬ HstsExactMatchPreserved evalH08Buggy := by
  intro hspec
  have htrue :=
    (hspec h08WitnessParentSubdomains h08WitnessParentExpire h08WitnessChildExpire
      h08WitnessNowTs h08WitnessChildIsSubdomain h08WitnessChildHostNonEmpty).1 rfl (by decide)
  exact Bool.noConfusion (Eq.trans h08_buggy_violates_witness.symm htrue)

end CurlCodeCert.BugInjection.Historical.H08
