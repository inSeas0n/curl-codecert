/-
  CurlCodeCert.BugInjection.Historical.H08.NonVacuity
  Proves patched `evalH08` satisfies Tier-1 `HstsExactMatchPreserved` and preserves child entry.
-/
import CurlCodeCert.Spec.SecuritySpec
import CurlCodeCert.Proofs.CookieHsts
import CurlCodeCert.BugInjection.Historical.H08.Witness

namespace CurlCodeCert.BugInjection.Historical.H08

open CurlCodeCert.Spec
open CurlCodeCert.Spec.CookieHsts
open CurlCodeCert.Proofs.CookieHsts

theorem h08_patched_satisfies_spec : HstsExactMatchPreserved evalH08 :=
  evalH08_satisfies_spec

theorem h08_witness_safe :
    evalH08 h08WitnessParentSubdomains h08WitnessParentExpire h08WitnessChildExpire
      h08WitnessNowTs h08WitnessChildIsSubdomain h08WitnessChildHostNonEmpty = true := rfl

end CurlCodeCert.BugInjection.Historical.H08
