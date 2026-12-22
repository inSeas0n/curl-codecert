/-
  CurlCodeCert.BugInjection.Historical.H07.NonVacuity
  Proves patched `evalH07` satisfies Tier-1 `CookieBytesSanitized` and rejects embedded-tab witness.
-/
import CurlCodeCert.Spec.SecuritySpec
import CurlCodeCert.Proofs.CookieHsts
import CurlCodeCert.BugInjection.Historical.H07.Witness

namespace CurlCodeCert.BugInjection.Historical.H07

open CurlCodeCert.Spec
open CurlCodeCert.Spec.CookieHsts
open CurlCodeCert.Proofs.CookieHsts

theorem h07_patched_satisfies_spec : CookieBytesSanitized evalH07 :=
  evalH07_satisfies_spec

theorem h07_witness_safe :
    evalH07 h07WitnessNameBytes h07WitnessValBytes
      h07WitnessHasSecureAttr h07WitnessSecureOrigin = false := rfl

end CurlCodeCert.BugInjection.Historical.H07
