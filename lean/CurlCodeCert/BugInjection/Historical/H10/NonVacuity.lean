/-
  CurlCodeCert.BugInjection.Historical.H10.NonVacuity
  Proves patched `evalH10` satisfies Tier-1 `PinnedKeyRequiresPeerCert` and rejects missing cert.
-/
import CurlCodeCert.Spec.SecuritySpec
import CurlCodeCert.Proofs.Tls
import CurlCodeCert.BugInjection.Historical.H10.Witness

namespace CurlCodeCert.BugInjection.Historical.H10

open CurlCodeCert.Spec
open CurlCodeCert.Spec.Tls
open CurlCodeCert.Proofs.Tls

theorem h10_patched_satisfies_spec : PinnedKeyRequiresPeerCert evalH10 :=
  evalH10_satisfies_spec

theorem h10_witness_safe :
    evalH10 h10WitnessHasPeerCert h10WitnessVerifypeer h10WitnessVerifyhost
      h10WitnessHasPinnedKey h10WitnessCertMatchesHost h10WitnessCertMatchesPin = false := rfl

end CurlCodeCert.BugInjection.Historical.H10
