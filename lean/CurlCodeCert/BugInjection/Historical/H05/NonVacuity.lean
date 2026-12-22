/-
  CurlCodeCert.BugInjection.Historical.H05.NonVacuity
  Proves patched `evalH05` satisfies Tier-1 `ProxyCredClearedOnReset` and clears stale password.
-/
import CurlCodeCert.Spec.SecuritySpec
import CurlCodeCert.Proofs.Auth
import CurlCodeCert.BugInjection.Historical.H05.Witness

namespace CurlCodeCert.BugInjection.Historical.H05

open CurlCodeCert.Spec
open CurlCodeCert.Spec.Auth
open CurlCodeCert.Proofs.Auth

theorem h05_patched_satisfies_spec : ProxyCredClearedOnReset evalH05 :=
  evalH05_satisfies_spec

theorem h05_witness_safe :
    evalH05 h05WitnessInitHasPass h05WitnessSecondSetsPass
      h05WitnessSecondIsNull h05WitnessDoSecondSet = false := rfl

end CurlCodeCert.BugInjection.Historical.H05
