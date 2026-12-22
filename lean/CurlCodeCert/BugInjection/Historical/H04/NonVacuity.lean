/-
  CurlCodeCert.BugInjection.Historical.H04.NonVacuity
  Proves patched `evalH04` satisfies Tier-1 `BearerCrossOriginBlocked` and blocks cross-origin leak.
-/
import CurlCodeCert.Spec.SecuritySpec
import CurlCodeCert.Proofs.Auth
import CurlCodeCert.BugInjection.Historical.H04.Witness

namespace CurlCodeCert.BugInjection.Historical.H04

open CurlCodeCert.Spec
open CurlCodeCert.Spec.Auth
open CurlCodeCert.Proofs.Auth

theorem h04_patched_satisfies_spec : BearerCrossOriginBlocked evalH04 :=
  evalH04_satisfies_spec

theorem h04_witness_safe :
    evalH04 h04WitnessSameHostRedirect h04WitnessUnrestrictedAuth
      h04WitnessHasBearerToken h04WitnessStatusCode = false := rfl

end CurlCodeCert.BugInjection.Historical.H04
