/-
  CurlCodeCert.BugInjection.Historical.H06.NonVacuity
  Proves patched `evalH06` satisfies Tier-1 `DigestStateFlushedOnOriginChange` and flushes nonce.
-/
import CurlCodeCert.Spec.SecuritySpec
import CurlCodeCert.Proofs.Auth
import CurlCodeCert.BugInjection.Historical.H06.Witness

namespace CurlCodeCert.BugInjection.Historical.H06

open CurlCodeCert.Spec
open CurlCodeCert.Spec.Auth
open CurlCodeCert.Proofs.Auth

theorem h06_patched_satisfies_spec : DigestStateFlushedOnOriginChange evalH06 :=
  evalH06_satisfies_spec

theorem h06_witness_safe :
    evalH06 h06WitnessSameOrigin h06WitnessSameCreds h06WitnessInitialDigest401 = false := rfl

end CurlCodeCert.BugInjection.Historical.H06
