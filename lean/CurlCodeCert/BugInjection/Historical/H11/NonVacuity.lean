/-
  CurlCodeCert.BugInjection.Historical.H11.NonVacuity
  Proves patched `evalH11` satisfies Tier-1 `ConnReuseEnforcesRequireTls` and blocks cleartext reuse.
-/
import CurlCodeCert.Spec.SecuritySpec
import CurlCodeCert.Proofs.Tls
import CurlCodeCert.BugInjection.Historical.H11.Witness

namespace CurlCodeCert.BugInjection.Historical.H11

open CurlCodeCert.Spec
open CurlCodeCert.Spec.Tls
open CurlCodeCert.Proofs.Tls

theorem h11_patched_satisfies_spec : ConnReuseEnforcesRequireTls evalH11 :=
  evalH11_satisfies_spec

theorem h11_witness_safe :
    evalH11 h11WitnessNeedleProtoSsl h11WitnessConnIsSsl h11WitnessSslReuseAllowed
      h11WitnessSameFamily h11WitnessSslCfgMatch h11WitnessUseSsl = false := rfl

end CurlCodeCert.BugInjection.Historical.H11
