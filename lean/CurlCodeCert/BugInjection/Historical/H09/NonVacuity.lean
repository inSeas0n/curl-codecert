/-
  CurlCodeCert.BugInjection.Historical.H09.NonVacuity
  Proves patched `evalH09` satisfies Tier-1 `TlsCacheKeyIncludesScheme` and separates schemes.
-/
import CurlCodeCert.Spec.SecuritySpec
import CurlCodeCert.Proofs.Tls
import CurlCodeCert.BugInjection.Historical.H09.Witness

namespace CurlCodeCert.BugInjection.Historical.H09

open CurlCodeCert.Spec
open CurlCodeCert.Spec.Tls
open CurlCodeCert.Proofs.Tls

theorem h09_patched_satisfies_spec : TlsCacheKeyIncludesScheme evalH09 :=
  evalH09_satisfies_spec

theorem h09_witness_safe :
    evalH09 h09WitnessSchemeA h09WitnessSchemeB
      h09WitnessHostA h09WitnessHostB h09WitnessPortA h09WitnessPortB = false := rfl

end CurlCodeCert.BugInjection.Historical.H09
