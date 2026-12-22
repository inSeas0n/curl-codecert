/-
  CurlCodeCert.BugInjection.Historical.H02.NonVacuity
  Proves patched `evalH02` satisfies Tier-1 `RewindResetSafe` and succeeds cleanly on witness.
-/
import CurlCodeCert.Spec.SecuritySpec
import CurlCodeCert.Proofs.Memory
import CurlCodeCert.BugInjection.Historical.H02.Witness

namespace CurlCodeCert.BugInjection.Historical.H02

open CurlCodeCert.Spec
open CurlCodeCert.Spec.Memory
open CurlCodeCert.Proofs.Memory

theorem h02_patched_satisfies_spec : RewindResetSafe evalH02 :=
  evalH02_satisfies_spec

theorem h02_witness_safe :
    evalH02 h02WitnessPriorRedirectFail h02WitnessUploadBodyLen
      h02WitnessIsPut h02WitnessServerStatusOk = true := rfl

end CurlCodeCert.BugInjection.Historical.H02
