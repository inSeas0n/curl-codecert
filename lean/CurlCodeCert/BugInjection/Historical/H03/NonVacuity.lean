/-
  CurlCodeCert.BugInjection.Historical.H03.NonVacuity
  Proves patched `evalH03` satisfies Tier-1 `IterativeMimeFreeBounded` and succeeds on deep nesting.
-/
import CurlCodeCert.Spec.SecuritySpec
import CurlCodeCert.Proofs.Memory
import CurlCodeCert.BugInjection.Historical.H03.Witness

namespace CurlCodeCert.BugInjection.Historical.H03

open CurlCodeCert.Spec
open CurlCodeCert.Spec.Memory
open CurlCodeCert.Proofs.Memory

theorem h03_patched_satisfies_spec : IterativeMimeFreeBounded evalH03 :=
  evalH03_satisfies_spec

theorem h03_witness_safe :
    evalH03 h03WitnessNestingDepth h03WitnessStackLimitKib
      h03WitnessPartCount h03WitnessNullMime = true := rfl

end CurlCodeCert.BugInjection.Historical.H03
