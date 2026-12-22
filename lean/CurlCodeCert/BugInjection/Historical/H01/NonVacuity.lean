/-
  CurlCodeCert.BugInjection.Historical.H01.NonVacuity
  Proves patched `evalH01` satisfies Tier-1 `MimeHeaderLifetimeSafe` and clears stale
  headers on the concrete CVE-2026-125700 witness.
-/
import CurlCodeCert.Spec.SecuritySpec
import CurlCodeCert.Proofs.Memory
import CurlCodeCert.BugInjection.Historical.H01.Witness

namespace CurlCodeCert.BugInjection.Historical.H01

open CurlCodeCert.Spec
open CurlCodeCert.Spec.Memory
open CurlCodeCert.Proofs.Memory

theorem h01_patched_satisfies_spec : MimeHeaderLifetimeSafe evalH01 :=
  evalH01_satisfies_spec

theorem h01_witness_safe :
    evalH01 h01WitnessHasMimepost h01WitnessInitialHdrCount
      h01WitnessReplaceHttpHeader h01WitnessReplaceWithNull h01WitnessDupHandle = false := rfl

end CurlCodeCert.BugInjection.Historical.H01
