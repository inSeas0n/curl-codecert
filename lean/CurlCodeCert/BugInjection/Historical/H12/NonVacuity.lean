/-
  CurlCodeCert.BugInjection.Historical.H12.NonVacuity
  Proves patched `evalH12` satisfies Tier-1 `ImapCrlfKnownLengthRequired` and rejects CRLF APPEND.
-/
import CurlCodeCert.Spec.SecuritySpec
import CurlCodeCert.Proofs.Imap
import CurlCodeCert.BugInjection.Historical.H12.Witness

namespace CurlCodeCert.BugInjection.Historical.H12

open CurlCodeCert.Spec
open CurlCodeCert.Spec.Imap
open CurlCodeCert.Proofs.Imap

theorem h12_patched_satisfies_spec : ImapCrlfKnownLengthRequired evalH12 :=
  evalH12_satisfies_spec

theorem h12_witness_safe :
    evalH12 h12WitnessEnableCrlf h12WitnessHasMailbox
      h12WitnessInfilesizeKnown h12WitnessInfilesize = false := rfl

end CurlCodeCert.BugInjection.Historical.H12
