/-
  CurlCodeCert.BugInjection.Historical.H03.Disproof
  Disproves Tier-1 `IterativeMimeFreeBounded` for the historical CVE-2026-92391 buggy model.
-/
import CurlCodeCert.Spec.SecuritySpec
import CurlCodeCert.BugInjection.Historical.H03.Witness

namespace CurlCodeCert.BugInjection.Historical.H03

open CurlCodeCert.Spec

theorem h03_buggy_violates_witness :
    evalH03Buggy h03WitnessNestingDepth h03WitnessStackLimitKib
      h03WitnessPartCount h03WitnessNullMime = false := rfl

theorem h03_buggy_disproof : ¬ IterativeMimeFreeBounded evalH03Buggy := by
  intro hspec
  have htrue :=
    (hspec h03WitnessNestingDepth h03WitnessStackLimitKib
      h03WitnessPartCount h03WitnessNullMime).1 rfl (by decide) (by decide)
  exact Bool.noConfusion (Eq.trans h03_buggy_violates_witness.symm htrue)

end CurlCodeCert.BugInjection.Historical.H03
