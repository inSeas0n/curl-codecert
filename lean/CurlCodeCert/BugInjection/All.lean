/-
  CurlCodeCert.BugInjection.All — Aggregate Re-Export & 12/12 Historical CVE Disproof Bundle
  Pure-Init Lean 4.37.0 (axioms strictly <= {propext}).
-/
import CurlCodeCert.BugInjection.Historical.H01.Witness
import CurlCodeCert.BugInjection.Historical.H01.NonVacuity
import CurlCodeCert.BugInjection.Historical.H01.Disproof
import CurlCodeCert.BugInjection.Historical.H02.Witness
import CurlCodeCert.BugInjection.Historical.H02.NonVacuity
import CurlCodeCert.BugInjection.Historical.H02.Disproof
import CurlCodeCert.BugInjection.Historical.H03.Witness
import CurlCodeCert.BugInjection.Historical.H03.NonVacuity
import CurlCodeCert.BugInjection.Historical.H03.Disproof
import CurlCodeCert.BugInjection.Historical.H04.Witness
import CurlCodeCert.BugInjection.Historical.H04.NonVacuity
import CurlCodeCert.BugInjection.Historical.H04.Disproof
import CurlCodeCert.BugInjection.Historical.H05.Witness
import CurlCodeCert.BugInjection.Historical.H05.NonVacuity
import CurlCodeCert.BugInjection.Historical.H05.Disproof
import CurlCodeCert.BugInjection.Historical.H06.Witness
import CurlCodeCert.BugInjection.Historical.H06.NonVacuity
import CurlCodeCert.BugInjection.Historical.H06.Disproof
import CurlCodeCert.BugInjection.Historical.H07.Witness
import CurlCodeCert.BugInjection.Historical.H07.NonVacuity
import CurlCodeCert.BugInjection.Historical.H07.Disproof
import CurlCodeCert.BugInjection.Historical.H08.Witness
import CurlCodeCert.BugInjection.Historical.H08.NonVacuity
import CurlCodeCert.BugInjection.Historical.H08.Disproof
import CurlCodeCert.BugInjection.Historical.H09.Witness
import CurlCodeCert.BugInjection.Historical.H09.NonVacuity
import CurlCodeCert.BugInjection.Historical.H09.Disproof
import CurlCodeCert.BugInjection.Historical.H10.Witness
import CurlCodeCert.BugInjection.Historical.H10.NonVacuity
import CurlCodeCert.BugInjection.Historical.H10.Disproof
import CurlCodeCert.BugInjection.Historical.H11.Witness
import CurlCodeCert.BugInjection.Historical.H11.NonVacuity
import CurlCodeCert.BugInjection.Historical.H11.Disproof
import CurlCodeCert.BugInjection.Historical.H12.Witness
import CurlCodeCert.BugInjection.Historical.H12.NonVacuity
import CurlCodeCert.BugInjection.Historical.H12.Disproof

namespace CurlCodeCert.BugInjection

open CurlCodeCert.Spec
open CurlCodeCert.BugInjection.Historical.H01
open CurlCodeCert.BugInjection.Historical.H02
open CurlCodeCert.BugInjection.Historical.H03
open CurlCodeCert.BugInjection.Historical.H04
open CurlCodeCert.BugInjection.Historical.H05
open CurlCodeCert.BugInjection.Historical.H06
open CurlCodeCert.BugInjection.Historical.H07
open CurlCodeCert.BugInjection.Historical.H08
open CurlCodeCert.BugInjection.Historical.H09
open CurlCodeCert.BugInjection.Historical.H10
open CurlCodeCert.BugInjection.Historical.H11
open CurlCodeCert.BugInjection.Historical.H12

/-- Non-vacuity certificate: every one of the 12 historical CVE buggy models is strictly
    disproved against its corresponding Tier-1 specification predicate. -/
theorem allTwelveHistoricalBugsDisproved :
    ¬ MimeHeaderLifetimeSafe evalH01Buggy ∧
    ¬ RewindResetSafe evalH02Buggy ∧
    ¬ IterativeMimeFreeBounded evalH03Buggy ∧
    ¬ BearerCrossOriginBlocked evalH04Buggy ∧
    ¬ ProxyCredClearedOnReset evalH05Buggy ∧
    ¬ DigestStateFlushedOnOriginChange evalH06Buggy ∧
    ¬ CookieBytesSanitized evalH07Buggy ∧
    ¬ HstsExactMatchPreserved evalH08Buggy ∧
    ¬ TlsCacheKeyIncludesScheme evalH09Buggy ∧
    ¬ PinnedKeyRequiresPeerCert evalH10Buggy ∧
    ¬ ConnReuseEnforcesRequireTls evalH11Buggy ∧
    ¬ ImapCrlfKnownLengthRequired evalH12Buggy :=
  ⟨h01_buggy_disproof,
   h02_buggy_disproof,
   h03_buggy_disproof,
   h04_buggy_disproof,
   h05_buggy_disproof,
   h06_buggy_disproof,
   h07_buggy_disproof,
   h08_buggy_disproof,
   h09_buggy_disproof,
   h10_buggy_disproof,
   h11_buggy_disproof,
   h12_buggy_disproof⟩

end CurlCodeCert.BugInjection
