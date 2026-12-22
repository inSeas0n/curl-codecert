/-
  Challenge — Palomar Mirror of Headline Pillar Theorems, Compositional Theorem & 12 CVE Disproofs
  Contains 28 anonymous `example` mirrors and `#guard_msgs (whitespace := lax) in #print axioms`
  axiom-ceiling pins confirming every theorem stays strictly <= {propext}
  (0 Classical.choice, 0 Quot.sound, 0 sorryAx, 0 native_decide).
-/
import CurlCodeCert

open ConstellationCore.Protocol
open CurlCodeCert.Spec
open CurlCodeCert.Spec.Memory
open CurlCodeCert.Spec.Auth
open CurlCodeCert.Spec.CookieHsts
open CurlCodeCert.Spec.Tls
open CurlCodeCert.Spec.Imap
open CurlCodeCert.Proofs.Memory
open CurlCodeCert.Proofs.Auth
open CurlCodeCert.Proofs.CookieHsts
open CurlCodeCert.Proofs.Tls
open CurlCodeCert.Proofs.Imap
open CurlCodeCert.Proofs.Compositional
open CurlCodeCert.BugInjection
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

/-! ### Part 1: 12 Patched CVE Headline Soundness Mirrors -/

example : MimeHeaderLifetimeSafe evalH01 := evalH01_satisfies_spec
example : RewindResetSafe evalH02 := evalH02_satisfies_spec
example : IterativeMimeFreeBounded evalH03 := evalH03_satisfies_spec
example : BearerCrossOriginBlocked evalH04 := evalH04_satisfies_spec
example : ProxyCredClearedOnReset evalH05 := evalH05_satisfies_spec
example : DigestStateFlushedOnOriginChange evalH06 := evalH06_satisfies_spec
example : CookieBytesSanitized evalH07 := evalH07_satisfies_spec
example : HstsExactMatchPreserved evalH08 := evalH08_satisfies_spec
example : TlsCacheKeyIncludesScheme evalH09 := evalH09_satisfies_spec
example : PinnedKeyRequiresPeerCert evalH10 := evalH10_satisfies_spec
example : ConnReuseEnforcesRequireTls evalH11 := evalH11_satisfies_spec
example : ImapCrlfKnownLengthRequired evalH12 := evalH12_satisfies_spec

/-! ### Part 2: ConstellationCore Integration & Compositional Mirrors -/

example : ∀ s, Reachable mimeTransSys s → mimeHandleNoDangling s :=
  mimeHandle_all_reachable_no_dangling

example : ∀ st, Reachable poolReuseTransSys st → st.downgradedCount = 0 :=
  poolReuse_all_reachable_zero_downgrades

example :
    AllTwelveCurlInvariantsHold
      evalH01 evalH02 evalH03
      evalH04 evalH05 evalH06
      evalH07 evalH08
      evalH09 evalH10 evalH11
      evalH12 :=
  allTwelveCurlInvariants_sound

example :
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
  allTwelveHistoricalBugsDisproved

/-! ### Part 3: 12 Historical CVE Disproof Mirrors (Non-Vacuity) -/

example : ¬ MimeHeaderLifetimeSafe evalH01Buggy := h01_buggy_disproof
example : ¬ RewindResetSafe evalH02Buggy := h02_buggy_disproof
example : ¬ IterativeMimeFreeBounded evalH03Buggy := h03_buggy_disproof
example : ¬ BearerCrossOriginBlocked evalH04Buggy := h04_buggy_disproof
example : ¬ ProxyCredClearedOnReset evalH05Buggy := h05_buggy_disproof
example : ¬ DigestStateFlushedOnOriginChange evalH06Buggy := h06_buggy_disproof
example : ¬ CookieBytesSanitized evalH07Buggy := h07_buggy_disproof
example : ¬ HstsExactMatchPreserved evalH08Buggy := h08_buggy_disproof
example : ¬ TlsCacheKeyIncludesScheme evalH09Buggy := h09_buggy_disproof
example : ¬ PinnedKeyRequiresPeerCert evalH10Buggy := h10_buggy_disproof
example : ¬ ConnReuseEnforcesRequireTls evalH11Buggy := h11_buggy_disproof
example : ¬ ImapCrlfKnownLengthRequired evalH12Buggy := h12_buggy_disproof

/-! ### Part 4: Kernel Axiom Ceiling Pins (`<= {propext}`) -/

/-- info: 'CurlCodeCert.Proofs.Compositional.pillar1_memory_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CurlCodeCert.Proofs.Compositional.pillar1_memory_sound

/-- info: 'CurlCodeCert.Proofs.Compositional.pillar2_auth_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CurlCodeCert.Proofs.Compositional.pillar2_auth_sound

/-- info: 'CurlCodeCert.Proofs.Compositional.pillar3_cookie_hsts_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CurlCodeCert.Proofs.Compositional.pillar3_cookie_hsts_sound

/-- info: 'CurlCodeCert.Proofs.Compositional.pillar4_tls_sound' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms CurlCodeCert.Proofs.Compositional.pillar4_tls_sound

/-- info: 'CurlCodeCert.Proofs.Compositional.pillar5_imap_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CurlCodeCert.Proofs.Compositional.pillar5_imap_sound

/-- info: 'CurlCodeCert.Proofs.Compositional.allTwelveCurlInvariants_sound' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms CurlCodeCert.Proofs.Compositional.allTwelveCurlInvariants_sound

/-- info: 'CurlCodeCert.BugInjection.allTwelveHistoricalBugsDisproved' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CurlCodeCert.BugInjection.allTwelveHistoricalBugsDisproved

/-- info: 'CurlCodeCert.Proofs.CookieHsts.evalH07_accepted_bytes_ctl_and_crlf_free' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CurlCodeCert.Proofs.CookieHsts.evalH07_accepted_bytes_ctl_and_crlf_free

/-- info: 'CurlCodeCert.Proofs.CookieHsts.evalH07_and_headerSanitized_reject_crlf' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CurlCodeCert.Proofs.CookieHsts.evalH07_and_headerSanitized_reject_crlf

/-- info: 'CurlCodeCert.Proofs.Memory.mimeHandle_all_reachable_no_dangling' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CurlCodeCert.Proofs.Memory.mimeHandle_all_reachable_no_dangling

/-- info: 'CurlCodeCert.Proofs.Tls.poolReuse_all_reachable_zero_downgrades' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CurlCodeCert.Proofs.Tls.poolReuse_all_reachable_zero_downgrades

/-- info: 'CurlCodeCert.Proofs.Imap.evalH12_rejects_dual_crlf_literal' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CurlCodeCert.Proofs.Imap.evalH12_rejects_dual_crlf_literal

/-- info: 'CurlCodeCert.Proofs.Memory.evalH01_satisfies_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CurlCodeCert.Proofs.Memory.evalH01_satisfies_spec

/-- info: 'CurlCodeCert.Proofs.Memory.evalH02_satisfies_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CurlCodeCert.Proofs.Memory.evalH02_satisfies_spec

/-- info: 'CurlCodeCert.Proofs.Memory.evalH03_satisfies_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CurlCodeCert.Proofs.Memory.evalH03_satisfies_spec

/-- info: 'CurlCodeCert.Proofs.Auth.evalH04_satisfies_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CurlCodeCert.Proofs.Auth.evalH04_satisfies_spec

/-- info: 'CurlCodeCert.Proofs.Auth.evalH05_satisfies_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CurlCodeCert.Proofs.Auth.evalH05_satisfies_spec

/-- info: 'CurlCodeCert.Proofs.Auth.evalH06_satisfies_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CurlCodeCert.Proofs.Auth.evalH06_satisfies_spec

/-- info: 'CurlCodeCert.Proofs.CookieHsts.evalH07_satisfies_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CurlCodeCert.Proofs.CookieHsts.evalH07_satisfies_spec

/-- info: 'CurlCodeCert.Proofs.CookieHsts.evalH08_satisfies_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CurlCodeCert.Proofs.CookieHsts.evalH08_satisfies_spec

/-- info: 'CurlCodeCert.Proofs.Tls.evalH09_satisfies_spec' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms CurlCodeCert.Proofs.Tls.evalH09_satisfies_spec

/-- info: 'CurlCodeCert.Proofs.Tls.evalH10_satisfies_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CurlCodeCert.Proofs.Tls.evalH10_satisfies_spec

/-- info: 'CurlCodeCert.Proofs.Tls.evalH11_satisfies_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CurlCodeCert.Proofs.Tls.evalH11_satisfies_spec

/-- info: 'CurlCodeCert.Proofs.Imap.evalH12_satisfies_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CurlCodeCert.Proofs.Imap.evalH12_satisfies_spec

/-- info: 'CurlCodeCert.BugInjection.Historical.H01.h01_buggy_disproof' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CurlCodeCert.BugInjection.Historical.H01.h01_buggy_disproof

/-- info: 'CurlCodeCert.BugInjection.Historical.H02.h02_buggy_disproof' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CurlCodeCert.BugInjection.Historical.H02.h02_buggy_disproof

/-- info: 'CurlCodeCert.BugInjection.Historical.H03.h03_buggy_disproof' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CurlCodeCert.BugInjection.Historical.H03.h03_buggy_disproof

/-- info: 'CurlCodeCert.BugInjection.Historical.H04.h04_buggy_disproof' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CurlCodeCert.BugInjection.Historical.H04.h04_buggy_disproof

/-- info: 'CurlCodeCert.BugInjection.Historical.H05.h05_buggy_disproof' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CurlCodeCert.BugInjection.Historical.H05.h05_buggy_disproof

/-- info: 'CurlCodeCert.BugInjection.Historical.H06.h06_buggy_disproof' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CurlCodeCert.BugInjection.Historical.H06.h06_buggy_disproof

/-- info: 'CurlCodeCert.BugInjection.Historical.H07.h07_buggy_disproof' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CurlCodeCert.BugInjection.Historical.H07.h07_buggy_disproof

/-- info: 'CurlCodeCert.BugInjection.Historical.H08.h08_buggy_disproof' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CurlCodeCert.BugInjection.Historical.H08.h08_buggy_disproof

/-- info: 'CurlCodeCert.BugInjection.Historical.H09.h09_buggy_disproof' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CurlCodeCert.BugInjection.Historical.H09.h09_buggy_disproof

/-- info: 'CurlCodeCert.BugInjection.Historical.H10.h10_buggy_disproof' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CurlCodeCert.BugInjection.Historical.H10.h10_buggy_disproof

/-- info: 'CurlCodeCert.BugInjection.Historical.H11.h11_buggy_disproof' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CurlCodeCert.BugInjection.Historical.H11.h11_buggy_disproof

/-- info: 'CurlCodeCert.BugInjection.Historical.H12.h12_buggy_disproof' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CurlCodeCert.BugInjection.Historical.H12.h12_buggy_disproof
