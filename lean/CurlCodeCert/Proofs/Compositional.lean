/-
  CurlCodeCert.Proofs.Compositional — Cross-Pillar Soundness & 12-CVE Compositional Theorem
  Unifies Pillars 1–5 into `allTwelveCurlInvariants_sound` and provides a `CertComb.checkAll_sound`
  compositional matrix certificate bridge.
  Pure-Init Lean 4.37.0 (axioms strictly <= {propext}).
-/
import Vendor.ConstellationCoreSingle
import CurlCodeCert.Spec.SecuritySpec
import CurlCodeCert.Spec.Memory
import CurlCodeCert.Spec.Auth
import CurlCodeCert.Spec.CookieHsts
import CurlCodeCert.Spec.Tls
import CurlCodeCert.Spec.Imap
import CurlCodeCert.Proofs.Memory
import CurlCodeCert.Proofs.Auth
import CurlCodeCert.Proofs.CookieHsts
import CurlCodeCert.Proofs.Tls
import CurlCodeCert.Proofs.Imap

namespace CurlCodeCert.Proofs.Compositional

open ConstellationCore.CertComb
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

/-- Pillar 1 (Memory & Resource Safety): H01 ∧ H02 ∧ H03. -/
theorem pillar1_memory_sound :
    MimeHeaderLifetimeSafe evalH01 ∧
    RewindResetSafe evalH02 ∧
    IterativeMimeFreeBounded evalH03 :=
  ⟨evalH01_satisfies_spec, evalH02_satisfies_spec, evalH03_satisfies_spec⟩

/-- Pillar 2 (Auth & Credential Isolation): H04 ∧ H05 ∧ H06. -/
theorem pillar2_auth_sound :
    BearerCrossOriginBlocked evalH04 ∧
    ProxyCredClearedOnReset evalH05 ∧
    DigestStateFlushedOnOriginChange evalH06 :=
  ⟨evalH04_satisfies_spec, evalH05_satisfies_spec, evalH06_satisfies_spec⟩

/-- Pillar 3 (Cookie & HSTS Integrity): H07 ∧ H08. -/
theorem pillar3_cookie_hsts_sound :
    CookieBytesSanitized evalH07 ∧
    HstsExactMatchPreserved evalH08 :=
  ⟨evalH07_satisfies_spec, evalH08_satisfies_spec⟩

/-- Pillar 4 (TLS & Connection Reuse): H09 ∧ H10 ∧ H11. -/
theorem pillar4_tls_sound :
    TlsCacheKeyIncludesScheme evalH09 ∧
    PinnedKeyRequiresPeerCert evalH10 ∧
    ConnReuseEnforcesRequireTls evalH11 :=
  ⟨evalH09_satisfies_spec, evalH10_satisfies_spec, evalH11_satisfies_spec⟩

/-- Pillar 5 (IMAP Protocol Framing): H12. -/
theorem pillar5_imap_sound :
    ImapCrlfKnownLengthRequired evalH12 :=
  evalH12_satisfies_spec

/-- Headline Compositional Theorem: all 12 patched curl-8.24.0 models simultaneously satisfy
    the complete Tier-1 `AllTwelveCurlInvariantsHold` specification. -/
theorem allTwelveCurlInvariants_sound :
    AllTwelveCurlInvariantsHold
      evalH01 evalH02 evalH03
      evalH04 evalH05 evalH06
      evalH07 evalH08
      evalH09 evalH10 evalH11
      evalH12 :=
  ⟨evalH01_satisfies_spec,
   evalH02_satisfies_spec,
   evalH03_satisfies_spec,
   evalH04_satisfies_spec,
   evalH05_satisfies_spec,
   evalH06_satisfies_spec,
   evalH07_satisfies_spec,
   evalH08_satisfies_spec,
   evalH09_satisfies_spec,
   evalH10_satisfies_spec,
   evalH11_satisfies_spec,
   evalH12_satisfies_spec⟩

/-- Compositional `ConstellationCore.CertComb.checkAll_sound` gate over boolean security verdicts. -/
theorem compositional_verdicts_certified (verdicts : List Bool)
    (h : checkAll (fun v => v) verdicts = true) :
    ∀ v, v ∈ verdicts → v = true :=
  checkAll_sound (fun v => v) verdicts h

end CurlCodeCert.Proofs.Compositional
