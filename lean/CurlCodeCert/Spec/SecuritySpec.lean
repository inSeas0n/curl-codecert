/-
  CurlCodeCert.Spec.SecuritySpec — Tier-1 Declarative Security Specification
  Target: curl 8.24.0 (`curl-8_24_0`, commit `e84766b621302deca6061aa5687a24e73bfaabbe`)
  Pure-Init Lean 4.37.0 (0 Mathlib, 0 imports, strictly <= 75 non-empty non-comment LOC).
-/

namespace CurlCodeCert.Spec

/-- H01 (`CVE-2026-125700`, `lib/setopt.c:1368-1371`). -/
def MimeHeaderLifetimeSafe (fn : Bool → Nat → Bool → Bool → Bool → Bool) : Prop :=
  ∀ hm cnt rep repNull dup,
    (rep = true → fn hm cnt true repNull dup = false) ∧
    (hm = true → 0 < cnt → rep = false → fn true cnt false repNull dup = true)

/-- H02 (`CVE-2026-111954`, `lib/transfer.c:582-583`). -/
def RewindResetSafe (fn : Bool → Nat → Bool → Bool → Bool) : Prop :=
  ∀ priorFail bodyLen isPut ok, fn priorFail bodyLen isPut ok = ok

/-- H03 (`CVE-2026-92391`, `lib/mime.c:1116-1140`). -/
def IterativeMimeFreeBounded (fn : Nat → Nat → Nat → Bool → Bool) : Prop :=
  ∀ depth lim parts isNull,
    (isNull = false → 0 < parts → 16 ≤ lim → fn depth lim parts false = true) ∧
    ((isNull = true ∨ parts = 0 ∨ lim < 16) → fn depth lim parts isNull = false)

/-- H04 (`CVE-2026-3783`, `lib/http.c:685-692,798-804`). -/
def BearerCrossOriginBlocked (fn : Bool → Bool → Bool → Nat → Bool) : Prop :=
  ∀ sameHost unres hasTok code,
    (code ≠ 200 → sameHost = false → unres = false → fn false false hasTok code = false) ∧
    (hasTok = false → fn sameHost unres false code = false) ∧
    (hasTok = true → (code = 200 ∨ sameHost = true ∨ unres = true) → fn sameHost unres true code = true)

/-- H05 (`CVE-2026-9079`, `lib/setopt.c:1642-1643`). -/
def ProxyCredClearedOnReset (fn : Bool → Bool → Bool → Bool → Bool) : Prop :=
  ∀ initP secP secNull doSec,
    (doSec = true → (secNull = true ∨ secP = false) → fn initP secP secNull true = false) ∧
    (doSec = false → fn initP secP secNull false = initP) ∧
    (doSec = true → secNull = false → secP = true → fn initP true false true = true)

/-- H06 (`CVE-2026-11856`, `lib/http_digest.c:38-63,145`). -/
def DigestStateFlushedOnOriginChange (fn : Bool → Bool → Bool → Bool) : Prop :=
  ∀ sameOrig sameCred init401,
    ((sameOrig = false ∨ sameCred = false ∨ init401 = false) → fn sameOrig sameCred init401 = false) ∧
    (sameOrig = true → sameCred = true → init401 = true → fn true true true = true)

/-- H07 (`CVE-2026-80255`, `lib/cookie.c:605-663`). -/
def CookieBytesSanitized (fn : List Nat → List Nat → Bool → Bool → Bool) : Prop :=
  (∀ ns vs sec orig b, ((b ∈ ns ∨ b ∈ vs) ∧ ((b < 32 ∧ b ≠ 9) ∨ b = 127)) → fn ns vs sec orig = false) ∧
  (∀ p1 p2 a b vs sec orig, a ≠ 32 → a ≠ 9 → b ≠ 32 → b ≠ 9 → fn (p1 ++ a :: 9 :: b :: p2) vs sec orig = false) ∧
  (∀ ns p1 p2 a b sec orig, a ≠ 32 → a ≠ 9 → b ≠ 32 → b ≠ 9 → fn ns (p1 ++ a :: 9 :: b :: p2) sec orig = false) ∧
  (∀ vs sec orig, fn [] vs sec orig = false) ∧
  (∀ ns vs, fn ns vs true false = false) ∧
  (∀ orig, fn [97] [49] false orig = true)

/-- H08 (`CVE-2026-87862`, `lib/hsts.c:496`). -/
def HstsExactMatchPreserved (fn : Bool → Nat → Nat → Nat → Bool → Bool → Bool) : Prop :=
  ∀ pSub pExp cExp nowTs cIsSub cNonEmpty,
    (cNonEmpty = true → nowTs < cExp → fn pSub pExp cExp nowTs cIsSub true = true) ∧
    ((cNonEmpty = false ∨ cExp ≤ nowTs) → fn pSub pExp cExp nowTs cIsSub cNonEmpty = false)

/-- H09 (`CVE-2026-111950`, `lib/vtls/vtls_scache.c:251-253`). -/
def TlsCacheKeyIncludesScheme (fn : String → String → String → String → Nat → Nat → Bool) : Prop :=
  ∀ sA sB hA hB pA pB,
    (sA ≠ sB → fn sA sB hA hB pA pB = false) ∧
    (fn sA sB hA hB pA pB = true ↔ sA = sB ∧ hA = hB ∧ pA = pB)

/-- H10 (`CVE-2026-80230`, `lib/vtls/openssl.c:4818-4827`). -/
def PinnedKeyRequiresPeerCert (fn : Bool → Bool → Bool → Bool → Bool → Bool → Bool) : Prop :=
  ∀ vPeer vHost mHost mPin,
    fn false vPeer vHost true mHost mPin = false ∧ fn false false false false mHost mPin = true ∧
    fn true vPeer true true true true = true ∧ fn true vPeer vHost true mHost false = false

/-- H11 (`CVE-2026-4873`, `lib/url.c:749-772,2220`). -/
def ConnReuseEnforcesRequireTls (fn : Bool → Bool → Bool → Bool → Bool → Nat → Bool) : Prop :=
  ∀ rAllow sFam cfgOk uSsl,
    (2 ≤ uSsl → fn false false rAllow sFam cfgOk uSsl = false) ∧
    (uSsl < 2 → fn false false rAllow sFam cfgOk uSsl = true) ∧
    fn true false rAllow sFam cfgOk uSsl = false ∧ fn true true rAllow sFam cfgOk uSsl = true

/-- H12 (`CVE-2026-87864`, `lib/imap.c:849,891-901`, `lib/sendf.c:1147-1156`). -/
def ImapCrlfKnownLengthRequired (fn : Bool → Bool → Bool → Nat → Bool) : Prop :=
  ∀ crlf hasMbox known sz,
    (((crlf = true ∧ 0 < sz) ∨ hasMbox = false ∨ known = false) → fn crlf hasMbox known sz = false) ∧
    ((crlf = false ∨ sz = 0) → hasMbox = true → known = true → fn crlf true true sz = true)

/-- Aggregate Tier-1 conjunction across all 5 pillars and 12 curl 8.24.0 CVEs. -/
def AllTwelveCurlInvariantsHold
    (f01 : Bool → Nat → Bool → Bool → Bool → Bool) (f02 : Bool → Nat → Bool → Bool → Bool)
    (f03 : Nat → Nat → Nat → Bool → Bool) (f04 : Bool → Bool → Bool → Nat → Bool)
    (f05 : Bool → Bool → Bool → Bool → Bool) (f06 : Bool → Bool → Bool → Bool)
    (f07 : List Nat → List Nat → Bool → Bool → Bool) (f08 : Bool → Nat → Nat → Nat → Bool → Bool → Bool)
    (f09 : String → String → String → String → Nat → Nat → Bool)
    (f10 : Bool → Bool → Bool → Bool → Bool → Bool → Bool)
    (f11 : Bool → Bool → Bool → Bool → Bool → Nat → Bool)
    (f12 : Bool → Bool → Bool → Nat → Bool) : Prop :=
  MimeHeaderLifetimeSafe f01 ∧ RewindResetSafe f02 ∧ IterativeMimeFreeBounded f03 ∧
  BearerCrossOriginBlocked f04 ∧ ProxyCredClearedOnReset f05 ∧ DigestStateFlushedOnOriginChange f06 ∧
  CookieBytesSanitized f07 ∧ HstsExactMatchPreserved f08 ∧ TlsCacheKeyIncludesScheme f09 ∧
  PinnedKeyRequiresPeerCert f10 ∧ ConnReuseEnforcesRequireTls f11 ∧ ImapCrlfKnownLengthRequired f12

end CurlCodeCert.Spec
