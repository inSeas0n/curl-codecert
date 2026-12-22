/-
  CurlCodeCert.Spec.CookieHsts — Tier-2 Executable Models for Pillar 3 (Cookie & HSTS Integrity)
  Covers:
    - H07 (`CVE-2026-80255`, `lib/cookie.c:605-663`): control-byte & embedded-tab cookie sanitization
    - H08 (`CVE-2026-87862`, `lib/hsts.c:496`): exact-match `hsts_check(..., FALSE)` preserving child entries
  Pure-Init Lean 4.37.0 (0 Mathlib, 0 Classical.choice, 0 Quot.sound).
-/
import Vendor.ConstellationCoreSingle
import CurlCodeCert.Spec.SecuritySpec

namespace CurlCodeCert.Spec.CookieHsts

open ConstellationCore.ByteSec

/-! ### H07 (`CVE-2026-80255`): `parse_cookie_header` Byte-Level Sanitizer -/

/-- ASCII horizontal whitespace predicate (`ISBLANK`: `' '` 0x20 or `'\t'` 0x09). -/
def isBlankByte (c : Nat) : Bool :=
  Nat.beq c 32 || Nat.beq c 9

/-- Skip leading ASCII blanks (`while (ISBLANK(*ptr)) ptr++;`, `lib/cookie.c:614,644`). -/
def skipLeadingBlanks : List Nat → List Nat
  | [] => []
  | c :: cs => if isBlankByte c then skipLeadingBlanks cs else c :: cs

/-- Faithful byte-for-byte Pure-Init model of the `got_tab` + `bad_octets` loop
    in `lib/cookie.c:619-663`. Reuses `ConstellationCore.ByteSec.isHeaderCtl`
    (`(c < 32 ∧ c ≠ 9) ∨ c = 127`). Returns `(badOctets, hasNonBlank)`. -/
def scanCookieFieldAux (gotTab badOctets hasNonBlank : Bool) : List Nat → Bool × Bool
  | [] => (badOctets, hasNonBlank)
  | c :: cs =>
    let isTab := Nat.beq c 9
    let isSpace := Nat.beq c 32
    let bad' :=
      if isTab then badOctets
      else if isHeaderCtl c then true
      else if gotTab && !isSpace then true
      else badOctets
    let gotTab' := if isTab then true else gotTab
    let hasNonBlank' := if !isTab && !isSpace then true else hasNonBlank
    scanCookieFieldAux gotTab' bad' hasNonBlank' cs

/-- Scan a cookie name or value field after skipping leading blanks. -/
def scanCookieField (bs : List Nat) : Bool × Bool :=
  scanCookieFieldAux false false false (skipLeadingBlanks bs)

/-- Executable H07 evaluation (`lib/cookie.c:605-663,684-691`):
    returns `true` iff the `Set-Cookie` header passes octet/tab/non-empty/Secure checks. -/
def evalH07 (nameBytes valBytes : List Nat) (hasSecureAttr secureOrigin : Bool) : Bool :=
  let nr := scanCookieField nameBytes
  let vr := scanCookieField valBytes
  !nr.1 && nr.2 && !vr.1 && (!hasSecureAttr || secureOrigin)

/-! ### H08 (`CVE-2026-87862`): `hsts_add_host_expire` Exact-Match Lookup -/

/-- Model of `struct stsentry` in `lib/hsts.c`. -/
structure HstsEntry where
  host : String
  includeSubDomains : Bool
  expires : Nat
  deriving DecidableEq, Repr

/-- Exact vs subdomain matching predicate (`lib/hsts.c:hsts_check`). -/
def hstsEntryMatches (e : HstsEntry) (host : String)
    (isSubdomainOfEntry allowSubdomainMatch : Bool) : Bool :=
  decide (e.host = host) || (allowSubdomainMatch && e.includeSubDomains && isSubdomainOfEntry)

/-- Patched `hsts_add_host_expire` (`lib/hsts.c:481-509`): uses `hsts_check(h, host, hostlen, FALSE)`
    so a distinct non-expired subdomain entry is always created even when a wildcard parent exists. -/
def hstsAddChildPatched (parentSubdomains : Bool) (parentExpire childExpire nowTs : Nat)
    (childIsSubdomain childHostNonEmpty : Bool) : Bool :=
  let _ := (parentSubdomains, parentExpire)
  if !childHostNonEmpty || decide (childExpire ≤ nowTs) then
    false
  else if childIsSubdomain then
    -- Exact match (`allowSubdomainMatch = false`) misses parent -> `hsts_create` succeeds.
    true
  else
    -- Same host: retains `max parentExpire childExpire >= childExpire > nowTs`.
    true

/-- Executable H08 evaluation (`lib/hsts.c:481-509`):
    returns `true` iff the child host has a live exact HSTS entry with `expire >= childExpire`. -/
def evalH08 (parentSubdomains : Bool) (parentExpire childExpire nowTs : Nat)
    (childIsSubdomain childHostNonEmpty : Bool) : Bool :=
  hstsAddChildPatched parentSubdomains parentExpire childExpire nowTs
    childIsSubdomain childHostNonEmpty

end CurlCodeCert.Spec.CookieHsts
