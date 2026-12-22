/-
  CurlCodeCert.Spec.Auth — Tier-2 Executable Models for Pillar 2 (Auth & Credential Isolation)
  Covers:
    - H04 (`CVE-2026-3783`, `lib/http.c:685-692,798-804`): OAuth Bearer cross-origin redirect block
    - H05 (`CVE-2026-9079`, `lib/setopt.c:1642-1643`): `CURLOPT_PROXYUSERPWD` unconditional clear
    - H06 (`CVE-2026-11856`, `lib/http_digest.c:38-63,145`): Digest state flush on origin/creds change
  Pure-Init Lean 4.37.0 (0 Mathlib, 0 Classical.choice, 0 Quot.sound).
-/
import Vendor.ConstellationCoreSingle
import CurlCodeCert.Spec.SecuritySpec

namespace CurlCodeCert.Spec.Auth

open ConstellationCore.Protocol

/-! ### H04 (`CVE-2026-3783`): OAuth Bearer Authorization on Redirects -/

/-- Models `Curl_auth_allowed_to_host(data)` + `data->state.creds` eligibility (`lib/http.c:685-692,798-804`). -/
def bearerAllowedOnTarget (sameHostRedirect unrestrictedAuth : Bool) (statusCode : Nat) : Bool :=
  Nat.beq statusCode 200 || sameHostRedirect || unrestrictedAuth

/-- Executable H04 evaluation (`lib/http.c:685-692,798-804`):
    returns `true` iff the target host receives an `Authorization: Bearer` header. -/
def evalH04 (sameHostRedirect unrestrictedAuth hasBearerToken : Bool) (statusCode : Nat) : Bool :=
  hasBearerToken && bearerAllowedOnTarget sameHostRedirect unrestrictedAuth statusCode

/-! ### H05 (`CVE-2026-9079`): `CURLOPT_PROXYUSERPWD` Unconditional Credential Clear -/

/-- Handle state for `STRING_PROXYUSERNAME` and `STRING_PROXYPASSWORD`. -/
structure ProxyCredState where
  hasUsername : Bool
  hasPassword : Bool
  credEpoch : Nat
  deriving DecidableEq, Repr

/-- `CURL_EASY_STR_CLEAR` on both `STRING_PROXYUSERNAME` and `STRING_PROXYPASSWORD` (`lib/setopt.c:1642-1643`). -/
def clearProxyCreds (s : ProxyCredState) : ProxyCredState :=
  { hasUsername := false
    hasPassword := false
    credEpoch := s.credEpoch + 1 }

/-- Patched `CURLOPT_PROXYUSERPWD` handler (`lib/setopt.c:1631-1662`):
    unconditionally clears both slots before conditionally populating new components. -/
def setProxyUserPwdPatched (s : ProxyCredState) (isNull setsUser setsPass : Bool) : ProxyCredState :=
  let cleared := clearProxyCreds s
  if isNull then
    cleared
  else
    { hasUsername := setsUser
      hasPassword := setsPass
      credEpoch := cleared.credEpoch }

/-- Transition system modeling repeated `CURLOPT_PROXYUSERPWD` mutations on an easy handle. -/
inductive ProxyCredStep : ProxyCredState → ProxyCredState → Prop where
  | setNull (s : ProxyCredState) : ProxyCredStep s (setProxyUserPwdPatched s true false false)
  | setUserOnly (s : ProxyCredState) : ProxyCredStep s (setProxyUserPwdPatched s false true false)
  | setUserAndPass (s : ProxyCredState) : ProxyCredStep s (setProxyUserPwdPatched s false true true)

def proxyCredTransSys : TransSys ProxyCredState :=
  { init := fun s => s.hasUsername = false ∧ s.hasPassword = false ∧ s.credEpoch = 0
    step := ProxyCredStep }

/-- Executable H05 evaluation (`lib/setopt.c:1642-1643`):
    returns `true` iff `STRING_PROXYPASSWORD` is non-empty after the configuration sequence. -/
def evalH05 (initHasPass secondSetsPass secondIsNull doSecondSet : Bool) : Bool :=
  let s0 : ProxyCredState :=
    { hasUsername := true, hasPassword := initHasPass, credEpoch := 1 }
  let s1 :=
    if doSecondSet then
      setProxyUserPwdPatched s0 secondIsNull (!secondIsNull) secondSetsPass
    else
      s0
  s1.hasPassword

/-! ### H06 (`CVE-2026-11856`): HTTP Digest State Flush on Origin or Credential Change -/

/-- Models `struct digestdata` nonce cache bound to `(originId, credsId)` (`lib/http_digest.c:38-63`). -/
structure DigestCacheState where
  hasNonce : Bool
  boundOriginId : Nat
  boundCredsId : Nat
  flushCount : Nat
  deriving DecidableEq, Repr

/-- Models `digest_flush_stale(data, digest, peer, creds)` (`lib/http_digest.c:38-63,145`). -/
def digestFlushStale (st : DigestCacheState) (nextOriginId nextCredsId : Nat) : DigestCacheState :=
  let samePeer := Nat.beq st.boundOriginId nextOriginId
  let sameCred := Nat.beq st.boundCredsId nextCredsId
  if !samePeer || !sameCred then
    { hasNonce := false
      boundOriginId := nextOriginId
      boundCredsId := nextCredsId
      flushCount := st.flushCount + 1 }
  else
    st

/-- Transition system for `Curl_output_digest` calls across origin/credential changes. -/
inductive DigestStep : DigestCacheState → DigestCacheState → Prop where
  | outputFor (st : DigestCacheState) (origId credId : Nat) :
      DigestStep st (digestFlushStale st origId credId)

def digestTransSys : TransSys DigestCacheState :=
  { init := fun st => st.flushCount = 0
    step := DigestStep }

/-- Executable H06 evaluation (`lib/http_digest.c:38-63,145`):
    returns `true` iff the follow-up request's first wire attempt reuses the cached Digest nonce. -/
def evalH06 (sameOrigin sameCreds initialDigest401 : Bool) : Bool :=
  let st0 : DigestCacheState :=
    { hasNonce := initialDigest401, boundOriginId := 1, boundCredsId := 1, flushCount := 0 }
  let nextOrigin := if sameOrigin then 1 else 2
  let nextCreds := if sameCreds then 1 else 2
  (digestFlushStale st0 nextOrigin nextCreds).hasNonce

end CurlCodeCert.Spec.Auth
