/-
  CurlCodeCert.Spec.Tls — Tier-2 Executable Models for Pillar 4 (TLS & Connection Reuse)
  Covers:
    - H09 (`CVE-2026-111950`, `lib/vtls/vtls_scache.c:251-253`): scheme-qualified TLS cache key
    - H10 (`CVE-2026-80230`, `lib/vtls/openssl.c:4818-4827`): pinned public key requires peer cert
    - H11 (`CVE-2026-4873`, `lib/url.c:749-772,2220`): `url_match_ssl_use` enforces `require_tls`
  Pure-Init Lean 4.37.0 (0 Mathlib, 0 Classical.choice, 0 Quot.sound).
-/
import Vendor.ConstellationCoreSingle
import CurlCodeCert.Spec.SecuritySpec

namespace CurlCodeCert.Spec.Tls

open ConstellationCore.Protocol

/-! ### H09 (`CVE-2026-111950`): `ssl_peer_key_build` Scheme-Qualified Session Cache Key -/

/-- Structured `KEY-V3` peer identity modeled on `lib/vtls/vtls_scache.c:251-253`
    (`"%s:%s:%d:KEY-V3"`). -/
structure SslPeerKeyV3 where
  scheme : String
  host : String
  port : Nat
  deriving DecidableEq, Repr

/-- Build patched `KEY-V3` peer key including scheme, host, and port. -/
def buildPeerKeyV3 (scheme host : String) (port : Nat) : SslPeerKeyV3 :=
  { scheme := scheme, host := host, port := port }

/-- Zero-axiom constructive equality on `SslPeerKeyV3` (uses `decide (a = b)`, never `String.beq`). -/
def peerKeyV3Eq (a b : SslPeerKeyV3) : Bool :=
  decide (a.scheme = b.scheme) && decide (a.host = b.host) && Nat.beq a.port b.port

/-- Executable H09 evaluation (`lib/vtls/vtls_scache.c:251-253`):
    returns `true` iff two endpoints share the same TLS session cache key. -/
def evalH09 (schemeA schemeB hostA hostB : String) (portA portB : Nat) : Bool :=
  peerKeyV3Eq (buildPeerKeyV3 schemeA hostA portA) (buildPeerKeyV3 schemeB hostB portB)

/-! ### H10 (`CVE-2026-80230`): `Curl_ossl_check_peer_cert` Pinned-Key Gate -/

/-- Executable H10 evaluation (`lib/vtls/openssl.c:4818-4827`):
    models `Curl_ossl_check_peer_cert`; returns `true` (`CURLE_OK`) iff verification passes.
    When `!hasPeerCert`, requires BOTH `!(verifypeer || verifyhost)` AND `!hasPinnedKey`. -/
def evalH10 (hasPeerCert verifypeer verifyhost hasPinnedKey certMatchesHost certMatchesPin : Bool) : Bool :=
  if !hasPeerCert then
    !(verifypeer || verifyhost) && !hasPinnedKey
  else
    (!verifyhost || certMatchesHost) && (!hasPinnedKey || certMatchesPin)

/-! ### H11 (`CVE-2026-4873`): `url_match_ssl_use` Connection Reuse Guard -/

/-- `CURLUSESSL_CONTROL = 2` (`include/curl/curl.h`). -/
def curlUseSslControl : Nat := 2

/-- Models `m->require_tls = data->set.use_ssl >= CURLUSESSL_CONTROL` (`lib/url.c:2220`). -/
def requireTlsOfUseSsl (useSsl : Nat) : Bool :=
  decide (curlUseSslControl ≤ useSsl)

/-- Executable H11 evaluation (`lib/url.c:749-772,2220`):
    exact translation of `url_match_ssl_use`; returns `true` iff cached connection `conn`
    may be reused for needle request. -/
def evalH11 (needleProtoSsl connIsSsl sslReuseAllowed sameFamily sslCfgMatch : Bool)
    (useSsl : Nat) : Bool :=
  if needleProtoSsl then
    connIsSsl
  else if connIsSsl then
    sslReuseAllowed && sameFamily && sslCfgMatch
  else
    !(requireTlsOfUseSsl useSsl)

/-- Connection pool reuse transition state tracking whether any cleartext downgrade occurred. -/
structure PoolReuseState where
  downgradedCount : Nat
  reuseAttempts : Nat
  deriving DecidableEq, Repr

/-- Apply one patched `url_match_ssl_use` admission check. -/
def applyReuseDecision (st : PoolReuseState)
    (needleProtoSsl connIsSsl sslReuseAllowed sameFamily sslCfgMatch : Bool)
    (useSsl : Nat) : PoolReuseState :=
  let admitted := evalH11 needleProtoSsl connIsSsl sslReuseAllowed sameFamily sslCfgMatch useSsl
  let isCleartextDowngrade :=
    admitted && !connIsSsl && (needleProtoSsl || requireTlsOfUseSsl useSsl)
  { downgradedCount := st.downgradedCount + (if isCleartextDowngrade then 1 else 0)
    reuseAttempts := st.reuseAttempts + 1 }

inductive PoolReuseStep : PoolReuseState → PoolReuseState → Prop where
  | check (st : PoolReuseState) (nSsl cSsl reuseOk famOk cfgOk : Bool) (uSsl : Nat) :
      PoolReuseStep st (applyReuseDecision st nSsl cSsl reuseOk famOk cfgOk uSsl)

def poolReuseTransSys : TransSys PoolReuseState :=
  { init := fun st => st.downgradedCount = 0 ∧ st.reuseAttempts = 0
    step := PoolReuseStep }

end CurlCodeCert.Spec.Tls
