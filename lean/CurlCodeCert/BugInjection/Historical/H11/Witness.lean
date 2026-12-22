/-
  CurlCodeCert.BugInjection.Historical.H11.Witness
  CVE-2026-4873 (`lib/url.c:749-772,2220`): omitting `else if (m->require_tls) return FALSE;`
  in `url_match_ssl_use` allows cleartext connection reuse when `useSsl >= CURLUSESSL_CONTROL (2)`.
-/
namespace CurlCodeCert.BugInjection.Historical.H11

/-- Historical buggy `url_match_ssl_use` model (pre-fix `CVE-2026-4873`). -/
def evalH11Buggy (needleProtoSsl connIsSsl sslReuseAllowed sameFamily sslCfgMatch : Bool)
    (_useSsl : Nat) : Bool :=
  if needleProtoSsl then
    connIsSsl
  else if connIsSsl then
    sslReuseAllowed && sameFamily && sslCfgMatch
  else
    true

def h11WitnessNeedleProtoSsl : Bool := false
def h11WitnessConnIsSsl : Bool := false
def h11WitnessSslReuseAllowed : Bool := true
def h11WitnessSameFamily : Bool := true
def h11WitnessSslCfgMatch : Bool := true
def h11WitnessUseSsl : Nat := 3

end CurlCodeCert.BugInjection.Historical.H11
