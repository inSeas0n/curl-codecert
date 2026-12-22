/-
  CurlCodeCert.BugInjection.Historical.H10.Witness
  CVE-2026-80230 (`lib/vtls/openssl.c:4818-4827`): omitting `&& !conn_config->pinned_key`
  in the `!server_cert` branch allows missing peer certs to bypass `CURLOPT_PINNEDPUBLICKEY`.
-/
namespace CurlCodeCert.BugInjection.Historical.H10

/-- Historical buggy `Curl_ossl_check_peer_cert` model (pre-fix `CVE-2026-80230`). -/
def evalH10Buggy (hasPeerCert verifypeer verifyhost hasPinnedKey
    certMatchesHost certMatchesPin : Bool) : Bool :=
  if !hasPeerCert then
    !(verifypeer || verifyhost)
  else
    (!verifyhost || certMatchesHost) && (!hasPinnedKey || certMatchesPin)

def h10WitnessHasPeerCert : Bool := false
def h10WitnessVerifypeer : Bool := false
def h10WitnessVerifyhost : Bool := false
def h10WitnessHasPinnedKey : Bool := true
def h10WitnessCertMatchesHost : Bool := false
def h10WitnessCertMatchesPin : Bool := false

end CurlCodeCert.BugInjection.Historical.H10
