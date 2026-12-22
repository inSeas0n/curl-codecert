/-
  CurlCodeCert.BugInjection.Historical.H04.Witness
  CVE-2026-3783 (`lib/http.c:685-692,798-804`): OAuth Bearer token leaked to third-party
  host across cross-origin HTTP redirect without `CURLOPT_UNRESTRICTED_AUTH`.
-/
namespace CurlCodeCert.BugInjection.Historical.H04

/-- Historical buggy Bearer redirect model (pre-fix `CVE-2026-3783`):
    transmits `Authorization: Bearer` regardless of cross-origin redirect. -/
def evalH04Buggy (_sameHostRedirect _unrestrictedAuth hasBearerToken : Bool)
    (_statusCode : Nat) : Bool :=
  hasBearerToken

def h04WitnessSameHostRedirect : Bool := false
def h04WitnessUnrestrictedAuth : Bool := false
def h04WitnessHasBearerToken : Bool := true
def h04WitnessStatusCode : Nat := 302

end CurlCodeCert.BugInjection.Historical.H04
