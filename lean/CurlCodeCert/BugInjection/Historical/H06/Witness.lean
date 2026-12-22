/-
  CurlCodeCert.BugInjection.Historical.H06.Witness
  CVE-2026-11856 (`lib/http_digest.c:38-63,145`): omitting `digest_flush_stale` reuses a
  cached Digest nonce on follow-up requests to a different origin or with changed credentials.
-/
namespace CurlCodeCert.BugInjection.Historical.H06

/-- Historical buggy Digest reuse model (pre-fix `CVE-2026-11856`). -/
def evalH06Buggy (_sameOrigin _sameCreds initialDigest401 : Bool) : Bool :=
  initialDigest401

def h06WitnessSameOrigin : Bool := false
def h06WitnessSameCreds : Bool := true
def h06WitnessInitialDigest401 : Bool := true

end CurlCodeCert.BugInjection.Historical.H06
