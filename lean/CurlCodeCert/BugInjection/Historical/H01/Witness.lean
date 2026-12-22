/-
  CurlCodeCert.BugInjection.Historical.H01.Witness
  CVE-2026-125700 (`lib/setopt.c:1368-1371`): omitting `curl_mime_headers(mimepostp, NULL, 0)`
  on `CURLOPT_HTTPHEADER` replacement leaves stale dangling `mimepostp->userheaders`.
-/
namespace CurlCodeCert.BugInjection.Historical.H01

/-- Historical buggy `CURLOPT_HTTPHEADER` model (pre-fix `CVE-2026-125700`):
    retains stale `mimepostp->userheaders` even after `replaceHttpHeader = true`. -/
def evalH01Buggy (hasMimepost : Bool) (initialHdrCount : Nat)
    (_replaceHttpHeader _replaceWithNull _dupHandle : Bool) : Bool :=
  hasMimepost && decide (0 < initialHdrCount)

def h01WitnessHasMimepost : Bool := true
def h01WitnessInitialHdrCount : Nat := 2
def h01WitnessReplaceHttpHeader : Bool := true
def h01WitnessReplaceWithNull : Bool := false
def h01WitnessDupHandle : Bool := true

end CurlCodeCert.BugInjection.Historical.H01
