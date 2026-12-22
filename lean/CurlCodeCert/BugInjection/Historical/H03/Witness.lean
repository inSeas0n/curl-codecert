/-
  CurlCodeCert.BugInjection.Historical.H03.Witness
  CVE-2026-92391 (`lib/mime.c:1116-1140`): recursive `curl_mime_free` consumes O(nestingDepth)
  stack frames and overflows the stack when `nestingDepth > stackLimitKib`.
-/
namespace CurlCodeCert.BugInjection.Historical.H03

/-- Historical buggy recursive `curl_mime_free` model (pre-fix `CVE-2026-92391`). -/
def evalH03Buggy (nestingDepth stackLimitKib partCount : Nat) (nullMime : Bool) : Bool :=
  !nullMime && decide (0 < partCount) && decide (16 ≤ stackLimitKib) &&
    decide (nestingDepth ≤ stackLimitKib)

def h03WitnessNestingDepth : Nat := 2048
def h03WitnessStackLimitKib : Nat := 64
def h03WitnessPartCount : Nat := 2048
def h03WitnessNullMime : Bool := false

end CurlCodeCert.BugInjection.Historical.H03
