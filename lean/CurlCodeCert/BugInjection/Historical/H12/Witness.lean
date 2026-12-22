/-
  CurlCodeCert.BugInjection.Historical.H12.Witness
  CVE-2026-87864 (`lib/imap.c:849,891-901`): omitting the `Curl_creader_total_length(data) < 0`
  rejection under `CURLOPT_CRLF` lets `imap_perform_append` emit malformed `{-1}` literals.
-/
namespace CurlCodeCert.BugInjection.Historical.H12

/-- Historical buggy `imap_perform_append` model (pre-fix `CVE-2026-87864`). -/
def evalH12Buggy (_enableCrlf hasMailbox infilesizeKnown : Bool) (_infilesize : Nat) : Bool :=
  hasMailbox && infilesizeKnown

def h12WitnessEnableCrlf : Bool := true
def h12WitnessHasMailbox : Bool := true
def h12WitnessInfilesizeKnown : Bool := true
def h12WitnessInfilesize : Nat := 64

end CurlCodeCert.BugInjection.Historical.H12
