/-
  CurlCodeCert.BugInjection.Historical.H02.Witness
  CVE-2026-111954 (`lib/transfer.c:582-583`): omitting `data->req.rewind_read = FALSE`
  in `Curl_pretransfer` causes subsequent PUT uploads to fail/UAF after a prior redirect failure.
-/
namespace CurlCodeCert.BugInjection.Historical.H02

/-- Historical buggy `Curl_pretransfer` model (pre-fix `CVE-2026-111954`). -/
def evalH02Buggy (priorRedirectFail : Bool) (uploadBodyLen : Nat)
    (isPut serverStatusOk : Bool) : Bool :=
  serverStatusOk && !(priorRedirectFail && isPut && decide (0 < uploadBodyLen))

def h02WitnessPriorRedirectFail : Bool := true
def h02WitnessUploadBodyLen : Nat := 128
def h02WitnessIsPut : Bool := true
def h02WitnessServerStatusOk : Bool := true

end CurlCodeCert.BugInjection.Historical.H02
