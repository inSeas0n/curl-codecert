/-
  CurlCodeCert.BugInjection.Historical.H05.Witness
  CVE-2026-9079 (`lib/setopt.c:1642-1643`): setting `CURLOPT_PROXYUSERPWD` a second time
  with a username-only string fails to clear the prior `STRING_PROXYPASSWORD`.
-/
namespace CurlCodeCert.BugInjection.Historical.H05

/-- Historical buggy `CURLOPT_PROXYUSERPWD` model (pre-fix `CVE-2026-9079`). -/
def evalH05Buggy (initHasPass secondSetsPass secondIsNull doSecondSet : Bool) : Bool :=
  if !doSecondSet then
    initHasPass
  else if secondIsNull then
    false
  else
    secondSetsPass || initHasPass

def h05WitnessInitHasPass : Bool := true
def h05WitnessSecondSetsPass : Bool := false
def h05WitnessSecondIsNull : Bool := false
def h05WitnessDoSecondSet : Bool := true

end CurlCodeCert.BugInjection.Historical.H05
