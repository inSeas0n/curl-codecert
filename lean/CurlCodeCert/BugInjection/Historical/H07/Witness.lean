/-
  CurlCodeCert.BugInjection.Historical.H07.Witness
  CVE-2026-80255 (`lib/cookie.c:605-663`): omitting the `got_tab` + `bad_octets` sanitizer
  allows control bytes and embedded tabs inside cookie names/values.
-/
import CurlCodeCert.Spec.CookieHsts

namespace CurlCodeCert.BugInjection.Historical.H07

open CurlCodeCert.Spec.CookieHsts

/-- Historical buggy `parse_cookie_header` model (pre-fix `CVE-2026-80255`):
    accepts non-empty cookie names without rejecting embedded tabs or control octets. -/
def evalH07Buggy (nameBytes _valBytes : List Nat) (hasSecureAttr secureOrigin : Bool) : Bool :=
  let nonEmpty :=
    match skipLeadingBlanks nameBytes with
    | [] => false
    | _ :: _ => true
  nonEmpty && (!hasSecureAttr || secureOrigin)

/-- Witness: `"a\tb=1"` (`[97, 9, 98]` name with embedded HTAB, `[49]` value). -/
def h07WitnessNameBytes : List Nat := [97, 9, 98]
def h07WitnessValBytes : List Nat := [49]
def h07WitnessHasSecureAttr : Bool := false
def h07WitnessSecureOrigin : Bool := true

end CurlCodeCert.BugInjection.Historical.H07
