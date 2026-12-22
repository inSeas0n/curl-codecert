/-
  CurlCodeCert.BugInjection.Historical.H08.Witness
  CVE-2026-87862 (`lib/hsts.c:496`): calling `hsts_check(h, host, hostlen, TRUE)` instead of
  `FALSE` collides a distinct subdomain entry with a live wildcard parent and silently drops it.
-/
namespace CurlCodeCert.BugInjection.Historical.H08

/-- Historical buggy `hsts_add_host_expire` model (pre-fix `CVE-2026-87862`). -/
def evalH08Buggy (parentSubdomains : Bool) (parentExpire childExpire nowTs : Nat)
    (childIsSubdomain childHostNonEmpty : Bool) : Bool :=
  if !childHostNonEmpty || decide (childExpire ≤ nowTs) then
    false
  else if childIsSubdomain then
    !(decide (nowTs < parentExpire) && parentSubdomains)
  else
    true

def h08WitnessParentSubdomains : Bool := true
def h08WitnessParentExpire : Nat := 1900000000
def h08WitnessChildExpire : Nat := 2000000000
def h08WitnessNowTs : Nat := 1700000000
def h08WitnessChildIsSubdomain : Bool := true
def h08WitnessChildHostNonEmpty : Bool := true

end CurlCodeCert.BugInjection.Historical.H08
