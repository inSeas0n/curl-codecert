/-
  CurlCodeCert.BugInjection.Historical.H09.Witness
  CVE-2026-111950 (`lib/vtls/vtls_scache.c:251-253`): pre-fix `KEY-V2` TLS session cache key
  omitted `peer->origin->scheme->name`, colliding distinct schemes on identical host:port.
-/
namespace CurlCodeCert.BugInjection.Historical.H09

/-- Historical buggy TLS session cache key matcher (pre-fix `CVE-2026-111950`, `KEY-V2`):
    ignores scheme and compares only host and port. -/
def evalH09Buggy (_schemeA _schemeB hostA hostB : String) (portA portB : Nat) : Bool :=
  decide (hostA = hostB) && Nat.beq portA portB

def h09WitnessSchemeA : String := "https"
def h09WitnessSchemeB : String := "ftps"
def h09WitnessHostA : String := "example.com"
def h09WitnessHostB : String := "example.com"
def h09WitnessPortA : Nat := 443
def h09WitnessPortB : Nat := 443

end CurlCodeCert.BugInjection.Historical.H09
