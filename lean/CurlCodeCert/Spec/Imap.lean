/-
  CurlCodeCert.Spec.Imap — Tier-2 Executable Model for Pillar 5 (IMAP Protocol Framing)
  Covers:
    - H12 (`CVE-2026-87864`, `lib/imap.c:849,891-901`): `imap_perform_append` requires known
      total upload length (`Curl_creader_total_length(data) >= 0`), rejecting CRLF conversion
      or unknown `infilesize` before emitting an IMAP literal `{N}`.
  Pure-Init Lean 4.37.0 (0 Mathlib, 0 Classical.choice, 0 Quot.sound).
-/
import Vendor.ConstellationCoreSingle
import CurlCodeCert.Spec.SecuritySpec

namespace CurlCodeCert.Spec.Imap

open ConstellationCore.ByteSec

/-- Models `Curl_creader_total_length(data)` (`lib/imap.c:894`, `lib/sendf.c:1147-1156`):
    returns `-1` (unknown length) whenever `infilesize` is unknown or `CURLOPT_CRLF` conversion
    is enabled on a non-empty upload (`infilesize > 0`, where `do_init_reader_stack` installs
    `cr-lineconv`); returns `(infilesize : Int)` otherwise (including `0`-byte uploads). -/
def creaderTotalLength (enableCrlf infilesizeKnown : Bool) (infilesize : Nat) : Int :=
  if !infilesizeKnown || (enableCrlf && decide (0 < infilesize)) then
    (-1 : Int)
  else
    (infilesize : Int)

/-- Mutual-exclusion check connecting active CRLF expansion (`enableCrlf && 0 < infilesize`)
    vs exact IMAP literal `{N}` framing via `ConstellationCore.ByteSec.clTeExclusive`. -/
def imapLiteralFramingExclusive (enableCrlf : Bool) (infilesize : Nat) : Bool :=
  clTeExclusive (enableCrlf && decide (0 < infilesize)) true

/-- Executable H12 evaluation (`lib/imap.c:849,858-861,894-901`, `lib/sendf.c:1147-1156`):
    returns `true` (`CURLE_OK`) iff a mailbox is present and `Curl_creader_total_length(data) >= 0`. -/
def evalH12 (enableCrlf hasMailbox infilesizeKnown : Bool) (infilesize : Nat) : Bool :=
  hasMailbox &&
  imapLiteralFramingExclusive enableCrlf infilesize &&
  decide ((0 : Int) ≤ creaderTotalLength enableCrlf infilesizeKnown infilesize)

end CurlCodeCert.Spec.Imap
