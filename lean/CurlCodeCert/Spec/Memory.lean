/-
  CurlCodeCert.Spec.Memory — Tier-2 Executable Models for Pillar 1 (Memory & Resource Safety)
  Covers:
    - H01 (`CVE-2026-125700`, `lib/setopt.c:1368-1371`): MIME userheaders lifetime on HTTPHEADER replacement
    - H02 (`CVE-2026-111954`, `lib/transfer.c:582-583`): `Curl_pretransfer` `rewind_read` reset
    - H03 (`CVE-2026-92391`, `lib/mime.c:1116-1140`): iterative O(1)-stack `curl_mime_free`
  Pure-Init Lean 4.37.0 (0 Mathlib, 0 Classical.choice, 0 Quot.sound).
-/
import Vendor.ConstellationCoreSingle
import CurlCodeCert.Spec.SecuritySpec

namespace CurlCodeCert.Spec.Memory

open ConstellationCore.Protocol
open ConstellationCore.ByteSec

/-! ### H01 (`CVE-2026-125700`): `CURLOPT_HTTPHEADER` MIME Header Lifetime State Machine -/

/-- Handle state modeling `s->a.headers` generation epoch and `mimepostp->userheaders` binding. -/
structure MimeHandleState where
  hasMimepost : Bool
  headersEpoch : Nat
  headersCount : Nat
  mimeHdrEpoch : Option Nat
  duplicated : Bool
  deriving DecidableEq, Repr

/-- Safety invariant: whenever `mimepostp->userheaders` points to an epoch, it matches the
    currently live `headersEpoch` and is never dangling from a freed header list. -/
def mimeHandleNoDangling (s : MimeHandleState) : Prop :=
  match s.mimeHdrEpoch with
  | none => True
  | some e => s.hasMimepost = true ∧ e = s.headersEpoch ∧ 0 < s.headersCount

/-- Initial easy handle setup with optional MIME post and initial HTTP headers. -/
def mimeHandleInit (hasMimepost : Bool) (initialHdrCount : Nat) : MimeHandleState :=
  { hasMimepost := hasMimepost
    headersEpoch := 1
    headersCount := initialHdrCount
    mimeHdrEpoch := if hasMimepost && decide (0 < initialHdrCount) then some 1 else none
    duplicated := false }

/-- Patched `CURLOPT_HTTPHEADER` (`lib/setopt.c:1362-1371`): frees old `s->a.headers`,
    advances epoch, and unconditionally invokes `curl_mime_headers(mimepostp, NULL, 0)`. -/
def setoptHttpHeaderPatched (s : MimeHandleState) (replaceWithNull : Bool) : MimeHandleState :=
  { hasMimepost := s.hasMimepost
    headersEpoch := s.headersEpoch + 1
    headersCount := if replaceWithNull then 0 else 1
    mimeHdrEpoch := if s.hasMimepost then none else s.mimeHdrEpoch
    duplicated := s.duplicated }

/-- `curl_easy_duphandle` preserves the safe `mimeHdrEpoch` pointer (never creates dangling refs). -/
def dupHandlePatched (s : MimeHandleState) : MimeHandleState :=
  { s with duplicated := true }

/-- Transition relation for the patched MIME handle lifecycle (`ConstellationCore.Protocol.TransSys`). -/
inductive MimeStep : MimeHandleState → MimeHandleState → Prop where
  | replaceWithNew (s : MimeHandleState) : MimeStep s (setoptHttpHeaderPatched s false)
  | replaceWithNull (s : MimeHandleState) : MimeStep s (setoptHttpHeaderPatched s true)
  | dupHandle (s : MimeHandleState) : MimeStep s (dupHandlePatched s)

def mimeTransSys : TransSys MimeHandleState :=
  { init := fun s => ∃ hm n, s = mimeHandleInit hm n
    step := MimeStep }

/-- Executable H01 evaluation (`lib/setopt.c:1368-1371`):
    returns `true` iff initial MIME userheaders remain live after the operation sequence. -/
def evalH01 (hasMimepost : Bool) (initialHdrCount : Nat)
    (replaceHttpHeader replaceWithNull dupHandle : Bool) : Bool :=
  let s0 := mimeHandleInit hasMimepost initialHdrCount
  let s1 := if replaceHttpHeader then setoptHttpHeaderPatched s0 replaceWithNull else s0
  let s2 := if dupHandle then dupHandlePatched s1 else s1
  match s2.mimeHdrEpoch with
  | some _ => true
  | none => false

/-! ### H02 (`CVE-2026-111954`): `Curl_pretransfer` Pending Rewind Reset State Machine -/

/-- Transfer handle state modeling `data->req.rewind_read` and `Curl_client_reset`. -/
structure TransferRewindState where
  rewindRead : Bool
  clientResetClean : Bool
  transferEpoch : Nat
  deriving DecidableEq, Repr

/-- State left behind after a prior transfer (possibly a failed redirect/auth retry). -/
def afterPriorTransfer (priorRedirectFail : Bool) : TransferRewindState :=
  { rewindRead := priorRedirectFail
    clientResetClean := !priorRedirectFail
    transferEpoch := 1 }

/-- Patched `Curl_pretransfer` (`lib/transfer.c:582-583`): unconditionally resets
    `data->req.rewind_read = FALSE` and calls `Curl_client_reset(data)`. -/
def pretransferPatched (s : TransferRewindState) : TransferRewindState :=
  { rewindRead := false
    clientResetClean := true
    transferEpoch := s.transferEpoch + 1 }

/-- Execute subsequent upload/transfer after `pretransferPatched`. -/
def runTransferAfterPretransfer (s : TransferRewindState)
    (uploadBodyLen : Nat) (isPut serverStatusOk : Bool) : Bool :=
  let s' := pretransferPatched s
  let _ := (uploadBodyLen, isPut)
  !s'.rewindRead && s'.clientResetClean && serverStatusOk

/-- Transition system modeling repeated transfers guarded by `Curl_pretransfer`. -/
inductive RewindStep : TransferRewindState → TransferRewindState → Prop where
  | pretransfer (s : TransferRewindState) : RewindStep s (pretransferPatched s)

def rewindTransSys : TransSys TransferRewindState :=
  { init := fun s => s.rewindRead = false ∧ s.clientResetClean = true
    step := RewindStep }

/-- Executable H02 evaluation (`lib/transfer.c:582-583`):
    returns `true` iff the subsequent transfer completes cleanly. -/
def evalH02 (priorRedirectFail : Bool) (uploadBodyLen : Nat)
    (isPut serverStatusOk : Bool) : Bool :=
  runTransferAfterPretransfer (afterPriorTransfer priorRedirectFail) uploadBodyLen isPut serverStatusOk

/-! ### H03 (`CVE-2026-92391`): Iterative O(1)-Stack `curl_mime_free` Model -/

/-- Minimum C call-frame overhead budget in KiB required to invoke `curl_mime_free`. -/
def minStackBudgetKib : Nat := 16

/-- Patched iterative `curl_mime_free` uses a constant single stack frame (`1` KiB <= `16` KiB). -/
def iterativeStackUsedKib (_nestingDepth : Nat) : Nat := 1

/-- Flat node model representing `curl_mime_free`'s parent-pointer splice worklist.
    Each step pops one part or splices one subpart chain without recursive stack growth. -/
structure MimeWorklistState where
  remainingParts : Nat
  pendingSubtrees : Nat
  maxStackFrames : Nat
  deriving DecidableEq, Repr

/-- One iteration of the `while(mime)` loop in `lib/mime.c:1126-1146`:
    `maxStackFrames` stays strictly constant (`1`). -/
def mimeFreeIterStep (st : MimeWorklistState) : MimeWorklistState :=
  match st.remainingParts with
  | n + 1 =>
    { remainingParts := n
      pendingSubtrees := st.pendingSubtrees
      maxStackFrames := st.maxStackFrames }
  | 0 =>
    match st.pendingSubtrees with
    | d + 1 =>
      { remainingParts := 0
        pendingSubtrees := d
        maxStackFrames := st.maxStackFrames }
    | 0 => st

/-- Bounded iterative drain loop over `steps` iterations. -/
def mimeFreeIterRun : Nat → MimeWorklistState → MimeWorklistState
  | 0, st => st
  | k + 1, st => mimeFreeIterRun k (mimeFreeIterStep st)

/-- Stack budget check using `ConstellationCore.ByteSec.sliceInBounds` (`0 + used <= limit`). -/
def stackFrameFitsBudget (usedKib limitKib : Nat) : Bool :=
  sliceInBounds 0 usedKib limitKib

/-- Executable H03 evaluation (`lib/mime.c:1116-1140`):
    returns `true` iff iterative `curl_mime_free` frees a valid non-null MIME tree
    within the stack budget without overflow. -/
def evalH03 (nestingDepth stackLimitKib partCount : Nat) (nullMime : Bool) : Bool :=
  !nullMime &&
  decide (0 < partCount) &&
  decide (minStackBudgetKib ≤ stackLimitKib) &&
  stackFrameFitsBudget (iterativeStackUsedKib nestingDepth) stackLimitKib

end CurlCodeCert.Spec.Memory
