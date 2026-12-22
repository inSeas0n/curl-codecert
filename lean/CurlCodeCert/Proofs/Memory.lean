/-
  CurlCodeCert.Proofs.Memory — Pillar 1 Disjoint Proofs (H01, H02, H03)
  Consumes `ConstellationCore.Protocol.{TransSys, inv_holds_all_reachable, epoch_no_rollback}`,
  `ConstellationCore.ByteSec.sliceInBounds_sound`, and `ConstellationCore.CertComb.checkAll_sound`.
  Pure-Init Lean 4.37.0 (axioms strictly <= {propext}).
-/
import Vendor.ConstellationCoreSingle
import CurlCodeCert.Spec.SecuritySpec
import CurlCodeCert.Spec.Memory

namespace CurlCodeCert.Proofs.Memory

open ConstellationCore.Protocol
open ConstellationCore.ByteSec
open ConstellationCore.CertComb
open CurlCodeCert.Spec
open CurlCodeCert.Spec.Memory

/-! ### H01 (`CVE-2026-125700`): MIME Header Lifetime Proofs -/

/-- Replacing `CURLOPT_HTTPHEADER` always yields `mimeHdrEpoch = none` whenever `hasMimepost = true`,
    and preserves `mimeHandleNoDangling` across all transitions. -/
theorem mimeHandle_inv_preserved : InvPreserved mimeTransSys mimeHandleNoDangling := by
  constructor
  · intro s ⟨hm, n, heq⟩
    rw [heq]
    unfold mimeHandleNoDangling mimeHandleInit
    cases hm with
    | false => trivial
    | true =>
      cases hpos : decide (0 < n) with
      | false => trivial
      | true =>
        exact ⟨rfl, rfl, of_decide_eq_true hpos⟩
  · intro s s' hinv hstep
    cases hstep with
    | replaceWithNew =>
      unfold mimeHandleNoDangling setoptHttpHeaderPatched
      cases hm : s.hasMimepost with
      | true => trivial
      | false =>
        unfold mimeHandleNoDangling at hinv
        cases hme : s.mimeHdrEpoch with
        | none => trivial
        | some e =>
          rw [hme] at hinv
          rw [hm] at hinv
          exact False.elim (Bool.noConfusion hinv.1)
    | replaceWithNull =>
      unfold mimeHandleNoDangling setoptHttpHeaderPatched
      cases hm : s.hasMimepost with
      | true => trivial
      | false =>
        unfold mimeHandleNoDangling at hinv
        cases hme : s.mimeHdrEpoch with
        | none => trivial
        | some e =>
          rw [hme] at hinv
          rw [hm] at hinv
          exact False.elim (Bool.noConfusion hinv.1)
    | dupHandle =>
      exact hinv

/-- Every reachable handle state in `mimeTransSys` is free of dangling `mimepostp->userheaders`. -/
theorem mimeHandle_all_reachable_no_dangling :
    ∀ s, Reachable mimeTransSys s → mimeHandleNoDangling s :=
  inv_holds_all_reachable mimeTransSys mimeHandleNoDangling mimeHandle_inv_preserved

/-- Header generation epochs are strictly monotone across `mimeTransSys` steps. -/
theorem mimeHandle_epoch_mono : EpochMono mimeTransSys (fun s => s.headersEpoch) := by
  intro s s' hstep
  cases hstep with
  | replaceWithNew => exact Nat.le_succ _
  | replaceWithNull => exact Nat.le_succ _
  | dupHandle => exact Nat.le_refl _

/-- No reachable sequence of `CURLOPT_HTTPHEADER` / `duphandle` calls can roll back `headersEpoch`. -/
theorem mimeHandle_no_epoch_rollback {s0 s : MimeHandleState}
    (hr : ReachableFrom mimeTransSys s0 s) (hlt : s.headersEpoch < s0.headersEpoch) : False :=
  epoch_no_rollback mimeTransSys (fun st => st.headersEpoch) mimeHandle_epoch_mono hr hlt

/-- Exact closed form of `evalH01` matching `lib/setopt.c:1368-1371`. -/
theorem evalH01_eq_formula (hasMimepost : Bool) (initialHdrCount : Nat)
    (replaceHttpHeader replaceWithNull dupHandle : Bool) :
    evalH01 hasMimepost initialHdrCount replaceHttpHeader replaceWithNull dupHandle =
      (hasMimepost && decide (0 < initialHdrCount) && !replaceHttpHeader) := by
  unfold evalH01 mimeHandleInit setoptHttpHeaderPatched dupHandlePatched
  cases hasMimepost <;> cases hpos : decide (0 < initialHdrCount) <;>
    cases replaceHttpHeader <;> cases replaceWithNull <;> cases dupHandle <;> rfl

/-- Headline H01 soundness theorem: `evalH01` satisfies Tier-1 `MimeHeaderLifetimeSafe`. -/
theorem evalH01_satisfies_spec : MimeHeaderLifetimeSafe evalH01 := by
  intro hasMimepost initialHdrCount replaceHttpHeader replaceWithNull dupHandle
  constructor
  · intro _
    rw [evalH01_eq_formula]
    cases hasMimepost <;> cases decide (0 < initialHdrCount) <;> rfl
  · intro _ hpos _
    rw [evalH01_eq_formula, decide_eq_true hpos]
    rfl

/-! ### H02 (`CVE-2026-111954`): `Curl_pretransfer` Rewind Reset Proofs -/

/-- `rewindTransSys` preserves `rewindRead = false ∧ clientResetClean = true`. -/
theorem rewind_inv_preserved :
    InvPreserved rewindTransSys (fun s => s.rewindRead = false ∧ s.clientResetClean = true) := by
  constructor
  · intro _ hinit
    exact hinit
  · intro _ _ _ hstep
    cases hstep with
    | pretransfer => exact ⟨rfl, rfl⟩

/-- Every reachable state after `Curl_pretransfer` has cleared `rewind_read` and reset client readers. -/
theorem rewind_all_reachable_clean :
    ∀ s, Reachable rewindTransSys s → s.rewindRead = false ∧ s.clientResetClean = true :=
  inv_holds_all_reachable rewindTransSys _ rewind_inv_preserved

/-- `transferEpoch` increases monotonically across `rewindTransSys` transitions. -/
theorem rewind_epoch_no_rollback {s0 s : TransferRewindState}
    (hr : ReachableFrom rewindTransSys s0 s) (hlt : s.transferEpoch < s0.transferEpoch) : False := by
  apply epoch_no_rollback rewindTransSys (fun st => st.transferEpoch) _ hr hlt
  intro a b hstep
  cases hstep with
  | pretransfer => exact Nat.le_succ _

/-- Headline H02 soundness theorem: `evalH02` satisfies Tier-1 `RewindResetSafe`. -/
theorem evalH02_satisfies_spec : RewindResetSafe evalH02 := by
  intro priorRedirectFail uploadBodyLen isPut serverStatusOk
  unfold evalH02 runTransferAfterPretransfer pretransferPatched afterPriorTransfer
  cases serverStatusOk <;> rfl

/-! ### H03 (`CVE-2026-92391`): Iterative O(1)-Stack `curl_mime_free` Proofs -/

/-- `mimeFreeIterRun` preserves `maxStackFrames` across arbitrarily many loop iterations. -/
theorem mimeFreeIterRun_preserves_stack (steps : Nat) (st : MimeWorklistState) :
    (mimeFreeIterRun steps st).maxStackFrames = st.maxStackFrames := by
  induction steps generalizing st with
  | zero => rfl
  | succ k ih =>
    unfold mimeFreeIterRun
    rw [ih (mimeFreeIterStep st)]
    unfold mimeFreeIterStep
    cases st.remainingParts with
    | zero =>
      cases st.pendingSubtrees with
      | zero => rfl
      | succ _ => rfl
    | succ _ => rfl

/-- Any budget `stackLimitKib >= 16` accommodates the iterative O(1) frame (`1 <= stackLimitKib`)
    and satisfies `ConstellationCore.ByteSec.noOverflowWindow 0 1 stackLimitKib`. -/
theorem iterativeStack_within_budget (nestingDepth stackLimitKib : Nat)
    (hlim : minStackBudgetKib ≤ stackLimitKib) :
    noOverflowWindow 0 (iterativeStackUsedKib nestingDepth) stackLimitKib := by
  apply sliceInBounds_sound 0 (iterativeStackUsedKib nestingDepth) stackLimitKib
  unfold sliceInBounds iterativeStackUsedKib
  have h1 : 0 + 1 ≤ stackLimitKib := Nat.le_trans (by decide : 0 + 1 ≤ 16) hlim
  exact decide_eq_true h1

/-- Headline H03 soundness theorem: `evalH03` satisfies Tier-1 `IterativeMimeFreeBounded`. -/
theorem evalH03_satisfies_spec : IterativeMimeFreeBounded evalH03 := by
  intro nestingDepth stackLimitKib partCount nullMime
  constructor
  · intro _ hparts hlim
    unfold evalH03 stackFrameFitsBudget sliceInBounds iterativeStackUsedKib minStackBudgetKib
    have h1 : 0 + 1 ≤ stackLimitKib := Nat.le_trans (by decide : 0 + 1 ≤ 16) hlim
    rw [decide_eq_true hparts, decide_eq_true hlim, decide_eq_true h1]
    rfl
  · intro hfail
    unfold evalH03 minStackBudgetKib
    cases hfail with
    | inl hnull =>
      rw [hnull]
      rfl
    | inr hrest =>
      cases hrest with
      | inl hzero =>
        rw [hzero]
        cases nullMime <;> rfl
      | inr hsmall =>
        have hnf : decide (16 ≤ stackLimitKib) = false :=
          decide_eq_false (Nat.not_le_of_gt hsmall)
        rw [hnf]
        cases nullMime <;> cases decide (0 < partCount) <;> rfl

/-- Batch certification bridge using `ConstellationCore.CertComb.checkAll_sound`:
    if every depth in a stress list passes `evalH03`, every entry has valid non-null budget. -/
theorem evalH03_batch_depths_sound (depths : List Nat) (stackLimitKib partCount : Nat)
    (h : checkAll (fun d => evalH03 d stackLimitKib partCount false) depths = true) :
    ∀ d, d ∈ depths → evalH03 d stackLimitKib partCount false = true :=
  checkAll_sound (fun d => evalH03 d stackLimitKib partCount false) depths h

end CurlCodeCert.Proofs.Memory
