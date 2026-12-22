/-
  CurlCodeCert.Proofs.Imap — Pillar 5 Disjoint Proofs (H12)
  Consumes `ConstellationCore.ByteSec.{clTeExclusive_rejects_dual_framing,
  sliceInBounds_sound, frameBoundOk_sound}`.
  Pure-Init Lean 4.37.0 (axioms strictly <= {propext}).
-/
import Vendor.ConstellationCoreSingle
import CurlCodeCert.Spec.SecuritySpec
import CurlCodeCert.Spec.Imap

namespace CurlCodeCert.Proofs.Imap

open ConstellationCore.ByteSec
open CurlCodeCert.Spec
open CurlCodeCert.Spec.Imap

private theorem bool_and_left {a b : Bool} (h : (a && b) = true) : a = true := by
  cases a with
  | true => rfl
  | false => exact Bool.noConfusion h

private theorem bool_and_right {a b : Bool} (h : (a && b) = true) : b = true := by
  cases a with
  | true => exact h
  | false => exact Bool.noConfusion h

/-! ### H12 (`CVE-2026-87864`): IMAP `APPEND` CRLF / Known-Length Proofs -/

/-- Whenever `enableCrlf = true` and `0 < infilesize`, `creaderTotalLength` yields `-1`. -/
theorem creaderTotalLength_neg_of_crlf (infilesizeKnown : Bool) (infilesize : Nat)
    (hpos : 0 < infilesize) :
    creaderTotalLength true infilesizeKnown infilesize = (-1 : Int) := by
  unfold creaderTotalLength
  rw [decide_eq_true hpos]
  cases infilesizeKnown <;> rfl

/-- Mutual-exclusion bridge to `ConstellationCore.ByteSec.clTeExclusive_rejects_dual_framing`:
    an accepted IMAP APPEND cannot simultaneously activate non-empty CRLF expansion and fixed literal framing. -/
theorem evalH12_rejects_dual_crlf_literal (enableCrlf hasMailbox infilesizeKnown : Bool)
    (infilesize : Nat)
    (hok : evalH12 enableCrlf hasMailbox infilesizeKnown infilesize = true) :
    ¬((enableCrlf && decide (0 < infilesize)) = true ∧ true = true) := by
  unfold evalH12 imapLiteralFramingExclusive at hok
  have hexcl : clTeExclusive (enableCrlf && decide (0 < infilesize)) true = true :=
    bool_and_right (bool_and_left hok)
  exact clTeExclusive_rejects_dual_framing (enableCrlf && decide (0 < infilesize)) true hexcl

/-- Every accepted IMAP APPEND has a strictly non-negative exact literal byte length. -/
theorem evalH12_implies_nonneg_length (enableCrlf hasMailbox infilesizeKnown : Bool)
    (infilesize : Nat)
    (hok : evalH12 enableCrlf hasMailbox infilesizeKnown infilesize = true) :
    (0 : Int) ≤ creaderTotalLength enableCrlf infilesizeKnown infilesize ∧
    creaderTotalLength enableCrlf infilesizeKnown infilesize = (infilesize : Int) := by
  unfold evalH12 at hok
  have hlen : decide ((0 : Int) ≤ creaderTotalLength enableCrlf infilesizeKnown infilesize) = true :=
    bool_and_right hok
  have hnonneg : (0 : Int) ≤ creaderTotalLength enableCrlf infilesizeKnown infilesize :=
    of_decide_eq_true hlen
  have hnoActiveCrlf : (enableCrlf && decide (0 < infilesize)) = false := by
    cases hact : (enableCrlf && decide (0 < infilesize)) with
    | false => rfl
    | true =>
      have hcontra := evalH12_rejects_dual_crlf_literal enableCrlf hasMailbox infilesizeKnown infilesize hok
      exact False.elim (hcontra ⟨hact, rfl⟩)
  have hknown : infilesizeKnown = true := by
    cases hk : infilesizeKnown with
    | true => rfl
    | false =>
      unfold creaderTotalLength at hnonneg
      rw [hk] at hnonneg
      exact False.elim (Int.not_le.mpr (by decide : (-1 : Int) < 0) hnonneg)
  unfold creaderTotalLength
  rw [hknown, hnoActiveCrlf]
  exact ⟨Int.natCast_nonneg infilesize, rfl⟩

/-- Bridge to `ConstellationCore.ByteSec.{sliceInBounds_sound, frameBoundOk_sound}`:
    a bounded accepted IMAP literal fits cleanly inside `maxLiteral` with no window overflow. -/
theorem evalH12_literal_window_safe (infilesize maxLiteral : Nat)
    (hbound : frameBoundOk infilesize infilesize maxLiteral = true) :
    noOverflowWindow 0 infilesize maxLiteral := by
  have hfb := frameBoundOk_sound infilesize infilesize maxLiteral hbound
  apply sliceInBounds_sound 0 infilesize maxLiteral
  unfold sliceInBounds
  rw [Nat.zero_add]
  exact decide_eq_true hfb.2.2

/-- Exact closed form of `evalH12` matching `lib/imap.c:849,858-861,894-901` and `lib/sendf.c:1147-1156`. -/
theorem evalH12_eq_formula (enableCrlf hasMailbox infilesizeKnown : Bool) (infilesize : Nat) :
    evalH12 enableCrlf hasMailbox infilesizeKnown infilesize =
      (hasMailbox && !(enableCrlf && decide (0 < infilesize)) && infilesizeKnown) := by
  unfold evalH12 imapLiteralFramingExclusive clTeExclusive creaderTotalLength
  cases hasMailbox <;> cases enableCrlf <;> cases infilesizeKnown <;> cases infilesize <;> first
    | rfl
    | (have hnn : (0 : Int) ≤ ((_ : Nat) : Int) := Int.natCast_nonneg _;
       simp [hnn])

/-- Headline H12 soundness theorem: `evalH12` satisfies Tier-1 `ImapCrlfKnownLengthRequired`. -/
theorem evalH12_satisfies_spec : ImapCrlfKnownLengthRequired evalH12 := by
  intro enableCrlf hasMailbox infilesizeKnown infilesize
  constructor
  · intro hfail
    rw [evalH12_eq_formula]
    cases hfail with
    | inl hc =>
      rw [hc.1, decide_eq_true hc.2]
      cases hasMailbox <;> rfl
    | inr hrest =>
      cases hrest with
      | inl hm =>
        rw [hm]
        rfl
      | inr hk =>
        rw [hk]
        cases hasMailbox <;> cases enableCrlf <;> cases infilesize <;> rfl
  · intro hok _ _
    rw [evalH12_eq_formula]
    cases hok with
    | inl hc =>
      rw [hc]
      rfl
    | inr hz =>
      rw [hz]
      cases enableCrlf <;> rfl

end CurlCodeCert.Proofs.Imap
