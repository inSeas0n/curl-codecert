/-
  CurlCodeCert.Proofs.Auth — Pillar 2 Disjoint Proofs (H04, H05, H06)
  Consumes `ConstellationCore.Protocol.{inv_holds_all_reachable, epoch_no_rollback}`
  and `ConstellationCore.CertComb.checkAll_sound`.
  Pure-Init Lean 4.37.0 (axioms strictly <= {propext}).
-/
import Vendor.ConstellationCoreSingle
import CurlCodeCert.Spec.SecuritySpec
import CurlCodeCert.Spec.Auth

namespace CurlCodeCert.Proofs.Auth

open ConstellationCore.Protocol
open ConstellationCore.CertComb
open CurlCodeCert.Spec
open CurlCodeCert.Spec.Auth

/-! ### H04 (`CVE-2026-3783`): OAuth Bearer Cross-Origin Redirect Proofs -/

/-- When `statusCode ≠ 200`, `sameHostRedirect = false`, and `unrestrictedAuth = false`,
    `evalH04` strictly blocks transmitting the Bearer token. -/
theorem evalH04_blocks_cross_origin_redirect (hasBearerToken : Bool) (statusCode : Nat)
    (hne : statusCode ≠ 200) :
    evalH04 false false hasBearerToken statusCode = false := by
  unfold evalH04 bearerAllowedOnTarget
  have hbeq : Nat.beq statusCode 200 = false := by
    cases hb : Nat.beq statusCode 200 with
    | false => rfl
    | true => exact False.elim (hne (Nat.eq_of_beq_eq_true hb))
  rw [hbeq]
  cases hasBearerToken <;> rfl

/-- Same-host redirects and explicit `CURLOPT_UNRESTRICTED_AUTH` preserve Bearer auth. -/
theorem evalH04_allows_authorized_target (sameHostRedirect unrestrictedAuth : Bool)
    (statusCode : Nat)
    (hok : statusCode = 200 ∨ sameHostRedirect = true ∨ unrestrictedAuth = true) :
    evalH04 sameHostRedirect unrestrictedAuth true statusCode = true := by
  unfold evalH04 bearerAllowedOnTarget
  cases hok with
  | inl h200 =>
    rw [h200]
    rfl
  | inr hrest =>
    cases hrest with
    | inl hsame =>
      rw [hsame]
      cases Nat.beq statusCode 200 <;> rfl
    | inr hunr =>
      rw [hunr]
      cases Nat.beq statusCode 200 <;> cases sameHostRedirect <;> rfl

/-- Headline H04 soundness theorem: `evalH04` satisfies Tier-1 `BearerCrossOriginBlocked`. -/
theorem evalH04_satisfies_spec : BearerCrossOriginBlocked evalH04 := by
  intro sameHostRedirect unrestrictedAuth hasBearerToken statusCode
  refine ⟨?_, ?_, ?_⟩
  · intro hne _ _
    exact evalH04_blocks_cross_origin_redirect hasBearerToken statusCode hne
  · intro _
    rfl
  · intro _ hok
    exact evalH04_allows_authorized_target sameHostRedirect unrestrictedAuth statusCode hok

/-- Batch certification over HTTP redirect status codes (`301, 302, 303, 307, 308`). -/
theorem evalH04_redirect_batch_blocked (codes : List Nat)
    (h : checkAll (fun c => !evalH04 false false true c) codes = true) :
    ∀ c, c ∈ codes → evalH04 false false true c = false := by
  intro c hmem
  have hnot := checkAll_sound (fun x => !evalH04 false false true x) codes h c hmem
  cases hv : evalH04 false false true c with
  | false => rfl
  | true =>
    rw [hv] at hnot
    exact False.elim (Bool.noConfusion hnot)

/-! ### H05 (`CVE-2026-9079`): `CURLOPT_PROXYUSERPWD` Reset Proofs -/

/-- `proxyCredTransSys` maintains `hasPassword = true → hasUsername = true` across all reachable states. -/
theorem proxyCred_inv_preserved :
    InvPreserved proxyCredTransSys (fun s => s.hasPassword = true → s.hasUsername = true) := by
  constructor
  · intro s ⟨_, hp, _⟩ htrue
    rw [hp] at htrue
    exact False.elim (Bool.noConfusion htrue)
  · intro s _ _ hstep
    cases hstep with
    | setNull =>
      intro htrue
      exact False.elim (Bool.noConfusion htrue)
    | setUserOnly =>
      intro htrue
      exact False.elim (Bool.noConfusion htrue)
    | setUserAndPass =>
      intro _
      rfl

theorem proxyCred_all_reachable_consistent :
    ∀ s, Reachable proxyCredTransSys s → (s.hasPassword = true → s.hasUsername = true) :=
  inv_holds_all_reachable proxyCredTransSys _ proxyCred_inv_preserved

/-- Credential epochs increase strictly on every `CURLOPT_PROXYUSERPWD` update (anti-rollback). -/
theorem proxyCred_epoch_no_rollback {s0 s : ProxyCredState}
    (hr : ReachableFrom proxyCredTransSys s0 s) (hlt : s.credEpoch < s0.credEpoch) : False := by
  apply epoch_no_rollback proxyCredTransSys (fun st => st.credEpoch) _ hr hlt
  intro a b hstep
  cases hstep with
  | setNull => exact Nat.le_succ _
  | setUserOnly => exact Nat.le_succ _
  | setUserAndPass => exact Nat.le_succ _

/-- Setting a username-only or NULL `CURLOPT_PROXYUSERPWD` always clears `hasPassword`. -/
theorem setProxyUserPwd_clears_stale_password (s : ProxyCredState) (isNull setsUser setsPass : Bool)
    (hclear : isNull = true ∨ setsPass = false) :
    (setProxyUserPwdPatched s isNull setsUser setsPass).hasPassword = false := by
  unfold setProxyUserPwdPatched clearProxyCreds
  cases hclear with
  | inl hnull =>
    rw [hnull]
    rfl
  | inr hnopass =>
    rw [hnopass]
    cases isNull <;> rfl

/-- Headline H05 soundness theorem: `evalH05` satisfies Tier-1 `ProxyCredClearedOnReset`. -/
theorem evalH05_satisfies_spec : ProxyCredClearedOnReset evalH05 := by
  intro initHasPass secondSetsPass secondIsNull doSecondSet
  refine ⟨?_, ?_, ?_⟩
  · intro _ hclear
    unfold evalH05
    exact setProxyUserPwd_clears_stale_password _ secondIsNull (!secondIsNull) secondSetsPass hclear
  · intro _
    rfl
  · intro _ _ _
    rfl

/-! ### H06 (`CVE-2026-11856`): HTTP Digest State Flush Proofs -/

/-- Changing either `boundOriginId` or `boundCredsId` forces `digestFlushStale` to clear `hasNonce`. -/
theorem digestFlushStale_clears_on_mismatch (st : DigestCacheState)
    (nextOriginId nextCredsId : Nat)
    (hdiff : st.boundOriginId ≠ nextOriginId ∨ st.boundCredsId ≠ nextCredsId) :
    (digestFlushStale st nextOriginId nextCredsId).hasNonce = false := by
  unfold digestFlushStale
  cases hdiff with
  | inl horig =>
    have hbeq : Nat.beq st.boundOriginId nextOriginId = false := by
      cases hb : Nat.beq st.boundOriginId nextOriginId with
      | false => rfl
      | true => exact False.elim (horig (Nat.eq_of_beq_eq_true hb))
    rw [hbeq]
    rfl
  | inr hcred =>
    have hbeq : Nat.beq st.boundCredsId nextCredsId = false := by
      cases hb : Nat.beq st.boundCredsId nextCredsId with
      | false => rfl
      | true => exact False.elim (hcred (Nat.eq_of_beq_eq_true hb))
    rw [hbeq]
    cases Nat.beq st.boundOriginId nextOriginId <;> rfl

/-- `flushCount` never decreases across `digestTransSys` transitions. -/
theorem digest_flushCount_no_rollback {s0 s : DigestCacheState}
    (hr : ReachableFrom digestTransSys s0 s) (hlt : s.flushCount < s0.flushCount) : False := by
  apply epoch_no_rollback digestTransSys (fun st => st.flushCount) _ hr hlt
  intro a b hstep
  cases hstep with
  | outputFor o c =>
    unfold digestFlushStale
    dsimp only
    cases (!Nat.beq a.boundOriginId o || !Nat.beq a.boundCredsId c) with
    | true => exact Nat.le_succ _
    | false => exact Nat.le_refl _

/-- Headline H06 soundness theorem: `evalH06` satisfies Tier-1 `DigestStateFlushedOnOriginChange`. -/
theorem evalH06_satisfies_spec : DigestStateFlushedOnOriginChange evalH06 := by
  intro sameOrigin sameCreds initialDigest401
  constructor
  · intro hfail
    unfold evalH06 digestFlushStale
    cases hfail with
    | inl ho =>
      rw [ho]
      rfl
    | inr hrest =>
      cases hrest with
      | inl hc =>
        rw [hc]
        cases sameOrigin <;> rfl
      | inr hinit =>
        rw [hinit]
        cases sameOrigin <;> cases sameCreds <;> rfl
  · intro _ _ _
    rfl

end CurlCodeCert.Proofs.Auth
