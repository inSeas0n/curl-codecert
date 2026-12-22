/-
  CurlCodeCert.Proofs.Tls — Pillar 4 Disjoint Proofs (H09, H10, H11)
  Consumes `ConstellationCore.Protocol.{inv_holds_all_reachable, epoch_no_rollback}`
  and `ConstellationCore.CertComb.checkAll_sound`.
  Pure-Init Lean 4.37.0 (axioms strictly <= {propext}).
-/
import Vendor.ConstellationCoreSingle
import CurlCodeCert.Spec.SecuritySpec
import CurlCodeCert.Spec.Tls

namespace CurlCodeCert.Proofs.Tls

open ConstellationCore.Protocol
open ConstellationCore.CertComb
open CurlCodeCert.Spec
open CurlCodeCert.Spec.Tls

private theorem bool_and_left {a b : Bool} (h : (a && b) = true) : a = true := by
  cases a with
  | true => rfl
  | false => exact Bool.noConfusion h

private theorem bool_and_right {a b : Bool} (h : (a && b) = true) : b = true := by
  cases a with
  | true => exact h
  | false => exact Bool.noConfusion h

/-! ### H09 (`CVE-2026-111950`): Scheme-Qualified TLS Session Cache Key Proofs -/

/-- `peerKeyV3Eq` is exact iff `scheme`, `host`, and `port` all match (axioms: `[propext]`). -/
theorem peerKeyV3Eq_iff (a b : SslPeerKeyV3) :
    peerKeyV3Eq a b = true ↔ a.scheme = b.scheme ∧ a.host = b.host ∧ a.port = b.port := by
  unfold peerKeyV3Eq
  constructor
  · intro h
    have hsh := bool_and_left h
    have hp := bool_and_right h
    have hs := bool_and_left hsh
    have hh := bool_and_right hsh
    exact ⟨of_decide_eq_true hs, of_decide_eq_true hh, Nat.eq_of_beq_eq_true hp⟩
  · intro ⟨hs, hh, hp⟩
    rw [decide_eq_true hs, decide_eq_true hh, hp]
    have hpb : Nat.beq b.port b.port = true := Nat.beq_refl b.port
    rw [hpb]
    rfl

/-- Distinct URL schemes (`https` vs `ftps`, `imaps` vs `smtps`, etc.) never collide in `KEY-V3`. -/
theorem evalH09_separates_distinct_schemes (schemeA schemeB hostA hostB : String)
    (portA portB : Nat) (hne : schemeA ≠ schemeB) :
    evalH09 schemeA schemeB hostA hostB portA portB = false := by
  unfold evalH09 peerKeyV3Eq buildPeerKeyV3
  have hd : decide (schemeA = schemeB) = false := decide_eq_false hne
  rw [hd]
  rfl

/-- Headline H09 soundness theorem: `evalH09` satisfies Tier-1 `TlsCacheKeyIncludesScheme`. -/
theorem evalH09_satisfies_spec : TlsCacheKeyIncludesScheme evalH09 := by
  intro schemeA schemeB hostA hostB portA portB
  exact ⟨evalH09_separates_distinct_schemes schemeA schemeB hostA hostB portA portB,
         peerKeyV3Eq_iff (buildPeerKeyV3 schemeA hostA portA) (buildPeerKeyV3 schemeB hostB portB)⟩

/-! ### H10 (`CVE-2026-80230`): Pinned Public Key Requires Peer Certificate Proofs -/

/-- Missing peer certificate with an active `CURLOPT_PINNEDPUBLICKEY` is unconditionally rejected,
    even when both `CURLOPT_SSL_VERIFYPEER = 0` and `CURLOPT_SSL_VERIFYHOST = 0`. -/
theorem evalH10_pinned_rejects_missing_cert (verifypeer verifyhost certMatchesHost certMatchesPin : Bool) :
    evalH10 false verifypeer verifyhost true certMatchesHost certMatchesPin = false := by
  unfold evalH10
  cases verifypeer <;> cases verifyhost <;> rfl

/-- Present peer certificate with mismatched pin is always rejected. -/
theorem evalH10_pinned_rejects_mismatch (verifypeer verifyhost certMatchesHost : Bool) :
    evalH10 true verifypeer verifyhost true certMatchesHost false = false := by
  unfold evalH10
  cases verifyhost <;> cases certMatchesHost <;> rfl

/-- Headline H10 soundness theorem: `evalH10` satisfies Tier-1 `PinnedKeyRequiresPeerCert`. -/
theorem evalH10_satisfies_spec : PinnedKeyRequiresPeerCert evalH10 := by
  intro verifypeer verifyhost certMatchesHost certMatchesPin
  refine ⟨evalH10_pinned_rejects_missing_cert verifypeer verifyhost certMatchesHost certMatchesPin,
          rfl, rfl,
          evalH10_pinned_rejects_mismatch verifypeer verifyhost certMatchesHost⟩

/-! ### H11 (`CVE-2026-4873`): Connection Reuse `require_tls` Enforcement Proofs -/

/-- No patched `evalH11` call ever admits a cleartext connection when `needleProtoSsl` or `useSsl >= 2`. -/
theorem evalH11_forbids_cleartext_downgrade
    (needleProtoSsl sslReuseAllowed sameFamily sslCfgMatch : Bool) (useSsl : Nat)
    (hreq : needleProtoSsl = true ∨ 2 ≤ useSsl) :
    evalH11 needleProtoSsl false sslReuseAllowed sameFamily sslCfgMatch useSsl = false := by
  unfold evalH11 requireTlsOfUseSsl curlUseSslControl
  cases hreq with
  | inl hssl =>
    rw [hssl]
    rfl
  | inr h2 =>
    cases needleProtoSsl with
    | true => rfl
    | false =>
      rw [decide_eq_true h2]
      rfl

/-- `poolReuseTransSys` maintains `downgradedCount = 0` across all reachable connection-pool states. -/
theorem poolReuse_inv_preserved :
    InvPreserved poolReuseTransSys (fun st => st.downgradedCount = 0) := by
  constructor
  · intro _ hinit
    exact hinit.1
  · intro st _ hzero hstep
    cases hstep with
    | check nSsl cSsl reuseOk famOk cfgOk uSsl =>
      unfold applyReuseDecision
      dsimp only
      rw [hzero]
      cases cSsl with
      | true => cases evalH11 nSsl true reuseOk famOk cfgOk uSsl <;> rfl
      | false =>
        cases nSsl with
        | true =>
          have hf := evalH11_forbids_cleartext_downgrade true reuseOk famOk cfgOk uSsl (Or.inl rfl)
          rw [hf]
          rfl
        | false =>
          cases hreq : requireTlsOfUseSsl uSsl with
          | false =>
            cases evalH11 false false reuseOk famOk cfgOk uSsl <;> rfl
          | true =>
            have h2 : 2 ≤ uSsl := of_decide_eq_true hreq
            have hf := evalH11_forbids_cleartext_downgrade false reuseOk famOk cfgOk uSsl (Or.inr h2)
            rw [hf]
            rfl

theorem poolReuse_all_reachable_zero_downgrades :
    ∀ st, Reachable poolReuseTransSys st → st.downgradedCount = 0 :=
  inv_holds_all_reachable poolReuseTransSys _ poolReuse_inv_preserved

/-- `reuseAttempts` never rolls back across `poolReuseTransSys` transitions. -/
theorem poolReuse_attempts_no_rollback {s0 s : PoolReuseState}
    (hr : ReachableFrom poolReuseTransSys s0 s) (hlt : s.reuseAttempts < s0.reuseAttempts) : False := by
  apply epoch_no_rollback poolReuseTransSys (fun st => st.reuseAttempts) _ hr hlt
  intro a b hstep
  cases hstep with
  | check _ _ _ _ _ _ => exact Nat.le_succ _

/-- Headline H11 soundness theorem: `evalH11` satisfies Tier-1 `ConnReuseEnforcesRequireTls`. -/
theorem evalH11_satisfies_spec : ConnReuseEnforcesRequireTls evalH11 := by
  intro sslReuseAllowed sameFamily sslCfgMatch useSsl
  refine ⟨?_, ?_, rfl, rfl⟩
  · intro h2
    exact evalH11_forbids_cleartext_downgrade false sslReuseAllowed sameFamily sslCfgMatch useSsl (Or.inr h2)
  · intro hlt
    unfold evalH11 requireTlsOfUseSsl curlUseSslControl
    rw [decide_eq_false (Nat.not_le_of_gt hlt)]
    rfl

/-- Batch certification over `CURLUSESSL_CONTROL (2)` and `CURLUSESSL_ALL (3)` levels. -/
theorem evalH11_batch_requireTls_blocks_cleartext (levels : List Nat)
    (h : checkAll (fun lvl => !evalH11 false false true true true lvl) levels = true) :
    ∀ lvl, lvl ∈ levels → evalH11 false false true true true lvl = false := by
  intro lvl hmem
  have hnot := checkAll_sound (fun x => !evalH11 false false true true true x) levels h lvl hmem
  cases hv : evalH11 false false true true true lvl with
  | false => rfl
  | true =>
    rw [hv] at hnot
    exact False.elim (Bool.noConfusion hnot)

end CurlCodeCert.Proofs.Tls
