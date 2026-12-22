/-
  CurlCodeCert.Proofs.CookieHsts — Pillar 3 Disjoint Proofs (H07, H08)
  Consumes `ConstellationCore.ByteSec.{noCtlHeader_sound, noCrLfInject_sound,
  noCtlHeader_implies_noCrLf, headerSanitized_rejects_smuggling}` and
  `ConstellationCore.CertComb.checkAll_sound`.
  Pure-Init Lean 4.37.0 (axioms strictly <= {propext}).
-/
import Vendor.ConstellationCoreSingle
import CurlCodeCert.Spec.SecuritySpec
import CurlCodeCert.Spec.CookieHsts

namespace CurlCodeCert.Proofs.CookieHsts

open ConstellationCore.ByteSec
open ConstellationCore.CertComb
open CurlCodeCert.Spec
open CurlCodeCert.Spec.CookieHsts

/-! ### Internal Constructive Helpers for `scanCookieFieldAux` (Zero Axioms) -/

private theorem bool_and_left {a b : Bool} (h : (a && b) = true) : a = true := by
  cases a with
  | true => rfl
  | false => exact Bool.noConfusion h

private theorem bool_and_right {a b : Bool} (h : (a && b) = true) : b = true := by
  cases a with
  | true => exact h
  | false => exact Bool.noConfusion h

private theorem bool_not_eq_true_iff_false {b : Bool} (h : (!b) = true) : b = false := by
  cases b with
  | false => rfl
  | true => exact Bool.noConfusion h

private theorem scanCookieFieldAux_bad_monotone (bs : List Nat) :
    ∀ gotTab hasNB, (scanCookieFieldAux gotTab true hasNB bs).1 = true := by
  induction bs with
  | nil =>
    intro _ _
    rfl
  | cons c cs ih =>
    intro gotTab hasNB
    unfold scanCookieFieldAux
    dsimp only
    have hbad :
        (if Nat.beq c 9 then true
         else if isHeaderCtl c then true
         else if gotTab && !Nat.beq c 32 then true
         else true) = true := by
      cases Nat.beq c 9 <;> cases isHeaderCtl c <;> cases gotTab <;> cases Nat.beq c 32 <;> rfl
    rw [hbad]
    exact ih _ _

private theorem isHeaderCtl_ne_9 {b : Nat} (h : isHeaderCtl b = true) : Nat.beq b 9 = false := by
  cases hb : Nat.beq b 9 with
  | false => rfl
  | true =>
    have h9 : b = 9 := Nat.eq_of_beq_eq_true hb
    rw [h9] at h
    exact False.elim (Bool.noConfusion h)

private theorem isHeaderCtl_not_blank {b : Nat} (h : isHeaderCtl b = true) :
    isBlankByte b = false := by
  unfold isBlankByte
  have hne9 : Nat.beq b 9 = false := isHeaderCtl_ne_9 h
  have hne32 : Nat.beq b 32 = false := by
    cases hb : Nat.beq b 32 with
    | false => rfl
    | true =>
      have h32 : b = 32 := Nat.eq_of_beq_eq_true hb
      rw [h32] at h
      exact False.elim (Bool.noConfusion h)
  rw [hne32, hne9]
  rfl

private theorem scanCookieFieldAux_ctl_sets_bad (bs : List Nat) :
    ∀ gotTab bad hasNB b, b ∈ bs → isHeaderCtl b = true →
      (scanCookieFieldAux gotTab bad hasNB bs).1 = true := by
  induction bs with
  | nil =>
    intro _ _ _ _ hmem _
    cases hmem
  | cons c cs ih =>
    intro gotTab bad hasNB b hmem hctl
    cases hmem with
    | head =>
      unfold scanCookieFieldAux
      dsimp only
      have hne9 : Nat.beq c 9 = false := isHeaderCtl_ne_9 hctl
      rw [hne9, hctl]
      exact scanCookieFieldAux_bad_monotone cs _ _
    | tail _ htl =>
      unfold scanCookieFieldAux
      exact ih _ _ _ b htl hctl

private theorem skipLeadingBlanks_preserves_ctl (bs : List Nat) (b : Nat)
    (hmem : b ∈ bs) (hctl : isHeaderCtl b = true) :
    b ∈ skipLeadingBlanks bs := by
  induction bs with
  | nil => cases hmem
  | cons c cs ih =>
    unfold skipLeadingBlanks
    cases hblk : isBlankByte c with
    | false => exact hmem
    | true =>
      cases hmem with
      | head =>
        have hnb := isHeaderCtl_not_blank hctl
        rw [hnb] at hblk
        exact False.elim (Bool.noConfusion hblk)
      | tail _ htl => exact ih htl

private theorem scanCookieFieldAux_gotTab_nonblank (bs : List Nat) :
    ∀ bad hasNB b, b ∈ bs → b ≠ 32 → b ≠ 9 →
      (scanCookieFieldAux true bad hasNB bs).1 = true := by
  induction bs with
  | nil =>
    intro _ _ _ hmem _ _
    cases hmem
  | cons c cs ih =>
    intro bad hasNB b hmem hne32 hne9
    cases hmem with
    | head =>
      unfold scanCookieFieldAux
      dsimp only
      have h9 : Nat.beq c 9 = false := by
        cases hb : Nat.beq c 9 with
        | false => rfl
        | true => exact False.elim (hne9 (Nat.eq_of_beq_eq_true hb))
      have h32 : Nat.beq c 32 = false := by
        cases hb : Nat.beq c 32 with
        | false => rfl
        | true => exact False.elim (hne32 (Nat.eq_of_beq_eq_true hb))
      rw [h9, h32]
      cases isHeaderCtl c with
      | true => exact scanCookieFieldAux_bad_monotone cs _ _
      | false => exact scanCookieFieldAux_bad_monotone cs _ _
    | tail _ htl =>
      unfold scanCookieFieldAux
      dsimp only
      have hgt : (if Nat.beq c 9 then true else true) = true := by
        cases Nat.beq c 9 <;> rfl
      rw [hgt]
      exact ih _ _ b htl hne32 hne9

private theorem scanCookieFieldAux_embedded_tab (p1 p2 : List Nat) (b : Nat)
    (hne32 : b ≠ 32) (hne9 : b ≠ 9) :
    ∀ gotTab bad hasNB,
      (scanCookieFieldAux gotTab bad hasNB (p1 ++ 9 :: b :: p2)).1 = true := by
  induction p1 with
  | nil =>
    intro gotTab bad hasNB
    show (scanCookieFieldAux gotTab bad hasNB (9 :: b :: p2)).1 = true
    unfold scanCookieFieldAux
    have h9 : Nat.beq 9 9 = true := rfl
    rw [h9]
    exact scanCookieFieldAux_gotTab_nonblank (b :: p2) bad _ b (List.Mem.head p2) hne32 hne9
  | cons c cs ih =>
    intro gotTab bad hasNB
    show (scanCookieFieldAux gotTab bad hasNB (c :: (cs ++ 9 :: b :: p2))).1 = true
    unfold scanCookieFieldAux
    exact ih _ _ _

private theorem skipLeadingBlanks_append_nonblank (p1 tail : List Nat) (a : Nat)
    (hne32 : a ≠ 32) (hne9 : a ≠ 9) :
    skipLeadingBlanks (p1 ++ a :: tail) = skipLeadingBlanks p1 ++ a :: tail := by
  induction p1 with
  | nil =>
    have hnb : isBlankByte a = false := by
      unfold isBlankByte
      have h32 : Nat.beq a 32 = false := by
        cases hb : Nat.beq a 32 with
        | false => rfl
        | true => exact False.elim (hne32 (Nat.eq_of_beq_eq_true hb))
      have h9 : Nat.beq a 9 = false := by
        cases hb : Nat.beq a 9 with
        | false => rfl
        | true => exact False.elim (hne9 (Nat.eq_of_beq_eq_true hb))
      rw [h32, h9]
      rfl
    show skipLeadingBlanks (a :: tail) = a :: tail
    unfold skipLeadingBlanks
    rw [hnb]
    rfl
  | cons c cs ih =>
    show skipLeadingBlanks (c :: (cs ++ a :: tail)) = skipLeadingBlanks (c :: cs) ++ a :: tail
    unfold skipLeadingBlanks
    cases isBlankByte c with
    | true => exact ih
    | false => rfl

/-! ### H07 (`CVE-2026-80255`): Cookie Byte Sanitization Proofs -/

/-- Any control byte (`isHeaderCtl b = true`) in `bs` causes `scanCookieField` to report `bad = true`. -/
theorem scanCookieField_rejects_ctl (bs : List Nat) (b : Nat)
    (hmem : b ∈ bs) (hctl : isHeaderCtl b = true) :
    (scanCookieField bs).1 = true :=
  scanCookieFieldAux_ctl_sets_bad (skipLeadingBlanks bs) false false false b
    (skipLeadingBlanks_preserves_ctl bs b hmem hctl) hctl

/-- Any cookie accepted by `evalH07` has `noCtlHeader = true` on both `nameBytes` and `valBytes`. -/
theorem evalH07_implies_noCtlHeader (nameBytes valBytes : List Nat)
    (hasSecureAttr secureOrigin : Bool)
    (hok : evalH07 nameBytes valBytes hasSecureAttr secureOrigin = true) :
    noCtlHeader nameBytes = true ∧ noCtlHeader valBytes = true := by
  unfold evalH07 at hok
  have h1 := bool_and_left hok
  have hvalGood : !(scanCookieField valBytes).1 = true := bool_and_right h1
  have h2 := bool_and_left h1
  have hnameGood : !(scanCookieField nameBytes).1 = true := bool_and_left h2
  have hnameFalse : (scanCookieField nameBytes).1 = false := bool_not_eq_true_iff_false hnameGood
  have hvalFalse : (scanCookieField valBytes).1 = false := bool_not_eq_true_iff_false hvalGood
  have hnoCtl : ∀ xs : List Nat, (scanCookieField xs).1 = false → noCtlHeader xs = true := by
    intro xs hbadFalse
    have hall : ∀ b, b ∈ xs → (!isHeaderCtl b) = true := by
      intro b hmem
      cases hc : isHeaderCtl b with
      | false => rfl
      | true =>
        have ht := scanCookieField_rejects_ctl xs b hmem hc
        rw [ht] at hbadFalse
        exact False.elim (Bool.noConfusion hbadFalse)
    induction xs with
    | nil => rfl
    | cons x tl ih =>
      show (!isHeaderCtl x && noCtlHeader tl) = true
      have hx : (!isHeaderCtl x) = true := hall x (List.Mem.head tl)
      have htl : noCtlHeader tl = true := by
        -- Prove directly by sub-induction using `hall`
        have hsub : ∀ ys : List Nat, (∀ y, y ∈ ys → (!isHeaderCtl y) = true) → noCtlHeader ys = true := by
          intro ys hy
          induction ys with
          | nil => rfl
          | cons hd rest ihr =>
            show (!isHeaderCtl hd && noCtlHeader rest) = true
            rw [hy hd (List.Mem.head rest), ihr (fun z hz => hy z (List.Mem.tail hd hz))]
            rfl
        exact hsub tl (fun z hz => hall z (List.Mem.tail x hz))
      rw [hx, htl]
      rfl
  exact ⟨hnoCtl nameBytes hnameFalse, hnoCtl valBytes hvalFalse⟩

/-- Direct bridge to `ConstellationCore.ByteSec.{noCtlHeader_sound, noCrLfInject_sound}`:
    every byte of an accepted cookie's name and value is free of ASCII CTL and CRLF bytes. -/
theorem evalH07_accepted_bytes_ctl_and_crlf_free (nameBytes valBytes : List Nat)
    (hasSecureAttr secureOrigin : Bool)
    (hok : evalH07 nameBytes valBytes hasSecureAttr secureOrigin = true) :
    (∀ b, b ∈ nameBytes → ¬((b < 32 ∧ b ≠ 9) ∨ b = 127) ∧ b ≠ 13 ∧ b ≠ 10) ∧
    (∀ b, b ∈ valBytes → ¬((b < 32 ∧ b ≠ 9) ∨ b = 127) ∧ b ≠ 13 ∧ b ≠ 10) := by
  have ⟨hn, hv⟩ := evalH07_implies_noCtlHeader nameBytes valBytes hasSecureAttr secureOrigin hok
  have hncrlf := noCtlHeader_implies_noCrLf nameBytes hn
  have hvcrlf := noCtlHeader_implies_noCrLf valBytes hv
  refine ⟨?_, ?_⟩
  · intro b hb
    have hctl := noCtlHeader_sound nameBytes hn b hb
    have hcr := noCrLfInject_sound nameBytes hncrlf b hb
    exact ⟨hctl, hcr.1, hcr.2⟩
  · intro b hb
    have hctl := noCtlHeader_sound valBytes hv b hb
    have hcr := noCrLfInject_sound valBytes hvcrlf b hb
    exact ⟨hctl, hcr.1, hcr.2⟩

/-- Direct bridge to `ConstellationCore.ByteSec.headerSanitized_rejects_smuggling`:
    CRLF-smuggled cookie names are simultaneously rejected by both `headerSanitized` and `evalH07`. -/
theorem evalH07_and_headerSanitized_reject_crlf (pfx sfx valBytes : List Nat)
    (hasSecureAttr secureOrigin : Bool) :
    headerSanitized (pfx ++ (13 :: 10 :: sfx)) = false ∧
    evalH07 (pfx ++ (13 :: 10 :: sfx)) valBytes hasSecureAttr secureOrigin = false := by
  refine ⟨headerSanitized_rejects_smuggling pfx sfx, ?_⟩
  have hmem : (13 : Nat) ∈ pfx ++ (13 :: 10 :: sfx) := by
    induction pfx with
    | nil => exact List.Mem.head (10 :: sfx)
    | cons hd _ ih => exact List.Mem.tail hd ih
  have hbad := scanCookieField_rejects_ctl (pfx ++ (13 :: 10 :: sfx)) 13 hmem (by decide)
  unfold evalH07
  dsimp only
  rw [hbad]
  rfl

private theorem list_append_assoc_zero (xs ys zs : List Nat) :
    (xs ++ ys) ++ zs = xs ++ (ys ++ zs) := by
  induction xs with
  | nil => rfl
  | cons hd tl ih =>
    show hd :: ((tl ++ ys) ++ zs) = hd :: (tl ++ (ys ++ zs))
    rw [ih]

/-- Embedded tabs between two non-blank bytes always trigger `scanCookieField.1 = true`. -/
theorem scanCookieField_rejects_embedded_tab (p1 p2 : List Nat) (a b : Nat)
    (ha32 : a ≠ 32) (ha9 : a ≠ 9) (hb32 : b ≠ 32) (hb9 : b ≠ 9) :
    (scanCookieField (p1 ++ a :: 9 :: b :: p2)).1 = true := by
  unfold scanCookieField
  rw [skipLeadingBlanks_append_nonblank p1 (9 :: b :: p2) a ha32 ha9]
  have hassoc :
      skipLeadingBlanks p1 ++ a :: 9 :: b :: p2 =
      (skipLeadingBlanks p1 ++ [a]) ++ 9 :: b :: p2 :=
    (list_append_assoc_zero (skipLeadingBlanks p1) [a] (9 :: b :: p2)).symm
  rw [hassoc]
  exact scanCookieFieldAux_embedded_tab (skipLeadingBlanks p1 ++ [a]) p2 b hb32 hb9 false false false

/-- Headline H07 soundness theorem: `evalH07` satisfies Tier-1 `CookieBytesSanitized`. -/
theorem evalH07_satisfies_spec : CookieBytesSanitized evalH07 := by
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_⟩
  · intro nameBytes valBytes hasSecureAttr secureOrigin b ⟨hmem, hctlProp⟩
    have hctl : isHeaderCtl b = true := decide_eq_true hctlProp
    unfold evalH07
    dsimp only
    cases hmem with
    | inl hn =>
      rw [scanCookieField_rejects_ctl nameBytes b hn hctl]
      rfl
    | inr hv =>
      rw [scanCookieField_rejects_ctl valBytes b hv hctl]
      cases (scanCookieField nameBytes).1 <;> cases (scanCookieField nameBytes).2 <;> rfl
  · intro p1 p2 a b valBytes hasSecureAttr secureOrigin ha32 ha9 hb32 hb9
    unfold evalH07
    dsimp only
    rw [scanCookieField_rejects_embedded_tab p1 p2 a b ha32 ha9 hb32 hb9]
    rfl
  · intro nameBytes p1 p2 a b hasSecureAttr secureOrigin ha32 ha9 hb32 hb9
    unfold evalH07
    dsimp only
    rw [scanCookieField_rejects_embedded_tab p1 p2 a b ha32 ha9 hb32 hb9]
    cases (scanCookieField nameBytes).1 <;> cases (scanCookieField nameBytes).2 <;> rfl
  · intro valBytes hasSecureAttr secureOrigin
    rfl
  · intro nameBytes valBytes
    unfold evalH07
    dsimp only
    cases (scanCookieField nameBytes).1 <;> cases (scanCookieField nameBytes).2 <;>
      cases (scanCookieField valBytes).1 <;> rfl
  · intro secureOrigin
    rfl

/-! ### H08 (`CVE-2026-87862`): HSTS Exact-Match Proofs -/

/-- Exact-match lookup (`allowSubdomainMatch = false`) never collides a distinct child host
    with a wildcard parent entry (`includeSubDomains = true`). -/
theorem hstsEntryMatches_exact_separates_subdomain (e : HstsEntry) (childHost : String)
    (hne : e.host ≠ childHost) :
    hstsEntryMatches e childHost true false = false := by
  unfold hstsEntryMatches
  have hd : decide (e.host = childHost) = false := decide_eq_false hne
  rw [hd]
  rfl

/-- Headline H08 soundness theorem: `evalH08` satisfies Tier-1 `HstsExactMatchPreserved`. -/
theorem evalH08_satisfies_spec : HstsExactMatchPreserved evalH08 := by
  intro parentSubdomains parentExpire childExpire nowTs childIsSubdomain childHostNonEmpty
  constructor
  · intro _ hlive
    unfold evalH08 hstsAddChildPatched
    have hnotle : decide (childExpire ≤ nowTs) = false :=
      decide_eq_false (Nat.not_le_of_gt hlive)
    rw [hnotle]
    cases childIsSubdomain <;> rfl
  · intro hfail
    unfold evalH08 hstsAddChildPatched
    cases hfail with
    | inl hempty =>
      rw [hempty]
      rfl
    | inr hexp =>
      rw [decide_eq_true hexp]
      cases childHostNonEmpty <;> rfl

/-- Batch HSTS preservation check via `ConstellationCore.CertComb.checkAll_sound`. -/
theorem evalH08_batch_subdomains_preserved (childExpires : List Nat) (parentExpire nowTs : Nat)
    (h : checkAll (fun exp => evalH08 true parentExpire exp nowTs true true) childExpires = true) :
    ∀ exp, exp ∈ childExpires → evalH08 true parentExpire exp nowTs true true = true :=
  checkAll_sound (fun exp => evalH08 true parentExpire exp nowTs true true) childExpires h

end CurlCodeCert.Proofs.CookieHsts
