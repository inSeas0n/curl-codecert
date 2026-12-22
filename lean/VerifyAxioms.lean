/-
  VerifyAxioms — Exhaustive Per-Theorem Axiom Audit
  Prints kernel axioms for 100% of project-owned public theorems in `CurlCodeCert`.
  Every single theorem MUST have axioms strictly <= {propext}
  (0 Classical.choice, 0 Quot.sound, 0 sorryAx, 0 native_decide).
-/
import CurlCodeCert

-- Pillar 1: CurlCodeCert.Proofs.Memory (14 theorems)
#print axioms CurlCodeCert.Proofs.Memory.mimeHandle_inv_preserved
#print axioms CurlCodeCert.Proofs.Memory.mimeHandle_all_reachable_no_dangling
#print axioms CurlCodeCert.Proofs.Memory.mimeHandle_epoch_mono
#print axioms CurlCodeCert.Proofs.Memory.mimeHandle_no_epoch_rollback
#print axioms CurlCodeCert.Proofs.Memory.evalH01_eq_formula
#print axioms CurlCodeCert.Proofs.Memory.evalH01_satisfies_spec
#print axioms CurlCodeCert.Proofs.Memory.rewind_inv_preserved
#print axioms CurlCodeCert.Proofs.Memory.rewind_all_reachable_clean
#print axioms CurlCodeCert.Proofs.Memory.rewind_epoch_no_rollback
#print axioms CurlCodeCert.Proofs.Memory.evalH02_satisfies_spec
#print axioms CurlCodeCert.Proofs.Memory.mimeFreeIterRun_preserves_stack
#print axioms CurlCodeCert.Proofs.Memory.iterativeStack_within_budget
#print axioms CurlCodeCert.Proofs.Memory.evalH03_satisfies_spec
#print axioms CurlCodeCert.Proofs.Memory.evalH03_batch_depths_sound

-- Pillar 2: CurlCodeCert.Proofs.Auth (12 theorems)
#print axioms CurlCodeCert.Proofs.Auth.evalH04_blocks_cross_origin_redirect
#print axioms CurlCodeCert.Proofs.Auth.evalH04_allows_authorized_target
#print axioms CurlCodeCert.Proofs.Auth.evalH04_satisfies_spec
#print axioms CurlCodeCert.Proofs.Auth.evalH04_redirect_batch_blocked
#print axioms CurlCodeCert.Proofs.Auth.proxyCred_inv_preserved
#print axioms CurlCodeCert.Proofs.Auth.proxyCred_all_reachable_consistent
#print axioms CurlCodeCert.Proofs.Auth.proxyCred_epoch_no_rollback
#print axioms CurlCodeCert.Proofs.Auth.setProxyUserPwd_clears_stale_password
#print axioms CurlCodeCert.Proofs.Auth.evalH05_satisfies_spec
#print axioms CurlCodeCert.Proofs.Auth.digestFlushStale_clears_on_mismatch
#print axioms CurlCodeCert.Proofs.Auth.digest_flushCount_no_rollback
#print axioms CurlCodeCert.Proofs.Auth.evalH06_satisfies_spec

-- Pillar 3: CurlCodeCert.Proofs.CookieHsts (9 theorems)
#print axioms CurlCodeCert.Proofs.CookieHsts.scanCookieField_rejects_ctl
#print axioms CurlCodeCert.Proofs.CookieHsts.evalH07_implies_noCtlHeader
#print axioms CurlCodeCert.Proofs.CookieHsts.evalH07_accepted_bytes_ctl_and_crlf_free
#print axioms CurlCodeCert.Proofs.CookieHsts.evalH07_and_headerSanitized_reject_crlf
#print axioms CurlCodeCert.Proofs.CookieHsts.scanCookieField_rejects_embedded_tab
#print axioms CurlCodeCert.Proofs.CookieHsts.evalH07_satisfies_spec
#print axioms CurlCodeCert.Proofs.CookieHsts.hstsEntryMatches_exact_separates_subdomain
#print axioms CurlCodeCert.Proofs.CookieHsts.evalH08_satisfies_spec
#print axioms CurlCodeCert.Proofs.CookieHsts.evalH08_batch_subdomains_preserved

-- Pillar 4: CurlCodeCert.Proofs.Tls (12 theorems)
#print axioms CurlCodeCert.Proofs.Tls.peerKeyV3Eq_iff
#print axioms CurlCodeCert.Proofs.Tls.evalH09_separates_distinct_schemes
#print axioms CurlCodeCert.Proofs.Tls.evalH09_satisfies_spec
#print axioms CurlCodeCert.Proofs.Tls.evalH10_pinned_rejects_missing_cert
#print axioms CurlCodeCert.Proofs.Tls.evalH10_pinned_rejects_mismatch
#print axioms CurlCodeCert.Proofs.Tls.evalH10_satisfies_spec
#print axioms CurlCodeCert.Proofs.Tls.evalH11_forbids_cleartext_downgrade
#print axioms CurlCodeCert.Proofs.Tls.poolReuse_inv_preserved
#print axioms CurlCodeCert.Proofs.Tls.poolReuse_all_reachable_zero_downgrades
#print axioms CurlCodeCert.Proofs.Tls.poolReuse_attempts_no_rollback
#print axioms CurlCodeCert.Proofs.Tls.evalH11_satisfies_spec
#print axioms CurlCodeCert.Proofs.Tls.evalH11_batch_requireTls_blocks_cleartext

-- Pillar 5: CurlCodeCert.Proofs.Imap (6 theorems)
#print axioms CurlCodeCert.Proofs.Imap.creaderTotalLength_neg_of_crlf
#print axioms CurlCodeCert.Proofs.Imap.evalH12_rejects_dual_crlf_literal
#print axioms CurlCodeCert.Proofs.Imap.evalH12_implies_nonneg_length
#print axioms CurlCodeCert.Proofs.Imap.evalH12_literal_window_safe
#print axioms CurlCodeCert.Proofs.Imap.evalH12_eq_formula
#print axioms CurlCodeCert.Proofs.Imap.evalH12_satisfies_spec

-- Compositional: CurlCodeCert.Proofs.Compositional (7 theorems)
#print axioms CurlCodeCert.Proofs.Compositional.pillar1_memory_sound
#print axioms CurlCodeCert.Proofs.Compositional.pillar2_auth_sound
#print axioms CurlCodeCert.Proofs.Compositional.pillar3_cookie_hsts_sound
#print axioms CurlCodeCert.Proofs.Compositional.pillar4_tls_sound
#print axioms CurlCodeCert.Proofs.Compositional.pillar5_imap_sound
#print axioms CurlCodeCert.Proofs.Compositional.allTwelveCurlInvariants_sound
#print axioms CurlCodeCert.Proofs.Compositional.compositional_verdicts_certified

-- BugInjection Historical NonVacuity & Disproofs (48 theorems)
#print axioms CurlCodeCert.BugInjection.Historical.H01.h01_patched_satisfies_spec
#print axioms CurlCodeCert.BugInjection.Historical.H01.h01_witness_safe
#print axioms CurlCodeCert.BugInjection.Historical.H01.h01_buggy_violates_witness
#print axioms CurlCodeCert.BugInjection.Historical.H01.h01_buggy_disproof
#print axioms CurlCodeCert.BugInjection.Historical.H02.h02_patched_satisfies_spec
#print axioms CurlCodeCert.BugInjection.Historical.H02.h02_witness_safe
#print axioms CurlCodeCert.BugInjection.Historical.H02.h02_buggy_violates_witness
#print axioms CurlCodeCert.BugInjection.Historical.H02.h02_buggy_disproof
#print axioms CurlCodeCert.BugInjection.Historical.H03.h03_patched_satisfies_spec
#print axioms CurlCodeCert.BugInjection.Historical.H03.h03_witness_safe
#print axioms CurlCodeCert.BugInjection.Historical.H03.h03_buggy_violates_witness
#print axioms CurlCodeCert.BugInjection.Historical.H03.h03_buggy_disproof
#print axioms CurlCodeCert.BugInjection.Historical.H04.h04_patched_satisfies_spec
#print axioms CurlCodeCert.BugInjection.Historical.H04.h04_witness_safe
#print axioms CurlCodeCert.BugInjection.Historical.H04.h04_buggy_violates_witness
#print axioms CurlCodeCert.BugInjection.Historical.H04.h04_buggy_disproof
#print axioms CurlCodeCert.BugInjection.Historical.H05.h05_patched_satisfies_spec
#print axioms CurlCodeCert.BugInjection.Historical.H05.h05_witness_safe
#print axioms CurlCodeCert.BugInjection.Historical.H05.h05_buggy_violates_witness
#print axioms CurlCodeCert.BugInjection.Historical.H05.h05_buggy_disproof
#print axioms CurlCodeCert.BugInjection.Historical.H06.h06_patched_satisfies_spec
#print axioms CurlCodeCert.BugInjection.Historical.H06.h06_witness_safe
#print axioms CurlCodeCert.BugInjection.Historical.H06.h06_buggy_violates_witness
#print axioms CurlCodeCert.BugInjection.Historical.H06.h06_buggy_disproof
#print axioms CurlCodeCert.BugInjection.Historical.H07.h07_patched_satisfies_spec
#print axioms CurlCodeCert.BugInjection.Historical.H07.h07_witness_safe
#print axioms CurlCodeCert.BugInjection.Historical.H07.h07_buggy_violates_witness
#print axioms CurlCodeCert.BugInjection.Historical.H07.h07_buggy_disproof
#print axioms CurlCodeCert.BugInjection.Historical.H08.h08_patched_satisfies_spec
#print axioms CurlCodeCert.BugInjection.Historical.H08.h08_witness_safe
#print axioms CurlCodeCert.BugInjection.Historical.H08.h08_buggy_violates_witness
#print axioms CurlCodeCert.BugInjection.Historical.H08.h08_buggy_disproof
#print axioms CurlCodeCert.BugInjection.Historical.H09.h09_patched_satisfies_spec
#print axioms CurlCodeCert.BugInjection.Historical.H09.h09_witness_safe
#print axioms CurlCodeCert.BugInjection.Historical.H09.h09_buggy_violates_witness
#print axioms CurlCodeCert.BugInjection.Historical.H09.h09_buggy_disproof
#print axioms CurlCodeCert.BugInjection.Historical.H10.h10_patched_satisfies_spec
#print axioms CurlCodeCert.BugInjection.Historical.H10.h10_witness_safe
#print axioms CurlCodeCert.BugInjection.Historical.H10.h10_buggy_violates_witness
#print axioms CurlCodeCert.BugInjection.Historical.H10.h10_buggy_disproof
#print axioms CurlCodeCert.BugInjection.Historical.H11.h11_patched_satisfies_spec
#print axioms CurlCodeCert.BugInjection.Historical.H11.h11_witness_safe
#print axioms CurlCodeCert.BugInjection.Historical.H11.h11_buggy_violates_witness
#print axioms CurlCodeCert.BugInjection.Historical.H11.h11_buggy_disproof
#print axioms CurlCodeCert.BugInjection.Historical.H12.h12_patched_satisfies_spec
#print axioms CurlCodeCert.BugInjection.Historical.H12.h12_witness_safe
#print axioms CurlCodeCert.BugInjection.Historical.H12.h12_buggy_violates_witness
#print axioms CurlCodeCert.BugInjection.Historical.H12.h12_buggy_disproof

-- BugInjection Aggregate (1 theorem)
#print axioms CurlCodeCert.BugInjection.allTwelveHistoricalBugsDisproved
