/-
  CurlCodeCert.BugInjection.Historical.H06.Disproof
  Disproves Tier-1 `DigestStateFlushedOnOriginChange` for the historical CVE-2026-11856 buggy model.
-/
import CurlCodeCert.Spec.SecuritySpec
import CurlCodeCert.BugInjection.Historical.H06.Witness

namespace CurlCodeCert.BugInjection.Historical.H06

open CurlCodeCert.Spec

theorem h06_buggy_violates_witness :
    evalH06Buggy h06WitnessSameOrigin h06WitnessSameCreds h06WitnessInitialDigest401 = true := rfl

theorem h06_buggy_disproof : ¬ DigestStateFlushedOnOriginChange evalH06Buggy := by
  intro hspec
  have hfalse :=
    (hspec h06WitnessSameOrigin h06WitnessSameCreds h06WitnessInitialDigest401).1 (Or.inl rfl)
  rw [h06_buggy_violates_witness] at hfalse
  exact Bool.noConfusion hfalse

end CurlCodeCert.BugInjection.Historical.H06
