/-
  CurlCodeCert.BugInjection.Historical.H09.Disproof
  Disproves Tier-1 `TlsCacheKeyIncludesScheme` for the historical CVE-2026-111950 buggy model.
-/
import CurlCodeCert.Spec.SecuritySpec
import CurlCodeCert.BugInjection.Historical.H09.Witness

namespace CurlCodeCert.BugInjection.Historical.H09

open CurlCodeCert.Spec

theorem h09_buggy_violates_witness :
    evalH09Buggy h09WitnessSchemeA h09WitnessSchemeB
      h09WitnessHostA h09WitnessHostB h09WitnessPortA h09WitnessPortB = true := rfl

theorem h09_buggy_disproof : ¬ TlsCacheKeyIncludesScheme evalH09Buggy := by
  intro hspec
  have hfalse :=
    (hspec h09WitnessSchemeA h09WitnessSchemeB
      h09WitnessHostA h09WitnessHostB h09WitnessPortA h09WitnessPortB).1 (by decide)
  rw [h09_buggy_violates_witness] at hfalse
  exact Bool.noConfusion hfalse

end CurlCodeCert.BugInjection.Historical.H09
