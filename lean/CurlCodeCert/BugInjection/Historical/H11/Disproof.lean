/-
  CurlCodeCert.BugInjection.Historical.H11.Disproof
  Disproves Tier-1 `ConnReuseEnforcesRequireTls` for the historical CVE-2026-4873 buggy model.
-/
import CurlCodeCert.Spec.SecuritySpec
import CurlCodeCert.BugInjection.Historical.H11.Witness

namespace CurlCodeCert.BugInjection.Historical.H11

open CurlCodeCert.Spec

theorem h11_buggy_violates_witness :
    evalH11Buggy h11WitnessNeedleProtoSsl h11WitnessConnIsSsl h11WitnessSslReuseAllowed
      h11WitnessSameFamily h11WitnessSslCfgMatch h11WitnessUseSsl = true := rfl

theorem h11_buggy_disproof : ¬ ConnReuseEnforcesRequireTls evalH11Buggy := by
  intro hspec
  have hfalse :=
    (hspec h11WitnessSslReuseAllowed h11WitnessSameFamily
      h11WitnessSslCfgMatch h11WitnessUseSsl).1 (by decide)
  exact Bool.noConfusion (Eq.trans h11_buggy_violates_witness.symm hfalse)

end CurlCodeCert.BugInjection.Historical.H11
