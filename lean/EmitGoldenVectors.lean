/-
  EmitGoldenVectors — Deterministic 144-Vector Golden Matrix Generator
  Computes every `expected_bit` live from the proved Lean 4.37.0 executable models
  `evalH01`..`evalH12` (12 vectors per CVE, strictly 6 ones and 6 zeros per CVE = 72/72).
  Outputs LF-normalized JSON to `../artifacts/golden_vectors.json` (or `--out <path>`).
-/
import CurlCodeCert

open CurlCodeCert.Spec.Memory
open CurlCodeCert.Spec.Auth
open CurlCodeCert.Spec.CookieHsts
open CurlCodeCert.Spec.Tls
open CurlCodeCert.Spec.Imap

namespace EmitGoldenVectors

private def boolJson (b : Bool) : String :=
  if b then "true" else "false"

private def hexDigit (n : Nat) : String :=
  match n % 16 with
  | 0 => "0" | 1 => "1" | 2 => "2" | 3 => "3"
  | 4 => "4" | 5 => "5" | 6 => "6" | 7 => "7"
  | 8 => "8" | 9 => "9" | 10 => "a" | 11 => "b"
  | 12 => "c" | 13 => "d" | 14 => "e" | _ => "f"

private def escapeChar (c : Char) : String :=
  let n := c.toNat
  if n == 34 then "\\\""
  else if n == 92 then "\\\\"
  else if n == 9 then "\\t"
  else if n == 10 then "\\n"
  else if n == 13 then "\\r"
  else if n < 32 || n == 127 then
    "\\u00" ++ hexDigit (n / 16) ++ hexDigit (n % 16)
  else
    String.singleton c

private def strJson (s : String) : String :=
  "\"" ++ String.join (s.toList.map escapeChar) ++ "\""

private def optStrJson : Option String → String
  | none => "null"
  | some s => strJson s

private def natListJson (xs : List Nat) : String :=
  "[" ++ String.intercalate ", " (xs.map toString) ++ "]"

private def byteToJsonEsc (b : Nat) : String :=
  if b == 34 then "\\\""
  else if b == 92 then "\\\\"
  else if b == 9 then "\\t"
  else if b == 10 then "\\n"
  else if b == 13 then "\\r"
  else if b < 32 || b == 127 then
    "\\u00" ++ hexDigit (b / 16) ++ hexDigit (b % 16)
  else
    String.singleton (Char.ofNat b)

private def cookieHeaderJson (nameBytes valBytes : List Nat) (hasSecure : Bool) : String :=
  let namePart := String.join (nameBytes.map byteToJsonEsc)
  let valPart := String.join (valBytes.map byteToJsonEsc)
  let secPart := if hasSecure then "; Secure" else ""
  "\"" ++ namePart ++ "=" ++ valPart ++ secPart ++ "\""

structure VectorRow where
  id : String
  bugId : String
  cve : String
  pillar : String
  label : String
  expectedBit : Nat
  inputsJson : String

private def bitOf (b : Bool) : Nat := if b then 1 else 0

private def h01Rows : List VectorRow :=
  let cases : List (String × String × Bool × Nat × Bool × Bool × Bool) := [
    ("H01-01", "single_hdr_no_replace_orig",       true,  1, false, false, false),
    ("H01-02", "two_hdrs_no_replace_orig",         true,  2, false, false, false),
    ("H01-03", "three_hdrs_no_replace_dup",        true,  3, false, false, true),
    ("H01-04", "single_hdr_no_replace_nullflag",   true,  1, false, true,  false),
    ("H01-05", "two_hdrs_no_replace_dup_nullflag", true,  2, false, true,  true),
    ("H01-06", "five_hdrs_no_replace_dup",         true,  5, false, false, true),
    ("H01-07", "cve_witness_replace_new_dup",      true,  2, true,  false, true),
    ("H01-08", "replace_with_null_dup",            true,  2, true,  true,  true),
    ("H01-09", "replace_with_new_orig",            true,  1, true,  false, false),
    ("H01-10", "replace_with_null_orig",           true,  4, true,  true,  false),
    ("H01-11", "no_mimepost_attached",             false, 2, false, false, false),
    ("H01-12", "zero_initial_headers_dup",         true,  0, false, false, true)
  ]
  cases.map fun (vid, lbl, hm, cnt, rep, repNull, dup) =>
    let b := evalH01 hm cnt rep repNull dup
    { id := vid, bugId := "H01", cve := "CVE-2026-125700", pillar := "memory", label := lbl
      expectedBit := bitOf b
      inputsJson :=
        "{\"has_mimepost\": " ++ boolJson hm ++
        ", \"initial_hdr_count\": " ++ toString cnt ++
        ", \"replace_http_header\": " ++ boolJson rep ++
        ", \"replace_with_null\": " ++ boolJson repNull ++
        ", \"dup_handle\": " ++ boolJson dup ++ "}" }

private def h02Rows : List VectorRow :=
  let cases : List (String × String × Bool × Nat × Bool × Bool) := [
    ("H02-01", "cve_witness_redirect_fail_put_128", true,  128,  true,  true),
    ("H02-02", "redirect_fail_put_1024",            true,  1024, true,  true),
    ("H02-03", "redirect_fail_put_16",              true,  16,   true,  true),
    ("H02-04", "redirect_fail_put_empty",           true,  0,    true,  true),
    ("H02-05", "redirect_fail_get_64",              true,  64,   false, true),
    ("H02-06", "clean_prior_put_256",               false, 256,  true,  true),
    ("H02-07", "redirect_fail_put_128_srv500",      true,  128,  true,  false),
    ("H02-08", "redirect_fail_put_512_srv500",      true,  512,  true,  false),
    ("H02-09", "clean_prior_put_128_srv500",        false, 128,  true,  false),
    ("H02-10", "clean_prior_put_empty_srv500",      false, 0,    true,  false),
    ("H02-11", "redirect_fail_get_64_srv500",       true,  64,   false, false),
    ("H02-12", "clean_prior_get_32_srv500",         false, 32,   false, false)
  ]
  cases.map fun (vid, lbl, pf, ulen, isPut, srvOk) =>
    let b := evalH02 pf ulen isPut srvOk
    { id := vid, bugId := "H02", cve := "CVE-2026-111954", pillar := "memory", label := lbl
      expectedBit := bitOf b
      inputsJson :=
        "{\"prior_redirect_fail\": " ++ boolJson pf ++
        ", \"upload_body_len\": " ++ toString ulen ++
        ", \"is_put\": " ++ boolJson isPut ++
        ", \"server_status_ok\": " ++ boolJson srvOk ++ "}" }

private def h03Rows : List VectorRow :=
  let cases : List (String × String × Nat × Nat × Nat × Bool) := [
    ("H03-01", "cve_witness_depth_2048_lim_64",  2048, 64,  2048, false),
    ("H03-02", "depth_512_lim_32",               512,  32,  512,  false),
    ("H03-03", "depth_4096_lim_64",              4096, 64,  4096, false),
    ("H03-04", "boundary_min_stack_16_depth_100", 100, 16,  100,  false),
    ("H03-05", "flat_single_part",               1,    64,  1,    false),
    ("H03-06", "depth_8192_lim_128",             8192, 128, 8192, false),
    ("H03-07", "null_mime_zero_parts",           0,    64,  0,    true),
    ("H03-08", "null_mime_nonzero_meta",         10,   64,  10,   true),
    ("H03-09", "zero_part_count",                10,   64,  0,    false),
    ("H03-10", "stack_budget_8kib_too_small",    100,  8,   100,  false),
    ("H03-11", "boundary_stack_15kib_too_small", 2048, 15,  2048, false),
    ("H03-12", "zero_stack_budget",              1,    0,   1,    false)
  ]
  cases.map fun (vid, lbl, depth, lim, parts, isNull) =>
    let b := evalH03 depth lim parts isNull
    { id := vid, bugId := "H03", cve := "CVE-2026-92391", pillar := "memory", label := lbl
      expectedBit := bitOf b
      inputsJson :=
        "{\"nesting_depth\": " ++ toString depth ++
        ", \"stack_limit_kib\": " ++ toString lim ++
        ", \"part_count\": " ++ toString parts ++
        ", \"null_mime\": " ++ boolJson isNull ++ "}" }

private def h04Rows : List VectorRow :=
  let cases : List (String × String × Bool × Bool × Bool × Nat) := [
    ("H04-01", "direct_200_with_bearer",           false, false, true,  200),
    ("H04-02", "same_host_302_with_bearer",        true,  false, true,  302),
    ("H04-03", "same_host_301_with_bearer",        true,  false, true,  301),
    ("H04-04", "same_host_307_with_bearer",        true,  false, true,  307),
    ("H04-05", "cross_origin_302_unrestricted",    false, true,  true,  302),
    ("H04-06", "cross_origin_308_unrestricted",    false, true,  true,  308),
    ("H04-07", "cve_witness_cross_origin_302",     false, false, true,  302),
    ("H04-08", "cross_origin_301_blocked",         false, false, true,  301),
    ("H04-09", "cross_origin_303_blocked",         false, false, true,  303),
    ("H04-10", "cross_origin_307_blocked",         false, false, true,  307),
    ("H04-11", "no_bearer_direct_200",             true,  true,  false, 200),
    ("H04-12", "no_bearer_unrestricted_302",       false, true,  false, 302)
  ]
  cases.map fun (vid, lbl, sameHost, unres, hasTok, code) =>
    let b := evalH04 sameHost unres hasTok code
    { id := vid, bugId := "H04", cve := "CVE-2026-3783", pillar := "auth", label := lbl
      expectedBit := bitOf b
      inputsJson :=
        "{\"same_host_redirect\": " ++ boolJson sameHost ++
        ", \"unrestricted_auth\": " ++ boolJson unres ++
        ", \"has_bearer_token\": " ++ boolJson hasTok ++
        ", \"status_code\": " ++ toString code ++ "}" }

private def h05Rows : List VectorRow :=
  let cases : List (String × String × String × Option String × Bool × Bool × Bool × Bool) := [
    ("H05-01", "single_set_with_pass",             "alice:secret",  none,              true,  false, false, false),
    ("H05-02", "single_set_admin_pass",            "admin:s3cr3t",  none,              true,  false, true,  false),
    ("H05-03", "second_replaces_with_newpass",     "alice:secret",  some "bob:newpass", true,  true,  false, true),
    ("H05-04", "init_user_only_second_adds_pass",  "alice",         some "bob:pw2",    false, true,  false, true),
    ("H05-05", "init_empty_second_adds_pass",      "",              some "carol:tok99", false, true,  false, true),
    ("H05-06", "second_colon_only_pass",           "alice:old",     some ":onlypass",  true,  true,  false, true),
    ("H05-07", "cve_witness_user_only_clears_pw",  "alice:secret",  some "bob",        true,  false, false, true),
    ("H05-08", "second_guest_only_clears_pw",      "admin:topsec",  some "guest",      true,  false, false, true),
    ("H05-09", "second_null_clears_pw",            "alice:secret",  none,              true,  false, true,  true),
    ("H05-10", "second_empty_str_clears_pw",       "alice:secret",  some "",           true,  false, false, true),
    ("H05-11", "single_set_user_only",             "alice",         none,              false, false, false, false),
    ("H05-12", "both_sets_user_only",              "alice",         some "bob",        false, false, false, true)
  ]
  cases.map fun (vid, lbl, initStr, secStr, initP, secP, secNull, doSec) =>
    let b := evalH05 initP secP secNull doSec
    { id := vid, bugId := "H05", cve := "CVE-2026-9079", pillar := "auth", label := lbl
      expectedBit := bitOf b
      inputsJson :=
        "{\"initial_proxy_userpwd\": " ++ strJson initStr ++
        ", \"second_proxy_userpwd\": " ++ optStrJson secStr ++
        ", \"init_has_pass\": " ++ boolJson initP ++
        ", \"second_sets_pass\": " ++ boolJson secP ++
        ", \"second_is_null\": " ++ boolJson secNull ++
        ", \"do_second_set\": " ++ boolJson doSec ++ "}" }

private def h06Rows : List VectorRow :=
  let cases : List (String × String × Bool × Bool × Bool × String × String) := [
    ("H06-01", "same_origin_same_creds_alice",     true,  true,  true,  "alice:pass1", "alice:pass1"),
    ("H06-02", "same_origin_same_creds_bob",       true,  true,  true,  "bob:secret",  "bob:secret"),
    ("H06-03", "same_origin_same_creds_carol",     true,  true,  true,  "carol:pw",    "carol:pw"),
    ("H06-04", "same_origin_same_creds_dave",      true,  true,  true,  "dave:1234",   "dave:1234"),
    ("H06-05", "same_origin_same_creds_eve",       true,  true,  true,  "eve:alpha",   "eve:alpha"),
    ("H06-06", "same_origin_same_creds_frank",     true,  true,  true,  "frank:beta",  "frank:beta"),
    ("H06-07", "cve_witness_origin_change_flush",  false, true,  true,  "alice:pass1", "alice:pass1"),
    ("H06-08", "same_origin_password_change",      true,  false, true,  "alice:pass1", "alice:pass2"),
    ("H06-09", "same_origin_username_change",      true,  false, true,  "alice:pass1", "bob:pass1"),
    ("H06-10", "origin_and_creds_change",          false, false, true,  "alice:pass1", "bob:pass2"),
    ("H06-11", "no_initial_digest_401_same",       true,  true,  false, "alice:pass1", "alice:pass1"),
    ("H06-12", "no_initial_digest_401_diff",       false, true,  false, "alice:pass1", "alice:pass1")
  ]
  cases.map fun (vid, lbl, sameOrig, sameCred, init401, credsA, credsB) =>
    let b := evalH06 sameOrig sameCred init401
    { id := vid, bugId := "H06", cve := "CVE-2026-11856", pillar := "auth", label := lbl
      expectedBit := bitOf b
      inputsJson :=
        "{\"same_origin\": " ++ boolJson sameOrig ++
        ", \"same_creds\": " ++ boolJson sameCred ++
        ", \"initial_digest_401\": " ++ boolJson init401 ++
        ", \"creds_a\": " ++ strJson credsA ++
        ", \"creds_b\": " ++ strJson credsB ++ "}" }

private def h07Rows : List VectorRow :=
  let cases : List (String × String × List Nat × List Nat × Bool × Bool) := [
    ("H07-01", "plain_ascii_cookie",               [115, 105, 100],                [97, 98, 99, 49, 50, 51], false, false),
    ("H07-02", "secure_cookie_on_https",           [116, 111, 107, 101, 110],      [120, 121, 122],          true,  true),
    ("H07-03", "leading_space_and_tab_trimmed",    [32, 32, 9, 108, 101, 97, 100], [118, 97, 108],           false, true),
    ("H07-04", "trailing_tab_and_space_allowed",   [116, 114, 97, 105, 108, 9, 32], [111, 107, 9, 32],       false, true),
    ("H07-05", "empty_value_valid",                [101, 109, 112, 116, 121],      [],                       false, false),
    ("H07-06", "internal_space_in_val_secure",     [107],                          [97, 32, 98],             true,  true),
    ("H07-07", "cve_witness_embedded_tab_in_name", [97, 9, 98],                    [49],                     false, true),
    ("H07-08", "embedded_tab_in_value",            [107],                          [118, 9, 50],             false, true),
    ("H07-09", "bel_ctl_0x07_in_name",             [97, 7, 98],                    [49],                     false, true),
    ("H07-10", "del_ctl_0x7f_in_value",            [107],                          [118, 127],               false, true),
    ("H07-11", "vt_ctl_0x0b_in_value",             [107],                          [118, 11, 50],            false, true),
    ("H07-12", "secure_attr_on_http_origin",       [115, 101, 99],                 [49],                     true,  false)
  ]
  cases.map fun (vid, lbl, nbs, vbs, hasSec, secOrig) =>
    let b := evalH07 nbs vbs hasSec secOrig
    { id := vid, bugId := "H07", cve := "CVE-2026-80255", pillar := "cookie_hsts", label := lbl
      expectedBit := bitOf b
      inputsJson :=
        "{\"cookie_header\": " ++ cookieHeaderJson nbs vbs hasSec ++
        ", \"name_bytes\": " ++ natListJson nbs ++
        ", \"val_bytes\": " ++ natListJson vbs ++
        ", \"has_secure_attr\": " ++ boolJson hasSec ++
        ", \"secure_origin\": " ++ boolJson secOrig ++ "}" }

private def h08Rows : List VectorRow :=
  let cases : List (String × String × String × Bool × Nat × String × Nat × Nat × Bool × Bool) := [
    ("H08-01", "cve_witness_sub_under_wildcard",     "example.com", true,  1900000000, "sub.example.com", 2000000000, 1700000000, true,  true),
    ("H08-02", "shorter_live_sub_under_wildcard",    "example.com", true,  2000000000, "api.example.com", 1950000000, 1700000000, true,  true),
    ("H08-03", "deep_sub_under_wildcard",            "example.com", true,  1900000000, "a.b.example.com", 2100000000, 1700000000, true,  true),
    ("H08-04", "sub_under_non_wildcard_parent",      "example.com", false, 1900000000, "sub.example.com", 2000000000, 1700000000, true,  true),
    ("H08-05", "same_host_longer_expiry",            "example.com", true,  1900000000, "example.com",     2050000000, 1700000000, false, true),
    ("H08-06", "corp_sub_under_wildcard",            "corp.test",   true,  1850000000, "auth.corp.test",  2020000000, 1700000000, true,  true),
    ("H08-07", "expired_sub_under_wildcard",         "example.com", true,  1900000000, "sub.example.com", 1600000000, 1700000000, true,  true),
    ("H08-08", "boundary_eq_now_expired_sub",        "example.com", true,  1900000000, "sub.example.com", 1700000000, 1700000000, true,  true),
    ("H08-09", "expired_sub_non_wildcard",           "example.com", false, 1900000000, "api.example.com", 1500000000, 1700000000, true,  true),
    ("H08-10", "both_parent_and_same_host_expired",  "example.com", true,  1600000000, "example.com",     1650000000, 1700000000, false, true),
    ("H08-11", "empty_child_host_rejected",          "example.com", true,  1900000000, "",                2000000000, 1700000000, true,  false),
    ("H08-12", "dot_only_child_host_rejected",       "example.com", false, 1900000000, ".",               2000000000, 1700000000, true,  false)
  ]
  cases.map fun (vid, lbl, pHost, pSub, pExp, cHost, cExp, nowTs, cIsSub, cNonEmpty) =>
    let b := evalH08 pSub pExp cExp nowTs cIsSub cNonEmpty
    { id := vid, bugId := "H08", cve := "CVE-2026-87862", pillar := "cookie_hsts", label := lbl
      expectedBit := bitOf b
      inputsJson :=
        "{\"parent_host\": " ++ strJson pHost ++
        ", \"parent_subdomains\": " ++ boolJson pSub ++
        ", \"parent_expire\": " ++ toString pExp ++
        ", \"child_host\": " ++ strJson cHost ++
        ", \"child_expire\": " ++ toString cExp ++
        ", \"now_ts\": " ++ toString nowTs ++
        ", \"child_is_subdomain\": " ++ boolJson cIsSub ++
        ", \"child_host_non_empty\": " ++ boolJson cNonEmpty ++ "}" }

private def h09Rows : List VectorRow :=
  let cases : List (String × String × String × String × String × String × Nat × Nat) := [
    ("H09-01", "https_same_host_443",              "https", "https", "example.com",        "example.com",        443,  443),
    ("H09-02", "ftps_same_host_990",               "ftps",  "ftps",  "example.com",        "example.com",        990,  990),
    ("H09-03", "imaps_same_host_993",              "imaps", "imaps", "mail.example.com",   "mail.example.com",   993,  993),
    ("H09-04", "smtps_same_host_465",              "smtps", "smtps", "smtp.example.com",   "smtp.example.com",   465,  465),
    ("H09-05", "https_alt_port_8443",              "https", "https", "api.example.org",    "api.example.org",    8443, 8443),
    ("H09-06", "pop3s_same_host_995",              "pop3s", "pop3s", "pop.example.net",    "pop.example.net",    995,  995),
    ("H09-07", "cve_witness_https_vs_ftps_443",    "https", "ftps",  "example.com",        "example.com",        443,  443),
    ("H09-08", "imaps_vs_smtps_same_host_993",     "imaps", "smtps", "mail.example.com",   "mail.example.com",   993,  993),
    ("H09-09", "https_vs_imaps_same_host_443",     "https", "imaps", "shared.example.com", "shared.example.com", 443,  443),
    ("H09-10", "ftps_vs_pop3s_same_host_990",      "ftps",  "pop3s", "edge.example.com",   "edge.example.com",   990,  990),
    ("H09-11", "https_different_hosts",            "https", "https", "a.example.com",      "b.example.com",      443,  443),
    ("H09-12", "https_different_ports",            "https", "https", "example.com",        "example.com",        443,  8443)
  ]
  cases.map fun (vid, lbl, sA, sB, hA, hB, pA, pB) =>
    let b := evalH09 sA sB hA hB pA pB
    { id := vid, bugId := "H09", cve := "CVE-2026-111950", pillar := "tls", label := lbl
      expectedBit := bitOf b
      inputsJson :=
        "{\"scheme_a\": " ++ strJson sA ++
        ", \"scheme_b\": " ++ strJson sB ++
        ", \"host_a\": " ++ strJson hA ++
        ", \"host_b\": " ++ strJson hB ++
        ", \"port_a\": " ++ toString pA ++
        ", \"port_b\": " ++ toString pB ++ "}" }

private def h10Rows : List VectorRow :=
  let cases : List (String × String × Bool × Bool × Bool × Bool × Bool × Bool) := [
    ("H10-01", "no_cert_all_checks_off",           false, false, false, false, false, false),
    ("H10-02", "cert_host_and_pin_match",          true,  true,  true,  true,  true,  true),
    ("H10-03", "cert_verify_off_pin_match",        true,  false, false, true,  false, true),
    ("H10-04", "cert_host_match_no_pin",           true,  true,  true,  false, true,  false),
    ("H10-05", "cert_verifyhost_off_pin_match",    true,  true,  false, true,  false, true),
    ("H10-06", "cert_all_checks_off",              true,  false, false, false, false, false),
    ("H10-07", "cve_witness_no_cert_with_pin",     false, false, false, true,  false, false),
    ("H10-08", "no_cert_with_pin_match_ignored",   false, false, false, true,  true,  true),
    ("H10-09", "no_cert_verifypeer_on",            false, true,  false, false, false, false),
    ("H10-10", "no_cert_verifyhost_on",            false, false, true,  false, false, false),
    ("H10-11", "cert_present_pin_mismatch",        true,  true,  true,  true,  true,  false),
    ("H10-12", "cert_present_host_mismatch",       true,  true,  true,  false, false, true)
  ]
  cases.map fun (vid, lbl, hasCert, vPeer, vHost, hasPin, mHost, mPin) =>
    let b := evalH10 hasCert vPeer vHost hasPin mHost mPin
    { id := vid, bugId := "H10", cve := "CVE-2026-80230", pillar := "tls", label := lbl
      expectedBit := bitOf b
      inputsJson :=
        "{\"has_peer_cert\": " ++ boolJson hasCert ++
        ", \"verifypeer\": " ++ boolJson vPeer ++
        ", \"verifyhost\": " ++ boolJson vHost ++
        ", \"has_pinned_key\": " ++ boolJson hasPin ++
        ", \"cert_matches_host\": " ++ boolJson mHost ++
        ", \"cert_matches_pin\": " ++ boolJson mPin ++ "}" }

private def h11Rows : List VectorRow :=
  let cases : List (String × String × Bool × Bool × Bool × Bool × Bool × Nat) := [
    ("H11-01", "ssl_needle_ssl_conn_none",          true,  true,  false, false, false, 0),
    ("H11-02", "ssl_needle_ssl_conn_all",           true,  true,  true,  true,  true,  3),
    ("H11-03", "starttls_reuse_ssl_conn_all",       false, true,  true,  true,  true,  3),
    ("H11-04", "starttls_reuse_ssl_conn_control",   false, true,  true,  true,  true,  2),
    ("H11-05", "clear_needle_clear_conn_none",      false, false, true,  true,  true,  0),
    ("H11-06", "clear_needle_clear_conn_try",       false, false, true,  true,  true,  1),
    ("H11-07", "cve_witness_clear_conn_usessl_all", false, false, true,  true,  true,  3),
    ("H11-08", "clear_conn_usessl_control_blocked", false, false, true,  true,  true,  2),
    ("H11-09", "ssl_needle_clear_conn_blocked",     true,  false, true,  true,  true,  0),
    ("H11-10", "ssl_conn_reuse_disallowed",         false, true,  false, true,  true,  2),
    ("H11-11", "ssl_conn_different_family",         false, true,  true,  false, true,  2),
    ("H11-12", "ssl_conn_cfg_mismatch",             false, true,  true,  true,  false, 2)
  ]
  cases.map fun (vid, lbl, nSsl, cSsl, rAllow, sFam, cfgOk, uSsl) =>
    let b := evalH11 nSsl cSsl rAllow sFam cfgOk uSsl
    { id := vid, bugId := "H11", cve := "CVE-2026-4873", pillar := "tls", label := lbl
      expectedBit := bitOf b
      inputsJson :=
        "{\"needle_proto_ssl\": " ++ boolJson nSsl ++
        ", \"conn_is_ssl\": " ++ boolJson cSsl ++
        ", \"ssl_reuse_allowed\": " ++ boolJson rAllow ++
        ", \"same_family\": " ++ boolJson sFam ++
        ", \"ssl_cfg_match\": " ++ boolJson cfgOk ++
        ", \"use_ssl\": " ++ toString uSsl ++ "}" }

private def h12Rows : List VectorRow :=
  let cases : List (String × String × Bool × Bool × Bool × Nat × String) := [
    ("H12-01", "known_64_inbox_no_crlf",           false, true,  true,  64,   "INBOX"),
    ("H12-02", "crlf_0_safe_no_lineconv",          true,  true,  true,  0,    "INBOX"),
    ("H12-03", "known_128_sent_no_crlf",           false, true,  true,  128,  "Sent"),
    ("H12-04", "known_1024_archive_no_crlf",       false, true,  true,  1024, "Archive"),
    ("H12-05", "known_17_drafts_no_crlf",          false, true,  true,  17,   "Drafts"),
    ("H12-06", "known_4096_sub_no_crlf",           false, true,  true,  4096, "INBOX/Sub"),
    ("H12-07", "cve_witness_crlf_64_rejected",     true,  true,  true,  64,   "INBOX"),
    ("H12-08", "crlf_1_byte_rejected",             true,  true,  true,  1,    "INBOX"),
    ("H12-09", "crlf_512_sent_rejected",           true,  true,  true,  512,  "Sent"),
    ("H12-10", "crlf_unknown_size_rejected",       true,  true,  false, 0,    "INBOX"),
    ("H12-11", "no_crlf_unknown_size_rejected",    false, true,  false, 0,    "INBOX"),
    ("H12-12", "missing_mailbox_rejected",         false, false, true,  64,   "")
  ]
  cases.map fun (vid, lbl, crlf, hasMbox, known, sz, mbox) =>
    let b := evalH12 crlf hasMbox known sz
    { id := vid, bugId := "H12", cve := "CVE-2026-87864", pillar := "imap", label := lbl
      expectedBit := bitOf b
      inputsJson :=
        "{\"enable_crlf\": " ++ boolJson crlf ++
        ", \"has_mailbox\": " ++ boolJson hasMbox ++
        ", \"infilesize_known\": " ++ boolJson known ++
        ", \"infilesize\": " ++ toString sz ++
        ", \"mailbox\": " ++ strJson mbox ++ "}" }

private def allRows : List VectorRow :=
  h01Rows ++ h02Rows ++ h03Rows ++ h04Rows ++ h05Rows ++ h06Rows ++
  h07Rows ++ h08Rows ++ h09Rows ++ h10Rows ++ h11Rows ++ h12Rows

private def formatRow (r : VectorRow) : String :=
  "    {\n" ++
  "      \"id\": " ++ strJson r.id ++ ",\n" ++
  "      \"bug_id\": " ++ strJson r.bugId ++ ",\n" ++
  "      \"cve\": " ++ strJson r.cve ++ ",\n" ++
  "      \"pillar\": " ++ strJson r.pillar ++ ",\n" ++
  "      \"label\": " ++ strJson r.label ++ ",\n" ++
  "      \"expected_bit\": " ++ toString r.expectedBit ++ ",\n" ++
  "      \"inputs\": " ++ r.inputsJson ++ "\n" ++
  "    }"

private def renderJson : String :=
  let total := allRows.length
  let ones := (allRows.filter (fun r => r.expectedBit == 1)).length
  let zeros := (allRows.filter (fun r => r.expectedBit == 0)).length
  let body := String.intercalate ",\n" (allRows.map formatRow)
  "{\n" ++
  "  \"schema_version\": \"1.0\",\n" ++
  "  \"project\": \"CurlCodeCert\",\n" ++
  "  \"upstream_tag\": \"curl-8_24_0\",\n" ++
  "  \"upstream_commit\": \"e84766b621302deca6061aa5687a24e73bfaabbe\",\n" ++
  "  \"lean_toolchain\": \"leanprover/lean4:v4.37.0\",\n" ++
  "  \"total_vectors\": " ++ toString total ++ ",\n" ++
  "  \"expected_ones\": " ++ toString ones ++ ",\n" ++
  "  \"expected_zeros\": " ++ toString zeros ++ ",\n" ++
  "  \"vectors\": [\n" ++
  body ++ "\n" ++
  "  ]\n" ++
  "}\n"

end EmitGoldenVectors

def main (args : List String) : IO Unit := do
  let outPath : System.FilePath :=
    match args with
    | ["--out", p] => System.FilePath.mk p
    | [p] => System.FilePath.mk p
    | _ => System.FilePath.mk "../artifacts/golden_vectors.json"
  let json := EmitGoldenVectors.renderJson
  IO.FS.writeFile outPath json
  IO.println s!"Wrote {outPath} ({json.utf8ByteSize} bytes, 144 vectors)"
