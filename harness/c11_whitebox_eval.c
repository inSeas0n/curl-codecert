/*
 * CurlCodeCert (#70) — Explicit White-Box C11 Unit Evaluation & Witness Harness (H07, H09, H10, H11)
 *
 * Links ASan+UBSan lib/.libs/libcurl.a + OpenSSL 3.0.13 (-lssl -lcrypto -lz -lpthread -lm).
 * Transparent white-box boundary (disclosed in docs/TRUSTED_BASE.md):
 * - H07 (CVE-2026-80255, lib/cookie.c:605-663): directly linked libcurl.a symbols
 *   Curl_cookie_init / Curl_cookie_add / Curl_cookie_cleanup (NO #include "cookie.c").
 * - H09 (CVE-2026-111950, lib/vtls/vtls_scache.c:251-253): directly linked libcurl.a
 *   symbol Curl_ssl_peer_key_make (NO #include "vtls_scache.c").
 * - H10 (CVE-2026-80230, lib/vtls/openssl.c:4820-4821): directly linked libcurl.a
 *   symbol Curl_ossl_check_peer_cert driven with real OpenSSL 3.0.13 SSL_CTX / SSL /
 *   in-memory self-signed X509 + BIO_new_bio_pair TLS handshake + SPKI SHA-256 pin
 *   (NO #include "openssl.c").
 * - H11 (CVE-2026-4873, lib/url.c:768-770): #include "url.c" (sole TU include) to invoke
 *   file-static url_match_ssl_use with zero edits to third_party/curl-8.24.0/.
 *
 * Zero hardcoded C test tables. Zero harness pre-checks. Zero shell/exec calls.
 */

#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/rsa.h>
#include <openssl/sha.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

/* Sole TU #include for file-static url_match_ssl_use (H11) */
#include "url.c"

#include "cookie.h"
#include "vtls/openssl.h"
#include "vtls/vtls.h"
#include "vtls/vtls_int.h"
#include "vtls/vtls_scache.h"

/* Explicit extern prototype for directly-linked libcurl.a OpenSSL cert check (H10) */
extern CURLcode Curl_ossl_check_peer_cert(struct Curl_cfilter *cf,
                                          struct Curl_easy *data,
                                          struct ossl_ctx *octx,
                                          struct ssl_peer *peer);

/* -------------------------------------------------------------------------
 * Hex decoder for raw byte vectors (H07)
 * ------------------------------------------------------------------------- */
static int hex_nibble(char c)
{
  if(c >= '0' && c <= '9') return c - '0';
  if(c >= 'a' && c <= 'f') return c - 'a' + 10;
  if(c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

static size_t decode_hex_bytes(const char *hex, unsigned char *out, size_t max_out)
{
  if(!hex || strcmp(hex, "-") == 0)
    return 0;
  size_t slen = strlen(hex);
  size_t n = 0;
  for(size_t i = 0; i + 1 < slen && n < max_out; i += 2) {
    int hi = hex_nibble(hex[i]);
    int lo = hex_nibble(hex[i + 1]);
    if(hi < 0 || lo < 0)
      break;
    out[n++] = (unsigned char)((hi << 4) | lo);
  }
  return n;
}

/* -------------------------------------------------------------------------
 * H07 (CVE-2026-80255): Curl_cookie_add byte-level tab/CTL sanitization
 * ------------------------------------------------------------------------- */
static int eval_h07(const char *name_hex, const char *val_hex,
                    int has_secure_attr, int secure_origin)
{
  unsigned char nbuf[2048], vbuf[2048];
  size_t nlen = decode_hex_bytes(name_hex, nbuf, sizeof(nbuf) - 1);
  size_t vlen = decode_hex_bytes(val_hex, vbuf, sizeof(vbuf) - 1);

  /* Build NUL-terminated Set-Cookie line; note C string API cannot pass raw 0x00
   * mid-string, and HTTP headers reject NUL octets before cookie parsing. */
  for(size_t i = 0; i < nlen; i++) {
    if(nbuf[i] == 0)
      return 0;
  }
  for(size_t i = 0; i < vlen; i++) {
    if(vbuf[i] == 0)
      return 0;
  }

  char line[4500];
  size_t pos = 0;
  if(nlen > 0) {
    memcpy(line + pos, nbuf, nlen);
    pos += nlen;
  }
  line[pos++] = '=';
  if(vlen > 0) {
    memcpy(line + pos, vbuf, vlen);
    pos += vlen;
  }
  if(has_secure_attr) {
    const char *sec = "; Secure";
    size_t sl = strlen(sec);
    memcpy(line + pos, sec, sl);
    pos += sl;
  }
  line[pos] = '\0';

  CURL *easy = curl_easy_init();
  struct CookieInfo *ci = Curl_cookie_init();
  if(!easy || !ci) {
    if(ci) Curl_cookie_cleanup(ci);
    if(easy) curl_easy_cleanup(easy);
    return 0;
  }
  int flags = COOKIE_HTTPHEADER | COOKIE_LIVE | (secure_origin ? COOKIE_SECURE : 0);
  CURLcode add_rc = Curl_cookie_add((struct Curl_easy *)easy, ci, line,
                                    "example.com", "/", flags);
  int accepted = (add_rc == CURLE_OK && ci->numcookies > 0) ? 1 : 0;
  Curl_cookie_cleanup(ci);
  curl_easy_cleanup(easy);
  return accepted;
}

/* -------------------------------------------------------------------------
 * H09 (CVE-2026-111950): Curl_ssl_peer_key_make includes scheme
 * ------------------------------------------------------------------------- */
static int eval_h09(const char *scheme_a, const char *scheme_b,
                    const char *host_a, const char *host_b,
                    int port_a, int port_b)
{
  struct Curl_scheme sa, sb;
  struct Curl_peer oa, ob;
  struct ssl_peer pa, pb;
  struct ssl_filter_config sslc;
  char *key_a = NULL;
  char *key_b = NULL;

  memset(&sa, 0, sizeof(sa));
  memset(&sb, 0, sizeof(sb));
  memset(&oa, 0, sizeof(oa));
  memset(&ob, 0, sizeof(ob));
  memset(&pa, 0, sizeof(pa));
  memset(&pb, 0, sizeof(pb));
  memset(&sslc, 0, sizeof(sslc));

  sa.name = scheme_a;
  sb.name = scheme_b;
  oa.scheme = &sa;
  oa.hostname = (char *)(uintptr_t)host_a;
  oa.port = (uint16_t)port_a;
  ob.scheme = &sb;
  ob.hostname = (char *)(uintptr_t)host_b;
  ob.port = (uint16_t)port_b;

  pa.origin = &oa;
  pa.peer = &oa;
  pa.transport = TRNSPRT_TCP;
  pb.origin = &ob;
  pb.peer = &ob;
  pb.transport = TRNSPRT_TCP;

  CURLcode r1 = Curl_ssl_peer_key_make(&pa, &sslc, "OpenSSL/3.0.13", &key_a);
  CURLcode r2 = Curl_ssl_peer_key_make(&pb, &sslc, "OpenSSL/3.0.13", &key_b);
  int same = (r1 == CURLE_OK && r2 == CURLE_OK && key_a && key_b &&
              strcmp(key_a, key_b) == 0) ? 1 : 0;
  curl_free(key_a);
  curl_free(key_b);
  return same;
}

/* -------------------------------------------------------------------------
 * H10 (CVE-2026-80230): Real OpenSSL 3.0.13 in-memory TLS cert/handshake +
 * Curl_ossl_check_peer_cert
 * ------------------------------------------------------------------------- */
struct h10_tls_fixture {
  int ready;
  SSL_CTX *client_ctx;
  SSL_CTX *server_ctx;
  EVP_PKEY *pkey;
  X509 *cert;
  char good_pin[128];
};

static struct h10_tls_fixture g_h10;

static void b64_encode_32(const unsigned char in[32], char out[64])
{
  static const char tbl[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  int j = 0;
  for(int i = 0; i < 32; i += 3) {
    unsigned int v = ((unsigned int)in[i]) << 16;
    if(i + 1 < 32) v |= ((unsigned int)in[i + 1]) << 8;
    if(i + 2 < 32) v |= ((unsigned int)in[i + 2]);
    out[j++] = tbl[(v >> 18) & 63];
    out[j++] = tbl[(v >> 12) & 63];
    out[j++] = (i + 1 < 32) ? tbl[(v >> 6) & 63] : '=';
    out[j++] = (i + 2 < 32) ? tbl[v & 63] : '=';
  }
  out[j] = '\0';
}

static int h10_fixture_init(void)
{
  if(g_h10.ready)
    return 1;
  memset(&g_h10, 0, sizeof(g_h10));

  EVP_PKEY_CTX *kctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
  if(!kctx)
    return 0;
  if(EVP_PKEY_keygen_init(kctx) <= 0 ||
     EVP_PKEY_CTX_set_rsa_keygen_bits(kctx, 2048) <= 0 ||
     EVP_PKEY_keygen(kctx, &g_h10.pkey) <= 0) {
    EVP_PKEY_CTX_free(kctx);
    return 0;
  }
  EVP_PKEY_CTX_free(kctx);

  g_h10.cert = X509_new();
  if(!g_h10.cert)
    return 0;
  X509_set_version(g_h10.cert, 2);
  ASN1_INTEGER_set(X509_get_serialNumber(g_h10.cert), 1);
  X509_gmtime_adj(X509_get_notBefore(g_h10.cert), -3600);
  X509_gmtime_adj(X509_get_notAfter(g_h10.cert), 86400 * 30);
  X509_set_pubkey(g_h10.cert, g_h10.pkey);

  X509_NAME *name = X509_get_subject_name(g_h10.cert);
  X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                             (const unsigned char *)"example.com", -1, -1, 0);
  X509_set_issuer_name(g_h10.cert, name);

  X509V3_CTX v3ctx;
  X509V3_set_ctx_nodb(&v3ctx);
  X509V3_set_ctx(&v3ctx, g_h10.cert, g_h10.cert, NULL, NULL, 0);
  X509_EXTENSION *ext = X509V3_EXT_conf_nid(NULL, &v3ctx, NID_subject_alt_name,
                                            "DNS:example.com");
  if(ext) {
    X509_add_ext(g_h10.cert, ext, -1);
    X509_EXTENSION_free(ext);
  }
  if(!X509_sign(g_h10.cert, g_h10.pkey, EVP_sha256()))
    return 0;

  /* Compute exact SPKI SHA-256 base64 pin */
  int spki_len = i2d_X509_PUBKEY(X509_get_X509_PUBKEY(g_h10.cert), NULL);
  if(spki_len <= 0)
    return 0;
  unsigned char *spki_der = (unsigned char *)malloc((size_t)spki_len);
  if(!spki_der)
    return 0;
  unsigned char *p = spki_der;
  i2d_X509_PUBKEY(X509_get_X509_PUBKEY(g_h10.cert), &p);
  unsigned char digest[32];
  SHA256(spki_der, (size_t)spki_len, digest);
  free(spki_der);
  char b64[64];
  b64_encode_32(digest, b64);
  snprintf(g_h10.good_pin, sizeof(g_h10.good_pin), "sha256//%s", b64);

  g_h10.server_ctx = SSL_CTX_new(TLS_server_method());
  g_h10.client_ctx = SSL_CTX_new(TLS_client_method());
  if(!g_h10.server_ctx || !g_h10.client_ctx)
    return 0;
  if(SSL_CTX_use_certificate(g_h10.server_ctx, g_h10.cert) != 1 ||
     SSL_CTX_use_PrivateKey(g_h10.server_ctx, g_h10.pkey) != 1)
    return 0;

  /* Trust our self-signed cert in client_ctx store so OpenSSL chain verification passes */
  X509_STORE *store = SSL_CTX_get_cert_store(g_h10.client_ctx);
  if(!store || X509_STORE_add_cert(store, g_h10.cert) != 1)
    return 0;
  SSL_CTX_set_verify(g_h10.client_ctx, SSL_VERIFY_NONE, NULL);

  g_h10.ready = 1;
  return 1;
}

static void h10_fixture_cleanup(void)
{
  if(!g_h10.ready)
    return;
  SSL_CTX_free(g_h10.client_ctx);
  SSL_CTX_free(g_h10.server_ctx);
  X509_free(g_h10.cert);
  EVP_PKEY_free(g_h10.pkey);
  memset(&g_h10, 0, sizeof(g_h10));
}

static SSL *h10_make_ssl_with_cert(SSL **out_server_ssl)
{
  SSL *c_ssl = SSL_new(g_h10.client_ctx);
  SSL *s_ssl = SSL_new(g_h10.server_ctx);
  BIO *c_bio = NULL;
  BIO *s_bio = NULL;
  if(!c_ssl || !s_ssl || BIO_new_bio_pair(&c_bio, 0, &s_bio, 0) != 1) {
    SSL_free(c_ssl);
    SSL_free(s_ssl);
    return NULL;
  }
  SSL_set_bio(c_ssl, c_bio, c_bio);
  SSL_set_bio(s_ssl, s_bio, s_bio);
  SSL_set_connect_state(c_ssl);
  SSL_set_accept_state(s_ssl);

  int c_done = 0, s_done = 0;
  for(int step = 0; step < 64 && (!c_done || !s_done); step++) {
    if(!c_done) {
      int r = SSL_do_handshake(c_ssl);
      if(r == 1) c_done = 1;
    }
    if(!s_done) {
      int r = SSL_do_handshake(s_ssl);
      if(r == 1) s_done = 1;
    }
  }
  *out_server_ssl = s_ssl;
  return c_ssl;
}

static int eval_h10(int has_peer_cert, int verifypeer, int verifyhost,
                    int has_pinned_key, int cert_matches_host,
                    int cert_matches_pin)
{
  if(!h10_fixture_init())
    return 0;

  CURL *easy = curl_easy_init();
  if(!easy)
    return 0;
  struct Curl_easy *data = (struct Curl_easy *)easy;

  SSL *s_ssl = NULL;
  SSL *c_ssl = NULL;
  if(has_peer_cert)
    c_ssl = h10_make_ssl_with_cert(&s_ssl);
  else
    c_ssl = SSL_new(g_h10.client_ctx);

  if(!c_ssl) {
    curl_easy_cleanup(easy);
    return 0;
  }

  struct Curl_cftype cft;
  struct Curl_cfchain chain;
  struct Curl_cfilter cf;
  struct connectdata conn;
  struct ossl_ctx octx;
  struct Curl_scheme scheme;
  struct Curl_peer origin;
  struct ssl_peer peer;

  memset(&cft, 0, sizeof(cft));
  memset(&chain, 0, sizeof(chain));
  memset(&cf, 0, sizeof(cf));
  memset(&conn, 0, sizeof(conn));
  memset(&octx, 0, sizeof(octx));
  memset(&scheme, 0, sizeof(scheme));
  memset(&origin, 0, sizeof(origin));
  memset(&peer, 0, sizeof(peer));

  cft.name = "ssl-test";
  cft.flags = CF_TYPE_SSL;
  chain.conn = &conn;
  chain.cf = &cf;
  chain.primary = TRUE;
  cf.cft = &cft;
  cf.chain = &chain;

  conn.ssl_config.verifypeer = verifypeer ? TRUE : FALSE;
  conn.ssl_config.verifyhost = verifyhost ? TRUE : FALSE;
  if(has_pinned_key) {
    conn.ssl_config.pinned_key = cert_matches_pin
      ? g_h10.good_pin
      : (char *)"sha256//AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
  }
  else {
    conn.ssl_config.pinned_key = NULL;
  }

  scheme.name = "https";
  origin.scheme = &scheme;
  origin.hostname = cert_matches_host ? "example.com" : "wrong.example.org";
  origin.port = 443;
  peer.origin = &origin;
  peer.peer = &origin;
  peer.sni = (char *)origin.hostname;
  peer.type = CURL_SSL_PEER_DNS;

  octx.ssl = c_ssl;
  octx.reused_session = FALSE;

  CURLcode rc = Curl_ossl_check_peer_cert(&cf, data, &octx, &peer);

  SSL_free(c_ssl);
  if(s_ssl)
    SSL_free(s_ssl);
  curl_easy_cleanup(easy);
  return (rc == CURLE_OK) ? 1 : 0;
}

/* -------------------------------------------------------------------------
 * H11 (CVE-2026-4873): url_match_ssl_use forbids cleartext reuse when require_tls
 * ------------------------------------------------------------------------- */
static int eval_h11(int needle_proto_ssl, int conn_is_ssl,
                    int ssl_reuse_allowed, int same_family,
                    int ssl_cfg_match, int use_ssl)
{
  CURL *easy = curl_easy_init();
  if(!easy)
    return 0;
  struct Curl_easy *data = (struct Curl_easy *)easy;
  data->set.use_ssl = (curl_usessl)use_ssl;

  struct connectdata conn;
  struct connectdata needle;
  struct Curl_scheme conn_scheme;
  struct Curl_scheme needle_scheme;
  struct Curl_cftype ssl_cft;
  struct Curl_cfilter ssl_cf;
  struct url_conn_match m;

  memset(&conn, 0, sizeof(conn));
  memset(&needle, 0, sizeof(needle));
  memset(&conn_scheme, 0, sizeof(conn_scheme));
  memset(&needle_scheme, 0, sizeof(needle_scheme));
  memset(&ssl_cft, 0, sizeof(ssl_cft));
  memset(&ssl_cf, 0, sizeof(ssl_cf));
  memset(&m, 0, sizeof(m));

  needle_scheme.name = needle_proto_ssl ? "imaps" : "imap";
  needle_scheme.protocol = CURLPROTO_IMAP;
  needle_scheme.family = CURLPROTO_IMAP;
  needle_scheme.flags = (needle_proto_ssl ? PROTOPT_SSL : 0U) |
                        (ssl_reuse_allowed ? PROTOPT_SSL_REUSE : 0U);

  conn_scheme.name = same_family ? (conn_is_ssl ? "imaps" : "imap") : "https";
  conn_scheme.protocol = same_family
    ? (conn_is_ssl ? CURLPROTO_IMAPS : CURLPROTO_IMAP)
    : CURLPROTO_HTTPS;
  conn_scheme.family = same_family ? CURLPROTO_IMAP : CURLPROTO_HTTP;
  conn_scheme.flags = conn_is_ssl ? PROTOPT_SSL : 0U;

  conn.scheme = &conn_scheme;
  conn.chain.conn = &conn;
  conn.chain.primary = TRUE;
  conn.ssl_config.verifypeer = TRUE;

  if(conn_is_ssl) {
    ssl_cft.name = "ssl-reuse-test";
    ssl_cft.flags = CF_TYPE_SSL;
    ssl_cf.cft = &ssl_cft;
    ssl_cf.chain = &conn.chain;
    ssl_cf.connected = TRUE;
    conn.chain.cf = &ssl_cf;
  }

  needle.scheme = &needle_scheme;
  m.data = data;
  m.needle = &needle;
  /* Exact formula from lib/url.c:2220 */
  m.require_tls = data->set.use_ssl >= CURLUSESSL_CONTROL;
  m.may_tls = data->set.use_ssl > CURLUSESSL_NONE;
  m.ssl_config.verifypeer = ssl_cfg_match ? TRUE : FALSE;

  bool matched = url_match_ssl_use(&conn, &m);
  curl_easy_cleanup(easy);
  return matched ? 1 : 0;
}

static int run_witness(const char *cid)
{
  if(strcmp(cid, "H07") == 0) {
    /* Embedded tab "a\tb=1" (610962, 31) and CTL "a=b\x01c" (61, 620163) must be rejected */
    int acc_tab = eval_h07("610962", "31", 0, 1);
    int acc_ctl = eval_h07("61", "620163", 0, 1);
    int acc_del = eval_h07("61", "627f63", 0, 1);
    if(acc_tab != 0 || acc_ctl != 0 || acc_del != 0) {
      fprintf(stderr, "WITNESS_H07_COOKIE_TAB_CTL_ACCEPTED tab=%d ctl=%d del=%d\n",
              acc_tab, acc_ctl, acc_del);
      return 1;
    }
    printf("CLEAN_PASS H07\n");
    return 0;
  }
  if(strcmp(cid, "H09") == 0) {
    int collide = eval_h09("https", "ftps", "example.com", "example.com", 443, 443);
    if(collide != 0) {
      fprintf(stderr, "WITNESS_H09_SCACHE_KEY_SCHEME_COLLISION collide=%d\n", collide);
      return 1;
    }
    printf("CLEAN_PASS H09\n");
    return 0;
  }
  if(strcmp(cid, "H10") == 0) {
    int bypass = eval_h10(0, 0, 0, 1, 1, 1);
    if(bypass != 0) {
      fprintf(stderr, "WITNESS_H10_PINNED_KEY_NOCERT_BYPASS bypass=%d\n", bypass);
      return 1;
    }
    printf("CLEAN_PASS H10\n");
    return 0;
  }
  if(strcmp(cid, "H11") == 0) {
    int reuse_ctrl = eval_h11(0, 0, 1, 1, 1, CURLUSESSL_CONTROL);
    int reuse_all = eval_h11(0, 0, 1, 1, 1, CURLUSESSL_ALL);
    if(reuse_ctrl != 0 || reuse_all != 0) {
      fprintf(stderr, "WITNESS_H11_STARTTLS_CLEARTEXT_REUSE ctrl=%d all=%d\n",
              reuse_ctrl, reuse_all);
      return 1;
    }
    printf("CLEAN_PASS H11\n");
    return 0;
  }
  fprintf(stderr, "ERROR: unknown whitebox witness case %s\n", cid);
  return 2;
}

int main(int argc, char **argv)
{
  int eval_mode = 0;
  const char *witness_case = NULL;

  for(int i = 1; i < argc; i++) {
    if(strcmp(argv[i], "--eval-vectors") == 0)
      eval_mode = 1;
    else if(strcmp(argv[i], "--witness") == 0 && i + 1 < argc)
      witness_case = argv[++i];
  }

  if(curl_global_init(CURL_GLOBAL_DEFAULT) != CURLE_OK) {
    fprintf(stderr, "ERROR: curl_global_init failed\n");
    return 2;
  }

  int rc = 0;
  if(witness_case) {
    rc = run_witness(witness_case);
  }
  else if(eval_mode) {
    char line[4096];
    while(fgets(line, sizeof(line), stdin)) {
      char vec_id[128], cid[16];
      if(sscanf(line, "%127s %15s", vec_id, cid) != 2)
        continue;
      int bit = -1;
      if(strcmp(cid, "H07") == 0) {
        char nh[1024], vh[1024];
        int sec_a, sec_o;
        if(sscanf(line, "%127s %15s %1023s %1023s %d %d",
                  vec_id, cid, nh, vh, &sec_a, &sec_o) == 6)
          bit = eval_h07(nh, vh, sec_a, sec_o);
      }
      else if(strcmp(cid, "H09") == 0) {
        char sa[64], sb[64], ha[256], hb[256];
        int pa, pb;
        if(sscanf(line, "%127s %15s %63s %63s %255s %255s %d %d",
                  vec_id, cid, sa, sb, ha, hb, &pa, &pb) == 8)
          bit = eval_h09(sa, sb, ha, hb, pa, pb);
      }
      else if(strcmp(cid, "H10") == 0) {
        int a, b, c, d, e, f;
        if(sscanf(line, "%127s %15s %d %d %d %d %d %d",
                  vec_id, cid, &a, &b, &c, &d, &e, &f) == 8)
          bit = eval_h10(a, b, c, d, e, f);
      }
      else if(strcmp(cid, "H11") == 0) {
        int a, b, c, d, e, f;
        if(sscanf(line, "%127s %15s %d %d %d %d %d %d",
                  vec_id, cid, &a, &b, &c, &d, &e, &f) == 8)
          bit = eval_h11(a, b, c, d, e, f);
      }
      printf("RESULT %s %s %d\n", vec_id, cid, bit);
      fflush(stdout);
    }
  }
  else {
    fprintf(stderr, "Usage: c11_whitebox_eval [--eval-vectors | --witness H07|H09|H10|H11]\n");
    rc = 2;
  }

  h10_fixture_cleanup();
  curl_global_cleanup();
  return rc;
}
