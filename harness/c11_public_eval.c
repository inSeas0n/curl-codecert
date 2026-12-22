/*
 * CurlCodeCert (#70) — Public C11 API Evaluation & Witness Harness (H01, H03, H05, H08)
 *
 * Links directly against ASan+UBSan lib/.libs/libcurl.a (0 edits to third_party/).
 * - H01 (CVE-2026-125700, lib/setopt.c:1368-1371): public CURLOPT_MIMEPOST +
 *   CURLOPT_HTTPHEADER + curl_easy_duphandle; binds mimepostp->userheaders via
 *   libcurl's Curl_mime_frzn_headers (same path as lib/imap.c:872) and reads
 *   mimepostp->userheaders lifetime state via urldata.h.
 * - H03 (CVE-2026-92391, lib/mime.c:1116-1140): pure public curl_mime_init /
 *   curl_mime_addpart / curl_mime_subparts / curl_mime_free on bounded-stack
 *   pthread inside fork() child.
 * - H05 (CVE-2026-9079, lib/setopt.c:1642-1643): pure public CURLOPT_PROXYUSERPWD +
 *   curl_easy_perform against ephemeral 127.0.0.1 loopback HTTP proxy (zero struct peeking).
 * - H08 (CVE-2026-87862, lib/hsts.c:496): pure public CURLOPT_HSTS_CTRL +
 *   CURLOPT_HSTSREADFUNCTION + CURLOPT_HSTSWRITEFUNCTION + curl_easy_duphandle/cleanup.
 *
 * Zero hardcoded C test tables. Zero harness pre-checks. Zero shell/exec calls.
 */

#define _GNU_SOURCE
#include <errno.h>
#include <inttypes.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "curl_setup.h"
#include "urldata.h"
#include "mime.h"
#include <curl/curl.h>

/* -------------------------------------------------------------------------
 * Shared HTTP response capture buffer (for H05 proxy response parsing)
 * ------------------------------------------------------------------------- */
struct resp_buf {
  char data[4096];
  size_t len;
};

static size_t write_resp_cb(char *ptr, size_t size, size_t nmemb, void *userdata)
{
  struct resp_buf *rb = (struct resp_buf *)userdata;
  size_t n = size * nmemb;
  size_t avail = sizeof(rb->data) - 1 - rb->len;
  size_t copy = n < avail ? n : avail;
  if(copy > 0) {
    memcpy(rb->data + rb->len, ptr, copy);
    rb->len += copy;
    rb->data[rb->len] = '\0';
  }
  return n;
}

/* -------------------------------------------------------------------------
 * H01 (CVE-2026-125700): CURLOPT_HTTPHEADER clears mimepostp->userheaders
 * Returns 1 iff target handle's mimepostp->userheaders is non-NULL.
 * ------------------------------------------------------------------------- */
static int eval_h01(int has_mimepost, int initial_hdr_count,
                    int replace_httpheader, int replace_with_null,
                    int dup_handle)
{
  CURL *h = curl_easy_init();
  CURL *dup = NULL;
  curl_mime *mime = NULL;
  struct curl_slist *hdrs1 = NULL;
  struct curl_slist *hdrs2 = NULL;
  int has_userheaders = 0;

  if(!h)
    return 0;

  if(has_mimepost) {
    mime = curl_mime_init(h);
    if(mime) {
      curl_mimepart *p = curl_mime_addpart(mime);
      if(p)
        (void)curl_mime_data(p, "payload", CURL_ZERO_TERMINATED);
      (void)curl_easy_setopt(h, CURLOPT_MIMEPOST, mime);
    }
  }

  for(int i = 0; i < initial_hdr_count; i++) {
    char hline[64];
    snprintf(hline, sizeof(hline), "X-CurlCert-%d: initial-%d", i, i);
    hdrs1 = curl_slist_append(hdrs1, hline);
  }
  if(hdrs1)
    (void)curl_easy_setopt(h, CURLOPT_HTTPHEADER, hdrs1);

  /* Bind mimepostp->userheaders identically to lib/imap.c:872 & lib/smtp.c:1017 */
  {
    struct Curl_easy *easy = (struct Curl_easy *)h;
    if(easy->set.a.mimepostp && easy->set.a.headers)
      (void)Curl_mime_frzn_headers(easy->set.a.mimepostp, easy->set.a.headers);
  }

  if(replace_httpheader) {
    if(replace_with_null) {
      (void)curl_easy_setopt(h, CURLOPT_HTTPHEADER, NULL);
    }
    else {
      hdrs2 = curl_slist_append(hdrs2, "X-CurlCert-New: fresh");
      (void)curl_easy_setopt(h, CURLOPT_HTTPHEADER, hdrs2);
    }
  }

  /* Free initial slist after replacement/setup */
  curl_slist_free_all(hdrs1);
  hdrs1 = NULL;

  if(dup_handle) {
    dup = curl_easy_duphandle(h);
    if(dup) {
      struct Curl_easy *de = (struct Curl_easy *)dup;
      if(de->set.a.mimepostp && de->set.a.mimepostp->userheaders)
        has_userheaders = 1;
    }
  }
  else {
    struct Curl_easy *easy = (struct Curl_easy *)h;
    if(easy->set.a.mimepostp && easy->set.a.mimepostp->userheaders)
      has_userheaders = 1;
  }

  if(dup)
    curl_easy_cleanup(dup);
  curl_easy_cleanup(h);
  if(mime)
    curl_mime_free(mime);
  if(hdrs2)
    curl_slist_free_all(hdrs2);
  return has_userheaders;
}

/* -------------------------------------------------------------------------
 * H03 (CVE-2026-92391): Iterative O(1)-stack curl_mime_free
 * Returns 1 iff bounded-stack pthread cleanly frees a non-null non-empty MIME tree.
 * ------------------------------------------------------------------------- */
static void *h03_free_worker(void *arg)
{
  curl_mime *m = (curl_mime *)arg;
  curl_mime_free(m);
  return NULL;
}

static int eval_h03(int nesting_depth, int stack_limit_kib,
                    int part_count, int null_mime)
{
  if(null_mime) {
    curl_mime_free(NULL);
    return 0;
  }
  if(part_count <= 0) {
    CURL *h = curl_easy_init();
    if(h) {
      curl_mime *m = curl_mime_init(h);
      curl_mime_free(m);
      curl_easy_cleanup(h);
    }
    return 0;
  }

  fflush(stdout);
  fflush(stderr);
  pid_t pid = fork();
  if(pid < 0)
    return 0;
  if(pid == 0) {
    CURL *h = curl_easy_init();
    if(!h)
      _exit(2);
    curl_mime *root = curl_mime_init(h);
    if(!root)
      _exit(3);
    curl_mime *cur = root;
    int levels = nesting_depth > 0 ? nesting_depth : 0;
    int created_parts = 0;
    for(int i = 0; i < levels; i++) {
      curl_mimepart *p = curl_mime_addpart(cur);
      curl_mime *sub = curl_mime_init(h);
      if(!p || !sub)
        _exit(4);
      if(curl_mime_subparts(p, sub) != CURLE_OK)
        _exit(5);
      cur = sub;
      created_parts++;
    }
    int extra_leaves = (part_count > created_parts) ? (part_count - created_parts) : 1;
    if(extra_leaves > 64)
      extra_leaves = 64;
    for(int j = 0; j < extra_leaves; j++) {
      curl_mimepart *leaf = curl_mime_addpart(cur);
      if(!leaf)
        _exit(6);
      (void)curl_mime_data(leaf, "leaf", 4);
    }

    pthread_attr_t attr;
    if(pthread_attr_init(&attr) != 0)
      _exit(7);
    size_t st_bytes = (stack_limit_kib > 0) ? ((size_t)stack_limit_kib * 1024U) : 0U;
    if(pthread_attr_setstacksize(&attr, st_bytes) != 0) {
      pthread_attr_destroy(&attr);
      curl_mime_free(root);
      curl_easy_cleanup(h);
      _exit(42);
    }

    pthread_t th;
    if(pthread_create(&th, &attr, h03_free_worker, root) != 0) {
      pthread_attr_destroy(&attr);
      curl_mime_free(root);
      curl_easy_cleanup(h);
      _exit(43);
    }
    pthread_attr_destroy(&attr);
    pthread_join(th, NULL);
    curl_easy_cleanup(h);
    _exit(0);
  }

  int status = 0;
  if(waitpid(pid, &status, 0) < 0)
    return 0;
  return (WIFEXITED(status) && WEXITSTATUS(status) == 0) ? 1 : 0;
}

static const char *decode_opt_str(const char *tok)
{
  if(!tok || strcmp(tok, "__NULL__") == 0)
    return NULL;
  if(strcmp(tok, "__EMPTY__") == 0)
    return "";
  return tok;
}

static void canonicalize_hsts_host(const char *host, char *out, size_t out_sz)
{
  if(!host || out_sz == 0) {
    if(out_sz > 0)
      out[0] = '\0';
    return;
  }
  size_t len = strlen(host);
  if(len > 0 && host[0] == '.') {
    host++;
    len--;
  }
  if(len > 0 && host[len - 1] == '.')
    len--;
  if(len >= out_sz)
    len = out_sz - 1;
  memcpy(out, host, len);
  out[len] = '\0';
}

/* -------------------------------------------------------------------------
 * H05 (CVE-2026-9079): CURLOPT_PROXYUSERPWD unconditionally clears old password
 * Feeds exact golden-vector credential strings into CURLOPT_PROXYUSERPWD.
 * Returns 1 iff proxy wire request carries a non-empty password in Proxy-Authorization.
 * ------------------------------------------------------------------------- */
static int eval_h05(int proxy_port, const char *init_userpwd,
                    const char *second_userpwd, int do_second_set)
{
  CURL *h = curl_easy_init();
  struct resp_buf rb;
  char proxy_url[128];
  memset(&rb, 0, sizeof(rb));
  if(!h)
    return 0;

  snprintf(proxy_url, sizeof(proxy_url), "http://127.0.0.1:%d", proxy_port);
  (void)curl_easy_setopt(h, CURLOPT_PROXY, proxy_url);
  (void)curl_easy_setopt(h, CURLOPT_URL, "http://example.invalid/h05");
  (void)curl_easy_setopt(h, CURLOPT_PROXYAUTH, (long)CURLAUTH_BASIC);
  (void)curl_easy_setopt(h, CURLOPT_WRITEFUNCTION, write_resp_cb);
  (void)curl_easy_setopt(h, CURLOPT_WRITEDATA, &rb);
  (void)curl_easy_setopt(h, CURLOPT_TIMEOUT, 5L);

  (void)curl_easy_setopt(h, CURLOPT_PROXYUSERPWD, init_userpwd);

  if(do_second_set)
    (void)curl_easy_setopt(h, CURLOPT_PROXYUSERPWD, second_userpwd);

  CURLcode rc = curl_easy_perform(h);
  curl_easy_cleanup(h);
  if(rc != CURLE_OK)
    return 0;
  return strstr(rb.data, "PROXY_PASS=1") ? 1 : 0;
}

/* -------------------------------------------------------------------------
 * H08 (CVE-2026-87862): hsts_add_host_expire uses exact-match hsts_check(..., FALSE)
 * Returns 1 iff child entry is preserved in HSTS writeout with >= child expire.
 * ------------------------------------------------------------------------- */
struct hsts_item {
  char name[128];
  char expire[32];
  unsigned int include_sub;
};

struct hsts_read_ctx {
  struct hsts_item items[2];
  int count;
  int idx;
};

struct hsts_write_ctx {
  struct hsts_item items[16];
  int count;
};

static CURLSTScode hsts_read_cb(CURL *easy, struct curl_hstsentry *sts, void *userp)
{
  struct hsts_read_ctx *ctx = (struct hsts_read_ctx *)userp;
  (void)easy;
  if(ctx->idx >= ctx->count)
    return CURLSTS_DONE;
  struct hsts_item *it = &ctx->items[ctx->idx++];
  snprintf(sts->name, sts->namelen, "%s", it->name);
  sts->includeSubDomains = it->include_sub ? 1U : 0U;
  snprintf(sts->expire, sizeof(sts->expire), "%s", it->expire);
  return CURLSTS_OK;
}

static CURLSTScode hsts_write_cb(CURL *easy, struct curl_hstsentry *sts,
                                 struct curl_index *count, void *userp)
{
  struct hsts_write_ctx *ctx = (struct hsts_write_ctx *)userp;
  (void)easy;
  (void)count;
  if(ctx->count < 16) {
    struct hsts_item *dst = &ctx->items[ctx->count++];
    snprintf(dst->name, sizeof(dst->name), "%s", sts->name);
    snprintf(dst->expire, sizeof(dst->expire), "%s", sts->expire);
    dst->include_sub = sts->includeSubDomains ? 1U : 0U;
  }
  return CURLSTS_OK;
}

static time_t map_model_ts(uint64_t ts, uint64_t now_ts, time_t real_now)
{
  if(ts <= now_ts)
    return real_now - 86400;
  uint64_t diff = ts - now_ts;
  uint64_t max_off = (uint64_t)86400 * 365 * 4;
  uint64_t off;
  if(diff <= 500000ULL)
    off = 3600ULL + diff * 60ULL;
  else
    off = 3600ULL + diff;
  if(off > max_off)
    off = max_off;
  return real_now + (time_t)off;
}

static void fmt_hsts_utc(time_t t, char out[32])
{
  struct tm tm_utc;
  gmtime_r(&t, &tm_utc);
  snprintf(out, 32, "%04d%02d%02d %02d:%02d:%02d",
           tm_utc.tm_year + 1900, tm_utc.tm_mon + 1, tm_utc.tm_mday,
           tm_utc.tm_hour, tm_utc.tm_min, tm_utc.tm_sec);
}

static int run_hsts_roundtrip(const struct hsts_read_ctx *rctx_in,
                              const char *expected_host,
                              const char *min_expire_str)
{
  struct hsts_read_ctx rctx = *rctx_in;
  struct hsts_write_ctx wctx;
  memset(&wctx, 0, sizeof(wctx));

  CURL *h = curl_easy_init();
  if(!h)
    return 0;
  (void)curl_easy_setopt(h, CURLOPT_HSTS_CTRL, (long)CURLHSTS_ENABLE);
  (void)curl_easy_setopt(h, CURLOPT_HSTSREADFUNCTION, hsts_read_cb);
  (void)curl_easy_setopt(h, CURLOPT_HSTSREADDATA, &rctx);
  (void)curl_easy_setopt(h, CURLOPT_HSTSWRITEFUNCTION, hsts_write_cb);
  (void)curl_easy_setopt(h, CURLOPT_HSTSWRITEDATA, &wctx);

  /* curl_easy_duphandle invokes Curl_hsts_loadcb(outcurl, outcurl->hsts) at lib/easy.c:1143 */
  CURL *dup = curl_easy_duphandle(h);
  if(dup)
    curl_easy_cleanup(dup); /* invokes Curl_hsts_save -> CURLOPT_HSTSWRITEFUNCTION */
  curl_easy_cleanup(h);

  for(int i = 0; i < wctx.count; i++) {
    if(strcmp(wctx.items[i].name, expected_host) == 0 &&
       strcmp(wctx.items[i].expire, min_expire_str) >= 0) {
      return 1;
    }
  }
  return 0;
}

static int eval_h08(const char *parent_host, int parent_subdomains,
                    uint64_t parent_expire, const char *child_host,
                    uint64_t child_expire, uint64_t now_ts)
{
  time_t real_now = time(NULL);
  time_t pt = map_model_ts(parent_expire, now_ts, real_now);
  time_t ct = map_model_ts(child_expire, now_ts, real_now);
  char p_str[32], c_str[32];
  char canon_parent[128], canon_child[128];
  fmt_hsts_utc(pt, p_str);
  fmt_hsts_utc(ct, c_str);
  canonicalize_hsts_host(parent_host, canon_parent, sizeof(canon_parent));
  canonicalize_hsts_host(child_host, canon_child, sizeof(canon_child));

  struct hsts_read_ctx rctx;
  memset(&rctx, 0, sizeof(rctx));
  snprintf(rctx.items[0].name, sizeof(rctx.items[0].name), "%s", parent_host ? parent_host : "");
  snprintf(rctx.items[0].expire, sizeof(rctx.items[0].expire), "%s", p_str);
  rctx.items[0].include_sub = parent_subdomains ? 1U : 0U;

  snprintf(rctx.items[1].name, sizeof(rctx.items[1].name), "%s", child_host ? child_host : "");
  snprintf(rctx.items[1].expire, sizeof(rctx.items[1].expire), "%s", c_str);
  rctx.items[1].include_sub = 0U;
  rctx.count = 2;

  int pair_ok = run_hsts_roundtrip(&rctx, canon_child, c_str);
  if(strcmp(canon_parent, canon_child) != 0)
    return pair_ok;

  /* When child == parent host, verify via libcurl itself whether child entry alone is live */
  struct hsts_read_ctx solo;
  memset(&solo, 0, sizeof(solo));
  solo.items[0] = rctx.items[1];
  solo.count = 1;
  int solo_ok = run_hsts_roundtrip(&solo, canon_child, c_str);
  return (pair_ok && solo_ok) ? 1 : 0;
}

/* -------------------------------------------------------------------------
 * Witness mode (--witness H01|H03|H05|H08):
 * Returns 0 on clean curl-8.24.0; prints canonical WITNESS_Hxx_* and returns 1
 * when the reverted bug is reproduced.
 * ------------------------------------------------------------------------- */
static int run_witness(const char *cid, int proxy_port)
{
  if(strcmp(cid, "H01") == 0) {
    int stale_direct = eval_h01(1, 1, 1, 1, 0);
    int stale_dup = eval_h01(1, 1, 1, 0, 1);
    if(stale_direct != 0 || stale_dup != 0) {
      fprintf(stderr, "WITNESS_H01_MIME_HTTPHEADER_UAF stale_direct=%d stale_dup=%d\n",
              stale_direct, stale_dup);
      return 1;
    }
    printf("CLEAN_PASS H01\n");
    return 0;
  }
  if(strcmp(cid, "H03") == 0) {
    int ok = eval_h03(2000, 256, 2001, 0);
    if(ok != 1) {
      fprintf(stderr, "WITNESS_H03_MIME_FREE_RECURSION depth=2000 stack_kib=256 ok=%d\n", ok);
      return 1;
    }
    printf("CLEAN_PASS H03\n");
    return 0;
  }
  if(strcmp(cid, "H05") == 0) {
    int leak_user_only = eval_h05(proxy_port, "alice:secret", "bob", 1);
    int leak_null = eval_h05(proxy_port, "alice:secret", NULL, 1);
    if(leak_user_only != 0 || leak_null != 0) {
      fprintf(stderr, "WITNESS_H05_PROXYUSERPWD_STALE_PASS leak_user_only=%d leak_null=%d\n",
              leak_user_only, leak_null);
      return 1;
    }
    printf("CLEAN_PASS H05\n");
    return 0;
  }
  if(strcmp(cid, "H08") == 0) {
    int preserved = eval_h08("example.com", 1, 2000, "sub.example.com", 3000, 1000);
    if(preserved != 1) {
      fprintf(stderr, "WITNESS_H08_HSTS_SUBDOMAIN_SHADOW preserved=%d\n", preserved);
      return 1;
    }
    printf("CLEAN_PASS H08\n");
    return 0;
  }
  fprintf(stderr, "ERROR: unknown public witness case %s\n", cid);
  return 2;
}

int main(int argc, char **argv)
{
  int eval_mode = 0;
  const char *witness_case = NULL;
  int proxy_port = 0;

  for(int i = 1; i < argc; i++) {
    if(strcmp(argv[i], "--eval-vectors") == 0)
      eval_mode = 1;
    else if(strcmp(argv[i], "--witness") == 0 && i + 1 < argc)
      witness_case = argv[++i];
    else if(strcmp(argv[i], "--proxy-port") == 0 && i + 1 < argc)
      proxy_port = atoi(argv[++i]);
  }

  if(curl_global_init(CURL_GLOBAL_DEFAULT) != CURLE_OK) {
    fprintf(stderr, "ERROR: curl_global_init failed\n");
    return 2;
  }

  int rc = 0;
  if(witness_case) {
    rc = run_witness(witness_case, proxy_port);
  }
  else if(eval_mode) {
    char line[1024];
    while(fgets(line, sizeof(line), stdin)) {
      char vec_id[128], cid[16];
      if(sscanf(line, "%127s %15s", vec_id, cid) != 2)
        continue;
      int bit = -1;
      if(strcmp(cid, "H01") == 0) {
        int a, b, c, d, e;
        if(sscanf(line, "%127s %15s %d %d %d %d %d", vec_id, cid, &a, &b, &c, &d, &e) == 7)
          bit = eval_h01(a, b, c, d, e);
      }
      else if(strcmp(cid, "H03") == 0) {
        int a, b, c, d;
        if(sscanf(line, "%127s %15s %d %d %d %d", vec_id, cid, &a, &b, &c, &d) == 6)
          bit = eval_h03(a, b, c, d);
      }
      else if(strcmp(cid, "H05") == 0) {
        char init_tok[256], sec_tok[256];
        int do_second;
        if(sscanf(line, "%127s %15s %255s %255s %d",
                  vec_id, cid, init_tok, sec_tok, &do_second) == 5)
          bit = eval_h05(proxy_port, decode_opt_str(init_tok),
                         decode_opt_str(sec_tok), do_second);
      }
      else if(strcmp(cid, "H08") == 0) {
        char ph_tok[128], ch_tok[128];
        int ps;
        unsigned long long pe, ce, nt;
        if(sscanf(line, "%127s %15s %127s %d %llu %127s %llu %llu",
                  vec_id, cid, ph_tok, &ps, &pe, ch_tok, &ce, &nt) == 8)
          bit = eval_h08(decode_opt_str(ph_tok), ps, (uint64_t)pe,
                         decode_opt_str(ch_tok), (uint64_t)ce, (uint64_t)nt);
      }
      printf("RESULT %s %s %d\n", vec_id, cid, bit);
      fflush(stdout);
    }
  }
  else {
    fprintf(stderr, "Usage: c11_public_eval [--eval-vectors | --witness H01|H03|H05|H08] --proxy-port P\n");
    rc = 2;
  }

  curl_global_cleanup();
  return rc;
}
