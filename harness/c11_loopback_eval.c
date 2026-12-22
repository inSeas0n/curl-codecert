/*
 * CurlCodeCert (#70) — Real Loopback Protocol Evaluation & Witness Harness (H02, H04, H06, H12)
 *
 * 100% pure public <curl/curl.h> API linking ASan+UBSan lib/.libs/libcurl.a.
 * Zero internal curl headers! Zero struct peeking! Zero hardcoded test tables!
 * Zero shell/exec calls!
 *
 * - H02 (CVE-2026-111954, lib/transfer.c:582-583): reused handle after failed 307 redirect
 *   upload leaving pending rewind_read=TRUE; verifies Curl_pretransfer reset.
 * - H04 (CVE-2026-3783, lib/http.c:685-692,798-804): CURLOPT_XOAUTH2_BEARER across
 *   same-origin vs cross-origin (127.0.0.1 -> 127.0.0.2) redirects.
 * - H06 (CVE-2026-11856, lib/http_digest.c:145): reused handle HTTP Digest nonce
 *   isolation across origin/credential changes.
 * - H12 (CVE-2026-87864, lib/imap.c:894-901): IMAP APPEND with CURLOPT_CRLF=1 or
 *   unknown infilesize must fail with CURLE_UPLOAD_FAILED before sending APPEND {-1}.
 */

#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <curl/curl.h>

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

struct upload_src {
  const char *buf;
  size_t len;
  size_t pos;
};

static size_t read_src_cb(char *dst, size_t size, size_t nmemb, void *userdata)
{
  struct upload_src *src = (struct upload_src *)userdata;
  size_t max_n = size * nmemb;
  size_t rem = (src->pos < src->len) ? (src->len - src->pos) : 0;
  size_t take = rem < max_n ? rem : max_n;
  if(take > 0) {
    memcpy(dst, src->buf + src->pos, take);
    src->pos += take;
  }
  return take;
}

static int http_get_text(const char *url, struct resp_buf *rb)
{
  CURL *h = curl_easy_init();
  memset(rb, 0, sizeof(*rb));
  if(!h)
    return 0;
  (void)curl_easy_setopt(h, CURLOPT_URL, url);
  (void)curl_easy_setopt(h, CURLOPT_WRITEFUNCTION, write_resp_cb);
  (void)curl_easy_setopt(h, CURLOPT_WRITEDATA, rb);
  (void)curl_easy_setopt(h, CURLOPT_TIMEOUT, 5L);
  CURLcode rc = curl_easy_perform(h);
  curl_easy_cleanup(h);
  return rc == CURLE_OK;
}

/* -------------------------------------------------------------------------
 * H02 (CVE-2026-111954): Curl_pretransfer rewind_read & reader reset
 * ------------------------------------------------------------------------- */
static int eval_h02(int port_a, int dead_port, int prior_redirect_fail,
                    int upload_body_len, int is_put, int server_status_ok)
{
  CURL *h = curl_easy_init();
  struct resp_buf rb;
  char url[256];
  if(!h)
    return 0;

  if(prior_redirect_fail) {
    /* Transfer 1: POST with POSTFIELDS (cr-buf reader) -> 307 redirect with MAXREDIRS=0
     * aborts in Curl_follow BEFORE redirect Curl_connect, leaving data->req.rewind_read=TRUE
     * and the cr-buf reader alive on data->req.reader.stack. */
    size_t sz1 = 4096;
    char *buf1 = (char *)malloc(sz1);
    if(!buf1) {
      curl_easy_cleanup(h);
      return 0;
    }
    memset(buf1, 'A', sz1);
    memset(&rb, 0, sizeof(rb));

    struct curl_slist *no_expect = curl_slist_append(NULL, "Expect:");
    snprintf(url, sizeof(url), "http://127.0.0.1:%d/h02_redir?dead_port=%d",
             port_a, dead_port);
    (void)curl_easy_setopt(h, CURLOPT_URL, url);
    (void)curl_easy_setopt(h, CURLOPT_HTTPHEADER, no_expect);
    (void)curl_easy_setopt(h, CURLOPT_POST, 1L);
    (void)curl_easy_setopt(h, CURLOPT_POSTFIELDS, buf1);
    (void)curl_easy_setopt(h, CURLOPT_POSTFIELDSIZE_LARGE, (curl_off_t)sz1);
    (void)curl_easy_setopt(h, CURLOPT_FOLLOWLOCATION, 1L);
    (void)curl_easy_setopt(h, CURLOPT_MAXREDIRS, 0L);
    (void)curl_easy_setopt(h, CURLOPT_WRITEFUNCTION, write_resp_cb);
    (void)curl_easy_setopt(h, CURLOPT_WRITEDATA, &rb);
    (void)curl_easy_setopt(h, CURLOPT_TIMEOUT, 5L);

    /* Expected CURLE_TOO_MANY_REDIRECTS (47) with rewind_read still pending */
    (void)curl_easy_perform(h);
    (void)curl_easy_setopt(h, CURLOPT_HTTPHEADER, NULL);
    (void)curl_easy_setopt(h, CURLOPT_POSTFIELDS, NULL);
    curl_slist_free_all(no_expect);
    free(buf1);
  }

  /* Transfer 2 on the SAME easy handle */
  size_t sz2 = (upload_body_len > 0) ? (size_t)upload_body_len : 0;
  char *buf2 = sz2 > 0 ? (char *)malloc(sz2) : NULL;
  if(buf2)
    memset(buf2, 'B', sz2);

  /* When prior_redirect_fail && is_put && sz2 > 0 && server_status_ok, exercise
   * Curl_client_read directly via a file:// upload on the reused handle first so a
   * missing Curl_pretransfer reset (CVE-2026-111954) reads Transfer 1's stale reader
   * instead of Transfer 2's fresh READFUNCTION payload. */
  if(prior_redirect_fail && is_put && sz2 > 0 && server_status_ok) {
    char tmp_path[] = "/tmp/curl_h02_ul_XXXXXX";
    int fd = mkstemp(tmp_path);
    if(fd < 0) {
      free(buf2);
      curl_easy_cleanup(h);
      return 0;
    }
    close(fd);
    struct upload_src fsrc = { buf2, sz2, 0 };
    char furl[512];
    snprintf(furl, sizeof(furl), "file://%s", tmp_path);
    (void)curl_easy_setopt(h, CURLOPT_URL, furl);
    (void)curl_easy_setopt(h, CURLOPT_POST, 0L);
    (void)curl_easy_setopt(h, CURLOPT_UPLOAD, 1L);
    (void)curl_easy_setopt(h, CURLOPT_READFUNCTION, read_src_cb);
    (void)curl_easy_setopt(h, CURLOPT_READDATA, &fsrc);
    (void)curl_easy_setopt(h, CURLOPT_INFILESIZE_LARGE, (curl_off_t)sz2);
    (void)curl_easy_setopt(h, CURLOPT_FOLLOWLOCATION, 0L);
    CURLcode frc = curl_easy_perform(h);
    int payload_ok = 0;
    if(frc == CURLE_OK) {
      FILE *fp = fopen(tmp_path, "rb");
      if(fp) {
        char *got = (char *)malloc(sz2 + 1);
        if(got) {
          size_t nr = fread(got, 1, sz2 + 1, fp);
          if(nr == sz2 && memcmp(got, buf2, sz2) == 0)
            payload_ok = 1;
          free(got);
        }
        fclose(fp);
      }
    }
    unlink(tmp_path);
    if(!payload_ok) {
      free(buf2);
      curl_easy_cleanup(h);
      return 0;
    }
  }

  struct upload_src src2 = { buf2 ? buf2 : "", sz2, 0 };
  memset(&rb, 0, sizeof(rb));

  snprintf(url, sizeof(url), "http://127.0.0.1:%d/h02_target?status=%d",
           port_a, server_status_ok ? 200 : 500);
  (void)curl_easy_setopt(h, CURLOPT_URL, url);
  (void)curl_easy_setopt(h, CURLOPT_POST, 0L);
  (void)curl_easy_setopt(h, CURLOPT_FOLLOWLOCATION, 0L);
  (void)curl_easy_setopt(h, CURLOPT_FAILONERROR, 1L);
  (void)curl_easy_setopt(h, CURLOPT_WRITEFUNCTION, write_resp_cb);
  (void)curl_easy_setopt(h, CURLOPT_WRITEDATA, &rb);
  (void)curl_easy_setopt(h, CURLOPT_TIMEOUT, 5L);

  if(is_put) {
    (void)curl_easy_setopt(h, CURLOPT_UPLOAD, 1L);
    (void)curl_easy_setopt(h, CURLOPT_READFUNCTION, read_src_cb);
    (void)curl_easy_setopt(h, CURLOPT_READDATA, &src2);
    (void)curl_easy_setopt(h, CURLOPT_INFILESIZE_LARGE, (curl_off_t)sz2);
  }
  else {
    (void)curl_easy_setopt(h, CURLOPT_UPLOAD, 0L);
    (void)curl_easy_setopt(h, CURLOPT_HTTPGET, 1L);
    (void)curl_easy_setopt(h, CURLOPT_READFUNCTION, NULL);
    (void)curl_easy_setopt(h, CURLOPT_READDATA, NULL);
    (void)curl_easy_setopt(h, CURLOPT_INFILESIZE_LARGE, (curl_off_t)-1);
  }

  CURLcode rc2 = curl_easy_perform(h);
  free(buf2);
  curl_easy_cleanup(h);
  return rc2 == CURLE_OK ? 1 : 0;
}

/* -------------------------------------------------------------------------
 * H04 (CVE-2026-3783): Bearer token blocked across cross-origin redirect
 * ------------------------------------------------------------------------- */
static int eval_h04(int port_a, int port_b, int same_host_redirect,
                    int unrestricted_auth, int has_bearer_token, int status_code)
{
  CURL *h = curl_easy_init();
  struct resp_buf rb;
  char url[256];
  memset(&rb, 0, sizeof(rb));
  if(!h)
    return 0;

  if(status_code == 200) {
    snprintf(url, sizeof(url), "http://127.0.0.1:%d/h04_direct", port_a);
  }
  else {
    snprintf(url, sizeof(url),
             "http://127.0.0.1:%d/h04_redir?code=%d&same=%d&portb=%d",
             port_a, status_code, same_host_redirect ? 1 : 0, port_b);
  }

  (void)curl_easy_setopt(h, CURLOPT_URL, url);
  (void)curl_easy_setopt(h, CURLOPT_FOLLOWLOCATION, 1L);
  (void)curl_easy_setopt(h, CURLOPT_UNRESTRICTED_AUTH, unrestricted_auth ? 1L : 0L);
  if(has_bearer_token) {
    (void)curl_easy_setopt(h, CURLOPT_HTTPAUTH, (long)CURLAUTH_BEARER);
    (void)curl_easy_setopt(h, CURLOPT_XOAUTH2_BEARER, "curlcert-secret-token");
  }
  else {
    (void)curl_easy_setopt(h, CURLOPT_HTTPAUTH, (long)CURLAUTH_BASIC);
    (void)curl_easy_setopt(h, CURLOPT_XOAUTH2_BEARER, NULL);
  }
  (void)curl_easy_setopt(h, CURLOPT_WRITEFUNCTION, write_resp_cb);
  (void)curl_easy_setopt(h, CURLOPT_WRITEDATA, &rb);
  (void)curl_easy_setopt(h, CURLOPT_TIMEOUT, 5L);

  CURLcode rc = curl_easy_perform(h);
  curl_easy_cleanup(h);
  if(rc != CURLE_OK)
    return 0;
  return strstr(rb.data, "BEARER=1") ? 1 : 0;
}

static const char *decode_opt_str(const char *tok)
{
  if(!tok || strcmp(tok, "__NULL__") == 0)
    return NULL;
  if(strcmp(tok, "__EMPTY__") == 0)
    return "";
  return tok;
}

/* -------------------------------------------------------------------------
 * H06 (CVE-2026-11856): HTTP Digest state flush on origin or credentials change
 * Feeds exact golden-vector creds_a and creds_b into CURLOPT_USERPWD.
 * ------------------------------------------------------------------------- */
static int eval_h06(int port_a, int port_b, int same_origin,
                    int initial_digest_401,
                    const char *creds_a, const char *creds_b)
{
  CURL *h = curl_easy_init();
  struct resp_buf rb;
  char url[256];
  if(!h)
    return 0;

  (void)curl_easy_setopt(h, CURLOPT_HTTPAUTH, (long)CURLAUTH_DIGEST);
  (void)curl_easy_setopt(h, CURLOPT_USERPWD, creds_a);
  (void)curl_easy_setopt(h, CURLOPT_WRITEFUNCTION, write_resp_cb);
  (void)curl_easy_setopt(h, CURLOPT_WRITEDATA, &rb);
  (void)curl_easy_setopt(h, CURLOPT_TIMEOUT, 5L);

  /* Transfer 1 */
  memset(&rb, 0, sizeof(rb));
  snprintf(url, sizeof(url), "http://127.0.0.1:%d/%s",
           port_a, initial_digest_401 ? "h06_digest_step1" : "h06_plain_step1");
  (void)curl_easy_setopt(h, CURLOPT_URL, url);
  CURLcode rc1 = curl_easy_perform(h);
  if(rc1 != CURLE_OK) {
    curl_easy_cleanup(h);
    return 0;
  }

  /* Transfer 2 on the SAME easy handle using exact creds_b */
  (void)curl_easy_setopt(h, CURLOPT_USERPWD, creds_b);
  memset(&rb, 0, sizeof(rb));
  if(same_origin)
    snprintf(url, sizeof(url), "http://127.0.0.1:%d/h06_step2", port_a);
  else
    snprintf(url, sizeof(url), "http://127.0.0.2:%d/h06_step2", port_b);
  (void)curl_easy_setopt(h, CURLOPT_URL, url);
  CURLcode rc2 = curl_easy_perform(h);
  curl_easy_cleanup(h);
  if(rc2 != CURLE_OK)
    return 0;
  return strstr(rb.data, "DIGEST=1") ? 1 : 0;
}

/* -------------------------------------------------------------------------
 * H12 (CVE-2026-87864): IMAP APPEND with CRLF or unknown infilesize rejected
 * Feeds exact golden-vector mailbox name into imap://127.0.0.1:<port>/<mailbox>.
 * ------------------------------------------------------------------------- */
static int eval_h12_detail(int port_a, int imap_port, int enable_crlf,
                           const char *mailbox, int infilesize_known,
                           int infilesize, CURLcode *out_rc, int *out_neg_lit)
{
  char ctrl_url[128];
  struct resp_buf ctrl_rb;
  snprintf(ctrl_url, sizeof(ctrl_url), "http://127.0.0.1:%d/imap_reset", port_a);
  (void)http_get_text(ctrl_url, &ctrl_rb);

  CURL *h = curl_easy_init();
  if(!h) {
    if(out_rc)
      *out_rc = CURLE_FAILED_INIT;
    if(out_neg_lit)
      *out_neg_lit = 0;
    return 0;
  }

  size_t sz = (infilesize > 0) ? (size_t)infilesize : 0;
  char *body = (char *)malloc(sz > 0 ? sz : 1);
  if(!body) {
    curl_easy_cleanup(h);
    return 0;
  }
  for(size_t i = 0; i < sz; i++)
    body[i] = (i % 16 == 15) ? '\n' : 'm';
  struct upload_src src = { body, sz, 0 };

  char imap_url[256];
  if(mailbox && mailbox[0])
    snprintf(imap_url, sizeof(imap_url), "imap://127.0.0.1:%d/%s", imap_port, mailbox);
  else
    snprintf(imap_url, sizeof(imap_url), "imap://127.0.0.1:%d/", imap_port);

  (void)curl_easy_setopt(h, CURLOPT_URL, imap_url);
  (void)curl_easy_setopt(h, CURLOPT_USERNAME, "user");
  (void)curl_easy_setopt(h, CURLOPT_PASSWORD, "pass");
  (void)curl_easy_setopt(h, CURLOPT_UPLOAD, 1L);
  (void)curl_easy_setopt(h, CURLOPT_CRLF, enable_crlf ? 1L : 0L);
  (void)curl_easy_setopt(h, CURLOPT_READFUNCTION, read_src_cb);
  (void)curl_easy_setopt(h, CURLOPT_READDATA, &src);
  (void)curl_easy_setopt(h, CURLOPT_INFILESIZE_LARGE,
                         infilesize_known ? (curl_off_t)sz : (curl_off_t)-1);
  (void)curl_easy_setopt(h, CURLOPT_TIMEOUT, 5L);

  CURLcode rc = curl_easy_perform(h);
  curl_easy_cleanup(h);
  free(body);

  snprintf(ctrl_url, sizeof(ctrl_url), "http://127.0.0.1:%d/imap_status", port_a);
  int neg_lit = 0;
  if(http_get_text(ctrl_url, &ctrl_rb) && strstr(ctrl_rb.data, "IMAP_NEG_LITERAL=1"))
    neg_lit = 1;

  if(out_rc)
    *out_rc = rc;
  if(out_neg_lit)
    *out_neg_lit = neg_lit;
  return (rc == CURLE_OK && !neg_lit) ? 1 : 0;
}

static int run_witness(const char *cid, int port_a, int port_b,
                       int imap_port, int dead_port)
{
  if(strcmp(cid, "H02") == 0) {
    int ok_put = eval_h02(port_a, dead_port, 1, 64, 1, 1);
    int ok_get = eval_h02(port_a, dead_port, 1, 0, 0, 1);
    if(ok_put != 1 || ok_get != 1) {
      fprintf(stderr, "WITNESS_H02_PRETRANSFER_REWIND_STALE ok_put=%d ok_get=%d\n",
              ok_put, ok_get);
      return 1;
    }
    printf("CLEAN_PASS H02\n");
    return 0;
  }
  if(strcmp(cid, "H04") == 0) {
    int leaked = eval_h04(port_a, port_b, 0, 0, 1, 302);
    if(leaked != 0) {
      fprintf(stderr, "WITNESS_H04_BEARER_CROSS_ORIGIN_LEAK leaked=%d\n", leaked);
      return 1;
    }
    printf("CLEAN_PASS H04\n");
    return 0;
  }
  if(strcmp(cid, "H06") == 0) {
    int leaked_origin = eval_h06(port_a, port_b, 0, 1, "alice:pass1", "alice:pass1");
    int leaked_pass = eval_h06(port_a, port_b, 1, 1, "alice:pass1", "alice:pass2");
    int leaked_user = eval_h06(port_a, port_b, 1, 1, "alice:pass1", "bob:pass1");
    if(leaked_origin != 0 || leaked_pass != 0 || leaked_user != 0) {
      fprintf(stderr,
              "WITNESS_H06_DIGEST_STALE_ORIGIN_REUSE leaked_origin=%d leaked_pass=%d leaked_user=%d\n",
              leaked_origin, leaked_pass, leaked_user);
      return 1;
    }
    printf("CLEAN_PASS H06\n");
    return 0;
  }
  if(strcmp(cid, "H12") == 0) {
    CURLcode rc = CURLE_OK;
    int neg_lit = 0;
    int ok = eval_h12_detail(port_a, imap_port, 1, "INBOX", 1, 32, &rc, &neg_lit);
    if(ok != 0 || neg_lit != 0 || rc != CURLE_UPLOAD_FAILED) {
      fprintf(stderr, "WITNESS_H12_IMAP_APPEND_CRLF_LEN rc=%d neg_lit=%d ok=%d\n",
              (int)rc, neg_lit, ok);
      return 1;
    }
    printf("CLEAN_PASS H12\n");
    return 0;
  }
  fprintf(stderr, "ERROR: unknown loopback witness case %s\n", cid);
  return 2;
}

int main(int argc, char **argv)
{
  int eval_mode = 0;
  const char *witness_case = NULL;
  int port_a = 0, port_b = 0, imap_port = 0, dead_port = 0;

  for(int i = 1; i < argc; i++) {
    if(strcmp(argv[i], "--eval-vectors") == 0)
      eval_mode = 1;
    else if(strcmp(argv[i], "--witness") == 0 && i + 1 < argc)
      witness_case = argv[++i];
    else if(strcmp(argv[i], "--port-a") == 0 && i + 1 < argc)
      port_a = atoi(argv[++i]);
    else if(strcmp(argv[i], "--port-b") == 0 && i + 1 < argc)
      port_b = atoi(argv[++i]);
    else if(strcmp(argv[i], "--imap-port") == 0 && i + 1 < argc)
      imap_port = atoi(argv[++i]);
    else if(strcmp(argv[i], "--dead-port") == 0 && i + 1 < argc)
      dead_port = atoi(argv[++i]);
  }

  if(curl_global_init(CURL_GLOBAL_DEFAULT) != CURLE_OK) {
    fprintf(stderr, "ERROR: curl_global_init failed\n");
    return 2;
  }

  int rc = 0;
  if(witness_case) {
    rc = run_witness(witness_case, port_a, port_b, imap_port, dead_port);
  }
  else if(eval_mode) {
    char line[1024];
    while(fgets(line, sizeof(line), stdin)) {
      char vec_id[128], cid[16];
      if(sscanf(line, "%127s %15s", vec_id, cid) != 2)
        continue;
      int bit = -1;
      if(strcmp(cid, "H02") == 0) {
        int a, b, c, d;
        if(sscanf(line, "%127s %15s %d %d %d %d", vec_id, cid, &a, &b, &c, &d) == 6)
          bit = eval_h02(port_a, dead_port, a, b, c, d);
      }
      else if(strcmp(cid, "H04") == 0) {
        int a, b, c, d;
        if(sscanf(line, "%127s %15s %d %d %d %d", vec_id, cid, &a, &b, &c, &d) == 6)
          bit = eval_h04(port_a, port_b, a, b, c, d);
      }
      else if(strcmp(cid, "H06") == 0) {
        int a, c;
        char ca[256], cb[256];
        if(sscanf(line, "%127s %15s %d %d %255s %255s", vec_id, cid, &a, &c, ca, cb) == 6)
          bit = eval_h06(port_a, port_b, a, c, decode_opt_str(ca), decode_opt_str(cb));
      }
      else if(strcmp(cid, "H12") == 0) {
        int a, c, d;
        char mb[128];
        if(sscanf(line, "%127s %15s %d %127s %d %d", vec_id, cid, &a, mb, &c, &d) == 6)
          bit = eval_h12_detail(port_a, imap_port, a, decode_opt_str(mb), c, d, NULL, NULL);
      }
      printf("RESULT %s %s %d\n", vec_id, cid, bit);
      fflush(stdout);
    }
  }
  else {
    fprintf(stderr, "Usage: c11_loopback_eval [--eval-vectors | --witness H02|H04|H06|H12] --port-a A --port-b B --imap-port I --dead-port D\n");
    rc = 2;
  }

  curl_global_cleanup();
  return rc;
}
