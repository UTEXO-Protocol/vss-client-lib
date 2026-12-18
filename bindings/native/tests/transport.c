/* A C transport. It writes each request to <dir>/<n>.{url,auth,body,meta} and answers
 * from <dir>/<n>.status and <dir>/<n>.reply. Usage: transport write|read dir url path. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "vss_client.h"

typedef struct { const char *dir; int n; } State;

static FILE *open_file(const State *st, const char *name, const char *mode) {
  char path[512];
  snprintf(path, sizeof path, "%s/%d.%s", st->dir, st->n, name);
  return fopen(path, mode);
}

static int save(const State *st, const char *name, const void *p, size_t len) {
  FILE *f = open_file(st, name, "wb");
  if (!f) return 1;
  int bad = len && fwrite(p, 1, len, f) != len;
  return fclose(f) || bad;
}

static int32_t post(void *ctx, const VssRequest *r, uint16_t *status, VssBody *body) {
  State *st = ctx;
  char meta[64];
  snprintf(meta, sizeof meta, "%llu %zu", (unsigned long long)r->timeout_ms, r->max_response_len);
  if (save(st, "url", r->url.ptr, r->url.len) || save(st, "auth", r->authorization.ptr, r->authorization.len) ||
      save(st, "body", r->body.ptr, r->body.len) || save(st, "meta", meta, strlen(meta)))
    return 1;
  FILE *f = open_file(st, "status", "r");
  unsigned code;
  if (!f || fscanf(f, "%u", &code) != 1) return 1;
  fclose(f);
  *status = (uint16_t)code;
  f = open_file(st, "reply", "rb");
  if (!f) return 1;
  uint8_t buf[4096];
  size_t got;
  while ((got = fread(buf, 1, sizeof buf, f)) > 0) {
    VssSlice chunk = {buf, got};
    if (!vss_body_write(body, chunk)) break;
  }
  fclose(f);
  st->n++;
  return 0;
}

int main(int argc, char **argv) {
  if (argc != 5) return 2;
  State st = {argv[2], 0};
  uint8_t signing[32], encryption[32], attempt[32] = {0};
  memset(signing, 5, sizeof signing);
  memset(encryption, 6, sizeof encryption);
  VssConfig c = {
      .server_url = {(const uint8_t *)argv[3], strlen(argv[3])},
      .store_id = {(const uint8_t *)"store", 5},
      .signing_key = {signing, 32},
      .encryption_key = {encryption, 32},
      .fingerprint = {(const uint8_t *)"73c5da0a", 8},
      .network = {(const uint8_t *)"Regtest", 7},
      .post = post,
      .post_ctx = &st,
  };
  VssSlice path = {(const uint8_t *)argv[4], strlen(argv[4])};
  int ok;
  if (strcmp(argv[1], "write") == 0) {
    VssSlice attempts = {attempt, 32};
    VssReply *p = vss_prepare(&c, 0, attempts, path);
    int prepared = vss_code(p) == 0;
    VssReply *r = vss_commit(p);
    ok = prepared && vss_code(r) == 0 && vss_version(r) == 1;
    vss_free(r);
    vss_free(p);
  } else {
    VssReply *r = vss_read(&c, path);
    ok = vss_code(r) == 0 && vss_version(r) == 1;
    vss_free(r);
  }
  return ok ? 0 : 1;
}
