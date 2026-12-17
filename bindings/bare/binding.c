#include <bare.h>
#include <js.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <uv.h>

#include "vss_client.h"

/* A preparation. A tagged JS object owns it until a commit or a release takes the reply. */
typedef struct {
  VssReply *reply;
} vss_handle_t;

/* No other object carries this tag, so no foreign or cloned value is unwrapped. */
static const js_type_tag_t handle_tag = {0x7b1e4c0a9d2f4e61, 0xa4c83f5d12b60e97};

/* The largest integer that a JS number holds exactly. */
#define MAX_SAFE_INTEGER 9007199254740991LL

enum { TARGET, PREPARE, COMMIT, RELEASE, READ, VERSION };

typedef struct {
  uv_work_t req;
  js_env_t *env;
  js_ref_t *cb;
  int kind;
  uint8_t *parts[6];
  VssConfig config;
  int64_t known;
  uint8_t *attempts;
  size_t attempts_len;
  uint8_t *path;
  size_t path_len;
  VssReply *prepared;
  VssReply *result;
  bool read_ok;
  int64_t version;
} vss_work_t;

static uint8_t *
copy_text (js_env_t *env, js_value_t *value, size_t *len) {
  bool is_string;
  js_is_string(env, value, &is_string);
  *len = 0;
  if (!is_string) return NULL;
  js_get_value_string_utf8(env, value, NULL, 0, len);
  uint8_t *out = malloc(*len + 1);
  js_get_value_string_utf8(env, value, out, *len + 1, len);
  return out;
}

/* A Uint8Array only: the length of any other typed array is not a byte count.
 * A `want` other than 0 refuses every other length before the copy. */
static uint8_t *
copy_bytes (js_env_t *env, js_value_t *value, size_t *len, size_t want) {
  bool is_typedarray;
  js_is_typedarray(env, value, &is_typedarray);
  *len = 0;
  if (!is_typedarray) return NULL;
  js_typedarray_type_t type;
  void *data;
  size_t n;
  js_get_typedarray_info(env, value, &type, &data, &n, NULL, NULL);
  if (type != js_uint8array || (want && n != want)) return NULL;
  uint8_t *out = malloc(n ? n : 1);
  if (!out) return NULL;
  if (n) memcpy(out, data, n);
  *len = n;
  return out;
}

/* Volatile stores: the compiler keeps the wipe before free. */
static void
wipe (uint8_t *p, size_t n) {
  volatile uint8_t *v = p;
  while (n--) *v++ = 0;
}

static void
read_config (js_env_t *env, js_value_t *obj, js_value_t *plain, vss_work_t *w) {
  const char *names[6] = {"serverUrl", "storeId", "signingKey", "encryptionKey", "fingerprint", "network"};
  VssSlice *slices[6] = {&w->config.server_url, &w->config.store_id, &w->config.signing_key, &w->config.encryption_key, &w->config.fingerprint, &w->config.network};
  /* A slice that is not set stays null, and the library refuses it. */
  bool is_object;
  js_is_object(env, obj, &is_object);
  if (!is_object) return;
  for (int i = 0; i < 6; i++) {
    js_value_t *v;
    if (js_get_named_property(env, obj, names[i], &v) != 0) {
      js_value_t *error;
      js_get_and_clear_last_exception(env, &error);
      return;
    }
    size_t len;
    w->parts[i] = (i == 2 || i == 3) ? copy_bytes(env, v, &len, 32) : copy_text(env, v, &len);
    slices[i]->ptr = w->parts[i];
    slices[i]->len = len;
  }
  bool is_bool = false, on = false;
  js_is_boolean(env, plain, &is_bool);
  if (is_bool) js_get_value_bool(env, plain, &on);
  w->config.allow_plain_http = on;
}

static void
free_work (vss_work_t *w) {
  for (int i = 0; i < 6; i++) {
    if ((i == 2 || i == 3) && w->parts[i]) wipe(w->parts[i], 32);
    free(w->parts[i]);
  }
  free(w->attempts);
  free(w->path);
  free(w);
}

static bool
write_all (uv_file fd, const uint8_t *p, size_t n) {
  while (n) {
    uv_fs_t req;
    uv_buf_t buf = uv_buf_init((char *) p, n > (1u << 30) ? (1u << 30) : (unsigned int) n);
    int r = uv_fs_write(NULL, &req, fd, &buf, 1, -1, NULL);
    uv_fs_req_cleanup(&req);
    if (r <= 0) return false;
    p += r;
    n -= r;
  }
  return true;
}

static void
on_work (uv_work_t *req) {
  vss_work_t *w = (vss_work_t *) req;
  switch (w->kind) {
  case TARGET:
    w->result = vss_target(&w->config);
    break;
  case PREPARE: {
    VssSlice attempts = {w->attempts, w->attempts_len};
    w->result = vss_prepare(&w->config, w->known, attempts, (VssSlice) {w->path, w->path_len});
    break;
  }
  case COMMIT:
    w->result = vss_commit(w->prepared);
    vss_free(w->prepared);
    break;
  case RELEASE:
    vss_free(w->prepared);
    break;
  case VERSION:
    w->result = vss_stored_version(&w->config);
    break;
  case READ: {
    if (w->path_len && memchr(w->path, 0, w->path_len)) break;
    /* The payload comes back in memory, so nothing reaches disk for a refused read. */
    w->result = vss_read(&w->config, (VssSlice) {w->path, 0});
    if (vss_code(w->result) != 0) break;
    /* The worker writes and frees the payload. The event loop gets only the code and the version. */
    w->version = vss_version(w->result);
    w->read_ok = true;
    if (w->path_len) {
      /* Create the temporary file exclusively and write only through its descriptor.
       * Its short name fits beside any output name. On failure, remove only this file. */
      size_t dir = w->path_len;
      while (dir && w->path[dir - 1] != '/') dir--;
      char *tmp = malloc(dir + 12);
      memcpy(tmp, w->path, dir);
      memcpy(tmp + dir, ".vss-XXXXXX", 12);
      uv_fs_t fs;
      int fd = uv_fs_mkstemp(NULL, &fs, tmp, NULL);
      bool ok = fd >= 0;
      if (ok) {
        strcpy(tmp, fs.path);
        VssSlice d = vss_data(w->result);
        ok = write_all(fd, d.ptr, d.len) && rename(tmp, (char *) w->path) == 0;
        if (!ok) remove(tmp);
        uv_fs_t close_req;
        uv_fs_close(NULL, &close_req, fd, NULL);
        uv_fs_req_cleanup(&close_req);
      }
      uv_fs_req_cleanup(&fs);
      free(tmp);
      w->read_ok = ok;
    }
    vss_free(w->result);
    w->result = NULL;
    break;
  }
  }
}

static void queue (js_env_t *env, vss_work_t *w, js_value_t *cb);

/* Free an unsent preparation on a worker, not on the event loop. */
static void
finalize_handle (js_env_t *env, void *data, void *hint) {
  vss_handle_t *h = data;
  if (h->reply) {
    vss_work_t *w = calloc(1, sizeof(vss_work_t));
    w->kind = RELEASE;
    w->prepared = h->reply;
    queue(env, w, NULL);
  }
  free(h);
}

static js_value_t *
reply_object (js_env_t *env, int32_t c, int64_t v, VssSlice d) {
  js_value_t *obj, *code, *version, *buf, *data;
  js_create_object(env, &obj);
  js_create_int32(env, c, &code);
  js_create_int64(env, v, &version);
  void *ptr;
  js_create_arraybuffer(env, d.len, &ptr, &buf);
  if (d.len) memcpy(ptr, d.ptr, d.len);
  js_create_typedarray(env, js_uint8array, d.len, buf, 0, &data);
  js_set_named_property(env, obj, "code", code);
  js_set_named_property(env, obj, "version", version);
  js_set_named_property(env, obj, "data", data);
  return obj;
}

static void
call_back (js_env_t *env, js_ref_t *cb_ref, js_value_t *arg) {
  js_value_t *cb, *global;
  js_get_reference_value(env, cb_ref, &cb);
  js_get_global(env, &global);
  js_call_function(env, global, cb, 1, &arg, NULL);
  js_delete_reference(env, cb_ref);
}

static void
on_after_work (uv_work_t *req, int status) {
  vss_work_t *w = (vss_work_t *) req;
  js_env_t *env = w->env;
  if (!w->cb) {
    free_work(w);
    return;
  }
  js_handle_scope_t *scope;
  js_open_handle_scope(env, &scope);
  js_value_t *arg;
  if (w->kind == TARGET) {
    VssSlice d = vss_data(w->result);
    if (vss_code(w->result) == 0) js_create_string_utf8(env, d.ptr, d.len, &arg);
    else js_get_null(env, &arg);
  } else if (w->kind == RELEASE) {
    js_get_undefined(env, &arg);
  } else {
    VssReply *r = w->result;
    arg = reply_object(env, w->read_ok ? 0 : vss_code(r), w->read_ok ? w->version : vss_version(r), vss_data(r));
  }
  if (w->kind == PREPARE && vss_code(w->result) == 0) {
    vss_handle_t *h = calloc(1, sizeof(vss_handle_t));
    h->reply = w->result;
    js_value_t *handle;
    js_create_object(env, &handle);
    js_wrap(env, handle, h, finalize_handle, NULL, NULL);
    js_add_type_tag(env, handle, &handle_tag);
    js_set_named_property(env, arg, "handle", handle);
  } else {
    vss_free(w->result);
  }
  call_back(env, w->cb, arg);
  js_close_handle_scope(env, scope);
  free_work(w);
}

static void
queue (js_env_t *env, vss_work_t *w, js_value_t *cb) {
  w->env = env;
  if (cb) js_create_reference(env, cb, 1, &w->cb);
  uv_loop_t *loop;
  js_get_env_loop(env, &loop);
  uv_queue_work(loop, &w->req, on_work, on_after_work);
}

static js_value_t *
queue_config (js_env_t *env, js_callback_info_t *info, int kind) {
  size_t argc = 3;
  js_value_t *argv[3];
  js_get_callback_info(env, info, &argc, argv, NULL, NULL);
  vss_work_t *w = calloc(1, sizeof(vss_work_t));
  w->kind = kind;
  read_config(env, argv[0], argv[2], w);
  queue(env, w, argv[1]);
  return NULL;
}

static js_value_t *
addon_target (js_env_t *env, js_callback_info_t *info) {
  return queue_config(env, info, TARGET);
}

static js_value_t *
addon_version (js_env_t *env, js_callback_info_t *info) {
  return queue_config(env, info, VERSION);
}

static js_value_t *
addon_prepare (js_env_t *env, js_callback_info_t *info) {
  size_t argc = 6;
  js_value_t *argv[6];
  js_get_callback_info(env, info, &argc, argv, NULL, NULL);
  vss_work_t *w = calloc(1, sizeof(vss_work_t));
  w->kind = PREPARE;
  read_config(env, argv[0], argv[5], w);
  bool is_number;
  js_is_number(env, argv[1], &is_number);
  double known = -1;
  if (is_number) js_get_value_double(env, argv[1], &known);
  /* -1 is refused by the library. NaN fails each comparison. */
  bool exact = known >= 0 && known <= (double) MAX_SAFE_INTEGER && known == (double) (int64_t) known;
  w->known = exact ? (int64_t) known : -1;
  w->attempts = copy_bytes(env, argv[2], &w->attempts_len, 0);
  w->path = copy_text(env, argv[3], &w->path_len);
  queue(env, w, argv[4]);
  return NULL;
}

/* Take the reply of a handle, so a later commit or release finds none. */
static VssReply *
take_reply (js_env_t *env, js_value_t *value) {
  bool is_object, tagged = false;
  js_is_object(env, value, &is_object);
  if (is_object) js_check_type_tag(env, value, &handle_tag, &tagged);
  if (!tagged) return NULL;
  vss_handle_t *h;
  js_unwrap(env, value, (void **) &h);
  VssReply *reply = h->reply;
  h->reply = NULL;
  return reply;
}

/* commit and release: the work owns the reply until it ends. */
static js_value_t *
queue_handle (js_env_t *env, js_callback_info_t *info, int kind) {
  size_t argc = 2;
  js_value_t *argv[2];
  js_get_callback_info(env, info, &argc, argv, NULL, NULL);
  vss_work_t *w = calloc(1, sizeof(vss_work_t));
  w->kind = kind;
  w->prepared = take_reply(env, argv[0]);
  queue(env, w, argv[1]);
  return NULL;
}

static js_value_t *
addon_commit (js_env_t *env, js_callback_info_t *info) {
  return queue_handle(env, info, COMMIT);
}

static js_value_t *
addon_release (js_env_t *env, js_callback_info_t *info) {
  return queue_handle(env, info, RELEASE);
}

static js_value_t *
addon_read (js_env_t *env, js_callback_info_t *info) {
  size_t argc = 4;
  js_value_t *argv[4];
  js_get_callback_info(env, info, &argc, argv, NULL, NULL);
  vss_work_t *w = calloc(1, sizeof(vss_work_t));
  w->kind = READ;
  read_config(env, argv[0], argv[3], w);
  w->path = copy_text(env, argv[1], &w->path_len);
  queue(env, w, argv[2]);
  return NULL;
}

static js_value_t *
vss_exports (js_env_t *env, js_value_t *exports) {
#define V(name, fn) \
  { \
    js_value_t *val; \
    js_create_function(env, name, -1, fn, NULL, &val); \
    js_set_named_property(env, exports, name, val); \
  }
  V("target", addon_target)
  V("prepare", addon_prepare)
  V("commit", addon_commit)
  V("release", addon_release)
  V("read", addon_read)
  V("version", addon_version)
#undef V
  return exports;
}

BARE_MODULE(vss_bare, vss_exports)
