#ifndef VSS_CLIENT_H
#define VSS_CLIENT_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Text is UTF-8. The ptr of an input slice is never NULL, also when len is 0. */
typedef struct { const uint8_t *ptr; size_t len; } VssSlice;
/* signing_key: 32 bytes, signs the requests. encryption_key: 32 bytes, seals and opens the backup.
 * The two keys must differ. allow_plain_http: 1 allows http:// to any host. Use 1 only for a test host.
 * Any other value allows http:// only on localhost, 127.0.0.0/8 and [::1]. */
typedef struct { VssSlice server_url, store_id, signing_key, encryption_key, fingerprint, network; uint8_t allow_plain_http; } VssConfig;
typedef struct VssReply VssReply;

/* data: the target label. */
VssReply *vss_target(const VssConfig *c);
/* known 0 = none, at most 2^53-1; attempt ids are 32 bytes each.
 * version: the known version to save, 0 = none; data: the new attempts. */
VssReply *vss_prepare(const VssConfig *c, int64_t known, VssSlice attempts, VssSlice archive_path);
/* Sends once, to its own config. A second call returns 6 and sends nothing. */
VssReply *vss_commit(VssReply *prepared);
/* version; writes the opened payload to out_path when set, else data holds it. */
VssReply *vss_read(const VssConfig *c, VssSlice out_path);
/* Stored version; code 1 when absent. Downloads no backup. */
VssReply *vss_stored_version(const VssConfig *c);
/* 0 ok, 1 not found, 2 conflict, 3 auth, 4 network, 5 invalid backup, 6 other */
int32_t vss_code(const VssReply *r);
int64_t vss_version(const VssReply *r);
VssSlice vss_data(const VssReply *r);
/* Frees any reply, a preparation sent or not. Clears secret buffers. */
void vss_free(VssReply *r);

#ifdef __cplusplus
}
#endif

#endif
