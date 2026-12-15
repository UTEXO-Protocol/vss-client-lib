#ifndef RGB_VSS_H
#define RGB_VSS_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Text is UTF-8. The ptr of an input slice is never NULL, also when len is 0. */
typedef struct { const uint8_t *ptr; size_t len; } RvssSlice;
/* signing_key: 32 bytes. */
typedef struct { RvssSlice server_url, store_id, signing_key, fingerprint, network; } RvssConfig;
typedef struct RvssReply RvssReply;

/* data: the target label. */
RvssReply *rvss_target(const RvssConfig *c);
/* known 0 = none, at most 2^53-1; attempt ids are 32 bytes each.
 * version: the known version to save, 0 = none; data: the new attempts. */
RvssReply *rvss_prepare(const RvssConfig *c, int64_t known, RvssSlice attempts, RvssSlice archive_path);
/* Sends once, to its own config. A second call returns 6 and sends nothing. */
RvssReply *rvss_commit(RvssReply *prepared);
/* version; writes the opened payload to out_path when set, else data holds it. */
RvssReply *rvss_read(const RvssConfig *c, RvssSlice out_path);
/* 0 ok, 1 not found, 2 conflict, 3 auth, 4 network, 5 invalid backup, 6 other */
int32_t rvss_code(const RvssReply *r);
int64_t rvss_version(const RvssReply *r);
RvssSlice rvss_data(const RvssReply *r);
/* Frees any reply, a preparation sent or not. Clears secret buffers. */
void rvss_free(RvssReply *r);

#ifdef __cplusplus
}
#endif

#endif
