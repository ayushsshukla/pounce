#define DR_FLAC_IMPLEMENTATION
#include "dr_flac.h"
#include <stdint.h>
static void onmeta(void *u, drflac_metadata *m) { (void)u; (void)m; }
int LLVMFuzzerTestOneInput(const uint8_t *d, size_t n) {
    drflac *f = drflac_open_memory_with_metadata(d, n, onmeta, 0, 0);
    if (!f) return 0;
    unsigned ch = f->channels ? f->channels : 1;
    drflac_int32 buf[4096];
    drflac_uint64 total = 0, r;
    while ((r = drflac_read_pcm_frames_s32(f, 4096 / ch, buf)) > 0) { total += r; if (total > (1u<<20)) break; }
    drflac_close(f);
    return 0;
}
