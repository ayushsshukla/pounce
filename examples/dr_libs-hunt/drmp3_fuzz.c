#define DR_MP3_IMPLEMENTATION
#include "dr_mp3.h"
#include <stdint.h>
int LLVMFuzzerTestOneInput(const uint8_t *d, size_t n) {
    drmp3 mp3;
    if (!drmp3_init_memory(&mp3, d, n, NULL)) return 0;
    unsigned ch = mp3.channels ? mp3.channels : 1;
    float buf[4096];
    drmp3_uint64 total = 0, r;
    while ((r = drmp3_read_pcm_frames_f32(&mp3, 4096 / ch, buf)) > 0) { total += r; if (total > (1u<<20)) break; }
    drmp3_uninit(&mp3);
    return 0;
}
