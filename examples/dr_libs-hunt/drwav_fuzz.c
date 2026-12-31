#define DR_WAV_IMPLEMENTATION
#include "dr_wav.h"
#include <stdint.h>
int LLVMFuzzerTestOneInput(const uint8_t *d, size_t n) {
    drwav wav;
    if (!drwav_init_memory_with_metadata(&wav, d, n, 0, NULL)) return 0;
    unsigned ch = wav.channels ? wav.channels : 1;
    drwav_int16 buf[4096];
    drwav_uint64 framesPer = (sizeof(buf)/sizeof(buf[0])) / ch; if (!framesPer) framesPer = 1;
    drwav_uint64 total = 0, r;
    while ((r = drwav_read_pcm_frames_s16(&wav, framesPer, buf)) > 0) { total += r; if (total > (1u<<20)) break; }
    drwav_uninit(&wav);
    return 0;
}
