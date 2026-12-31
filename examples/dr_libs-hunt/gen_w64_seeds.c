/* Generate valid RIFF, W64, and RF64 WAV seeds, each carrying smpl/cue/inst/acid
 * metadata, by using dr_wav's own writer. These drop the fuzzer straight into the
 * less-travelled W64/RF64 container parsers and the metadata-chunk code where the
 * recent dr_wav CVEs live (W64 cue overflow, smpl heap overflow).
 *
 *   cc -O1 -I <dr_libs> gen_w64_seeds.c -o gen && ./gen <out_dir>
 */
#define DR_WAV_IMPLEMENTATION
#include "dr_wav.h"
#include <stdio.h>
#include <string.h>

static size_t on_write(void *ud, const void *p, size_t n) { return fwrite(p, 1, n, (FILE*)ud); }
static drwav_bool32 on_seek(void *ud, int off, drwav_seek_origin o) {
    int w = (o == DRWAV_SEEK_SET) ? SEEK_SET : (o == DRWAV_SEEK_END) ? SEEK_END : SEEK_CUR;
    return fseek((FILE*)ud, off, w) == 0 ? DRWAV_TRUE : DRWAV_FALSE;
}

static void gen(const char *path, drwav_container container) {
    drwav_smpl_loop loop; memset(&loop, 0, sizeof loop);
    loop.cuePointId = 1; loop.lastSampleOffset = 10; loop.playCount = 1;
    drwav_cue_point cp; memset(&cp, 0, sizeof cp);
    cp.id = 1; memcpy(cp.dataChunkId, "data", 4);
    /* smpl/cue/inst/acid via dr_wav's writer. bext is NOT written here: dr_wav's
     * bext *write* path is fragile, and the bext *decoder* (what we want to fuzz)
     * is reached from the hand-crafted RIFF bext chunk in make_seeds.py instead. */
    drwav_metadata md[4]; memset(md, 0, sizeof md);
    md[0].type = drwav_metadata_type_smpl; md[0].data.smpl.sampleLoopCount = 1; md[0].data.smpl.pLoops = &loop; md[0].data.smpl.midiUnityNote = 60;
    md[1].type = drwav_metadata_type_cue;  md[1].data.cue.cuePointCount = 1;    md[1].data.cue.pCuePoints = &cp;
    md[2].type = drwav_metadata_type_inst; md[2].data.inst.midiUnityNote = 60; md[2].data.inst.highNote = 127; md[2].data.inst.lowVelocity = 1; md[2].data.inst.highVelocity = 127;
    md[3].type = drwav_metadata_type_acid; md[3].data.acid.numBeats = 4; md[3].data.acid.meterDenominator = 4; md[3].data.acid.meterNumerator = 4; md[3].data.acid.tempo = 120.0f;
    drwav_data_format fmt; memset(&fmt, 0, sizeof fmt);
    fmt.container = container; fmt.format = DR_WAVE_FORMAT_PCM; fmt.channels = 1; fmt.sampleRate = 8000; fmt.bitsPerSample = 16;
    FILE *f = fopen(path, "wb"); if (!f) { perror("fopen"); return; }
    drwav wav;
    if (!drwav_init_write_with_metadata(&wav, &fmt, on_write, on_seek, f, NULL, md, 4)) { fprintf(stderr, "init fail %s\n", path); fclose(f); return; }
    (void)loop; (void)cp;
    drwav_int16 s[64]; memset(s, 0, sizeof s);
    drwav_write_pcm_frames(&wav, 64, s);
    drwav_uninit(&wav); fclose(f);
    printf("wrote %s\n", path);
}

int main(int argc, char **argv) {
    const char *dir = (argc > 1) ? argv[1] : ".";
    char p[1024];
    snprintf(p, sizeof p, "%s/seed_riff_meta.wav", dir); gen(p, drwav_container_riff);
    snprintf(p, sizeof p, "%s/seed_w64_meta.wav",  dir); gen(p, drwav_container_w64);
    snprintf(p, sizeof p, "%s/seed_rf64_meta.wav", dir); gen(p, drwav_container_rf64);
    return 0;
}
