#!/usr/bin/env python3
"""Generate metadata-rich seeds for the dr_libs fuzz harnesses.

The recent dr_libs CVEs cluster in metadata-chunk parsing (WAV cue/smpl/LIST,
FLAC PICTURE/VORBIS_COMMENT), so the seeds put the fuzzer *inside* those parsers
from the first run instead of making it rediscover the chunk headers.

Usage:  python3 make_seeds.py <out_dir>
Drop real .mp3 / .flac / .wav files into the dirs too — more variety = deeper reach.
"""
import os, struct, sys

def wav_seed(path):
    def chunk(cid, data):
        return cid + struct.pack('<I', len(data)) + data + (b'\x00' if len(data) % 2 else b'')
    fmt  = struct.pack('<HHIIHH', 1, 1, 8000, 16000, 2, 16)
    data = b'\x00\x01' * 64
    cue  = struct.pack('<I', 1) + struct.pack('<II4sIII', 1, 0, b'data', 0, 0, 0)
    smpl = struct.pack('<9I', 0, 0, 125000, 60, 0, 0, 0, 1, 0) + struct.pack('<6I', 0, 0, 0, 0, 0, 0)
    listinfo = b'INFO' + chunk(b'INAM', b'test\x00')
    body = b'WAVE' + chunk(b'fmt ', fmt) + chunk(b'data', data) + chunk(b'cue ', cue) + chunk(b'smpl', smpl) + chunk(b'LIST', listinfo)
    open(path, 'wb').write(b'RIFF' + struct.pack('<I', len(body)) + body)

def flac_seed(path):
    def block(last, btype, data):
        return bytes([(0x80 if last else 0) | (btype & 0x7f)]) + len(data).to_bytes(3, 'big') + data
    si = (4096).to_bytes(2, 'big') + (4096).to_bytes(2, 'big') + (0).to_bytes(3, 'big') + (0).to_bytes(3, 'big')
    si += ((8000 << 44) | (0 << 41) | (15 << 36) | 0).to_bytes(8, 'big') + b'\x00' * 16
    mime = b'image/png'
    pic = struct.pack('>I', 3) + struct.pack('>I', len(mime)) + mime + struct.pack('>I', 0) \
        + struct.pack('>IIII', 1, 1, 24, 0) + struct.pack('>I', 4) + b'\x89PNG'
    vc = struct.pack('<I', 4) + b'vend' + struct.pack('<I', 1) + struct.pack('<I', 5) + b'A=xyz'
    open(path, 'wb').write(b'fLaC' + block(False, 0, si) + block(False, 6, pic) + block(True, 4, vc))

if __name__ == '__main__':
    out = sys.argv[1] if len(sys.argv) > 1 else '.'
    for d in ('wav', 'flac', 'mp3'):
        os.makedirs(os.path.join(out, d), exist_ok=True)
    wav_seed(os.path.join(out, 'wav', 'meta.wav'))
    flac_seed(os.path.join(out, 'flac', 'meta.flac'))
    print("seeds written under", out, "(add real .mp3 files to mp3/ — MP3 needs real seeds)")
