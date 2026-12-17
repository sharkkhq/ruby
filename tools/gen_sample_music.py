#!/usr/bin/env python3
"""Generate 4 royalty-free, multi-layered stereo music tracks in MP3, Opus, Ogg Vorbis, and FLAC
for Ruby OS /Home/Music/ testing across Sapphire's std/audio/ multi-codec engine.
"""
import math
import os
import struct
import subprocess
import tempfile
import wave

OUT_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "assets", "emerald", "music")


def midi_to_hz(note: float) -> float:
    return 440.0 * (2.0 ** ((note - 69.0) / 12.0))


def write_wav(path: str, sr: int, left: list[float], right: list[float]) -> None:
    n = len(left)
    # Soft-clip + normalize to -1.5 dBFS
    peak = 1e-6
    for i in range(n):
        a = abs(left[i])
        b = abs(right[i])
        if a > peak:
            peak = a
        if b > peak:
            peak = b
    gain = 0.84 / peak
    buf = bytearray(n * 4)
    for i in range(n):
        l = math.tanh(left[i] * gain * 1.15) * 32000.0
        r = math.tanh(right[i] * gain * 1.15) * 32000.0
        li = max(-32768, min(32767, int(l)))
        ri = max(-32768, min(32767, int(r)))
        struct.pack_into("<hh", buf, i * 4, li, ri)
    with wave.open(path, "wb") as wf:
        wf.setnchannels(2)
        wf.setsampwidth(2)
        wf.setframerate(sr)
        wf.writeframes(buf)


def add_stereo_delay(left: list[float], right: list[float], sr: int, delay_l_s: float, delay_r_s: float, fb: float, wet: float) -> None:
    n = len(left)
    dl = max(1, int(delay_l_s * sr))
    dr = max(1, int(delay_r_s * sr))
    buf_l = [0.0] * n
    buf_r = [0.0] * n
    for i in range(n):
        vl = left[i] + (buf_r[i - dl] * fb if i >= dl else 0.0)
        vr = right[i] + (buf_l[i - dr] * fb if i >= dr else 0.0)
        buf_l[i] = vl
        buf_r[i] = vr
    for i in range(n):
        left[i] += buf_l[i] * wet
        right[i] += buf_r[i] * wet


def add_rhodes_note(left: list[float], right: list[float], sr: int, start_s: float, dur_s: float, midi: float, amp: float, pan: float = 0.0) -> None:
    n = len(left)
    i0 = int(start_s * sr)
    cnt = min(int((dur_s + 0.45) * sr), n - i0)
    if cnt <= 0 or i0 < 0:
        return
    f = midi_to_hz(midi)
    w = 2.0 * math.pi * f / sr
    w2 = 2.0 * w
    w3 = 3.0 * w
    w_tine = 7.0 * w
    pan_l = amp * math.cos((pan + 1.0) * math.pi * 0.25)
    pan_r = amp * math.sin((pan + 1.0) * math.pi * 0.25)
    inv_sr = 1.0 / sr
    for k in range(cnt):
        t = k * inv_sr
        att = min(1.0, t / 0.012)
        env = att * math.exp(-t * 1.45)
        if t > dur_s:
            env *= math.exp(-(t - dur_s) * 9.0)
        tine = 0.16 * math.exp(-t * 22.0) * math.sin(w_tine * k)
        sig = (math.sin(w * k) + 0.28 * math.sin(w2 * k) * math.exp(-t * 2.8) + 0.08 * math.sin(w3 * k) * math.exp(-t * 5.0) + tine) * env
        idx = i0 + k
        left[idx] += sig * pan_l
        right[idx] += sig * pan_r


def add_pad_chord(left: list[float], right: list[float], sr: int, start_s: float, dur_s: float, notes: list[float], amp: float) -> None:
    n = len(left)
    i0 = int(start_s * sr)
    cnt = min(int((dur_s + 0.6) * sr), n - i0)
    if cnt <= 0 or i0 < 0:
        return
    inv_sr = 1.0 / sr
    freqs = [midi_to_hz(m) for m in notes]
    det_l = [2.0 * math.pi * (f * 0.9975) / sr for f in freqs]
    det_r = [2.0 * math.pi * (f * 1.0025) / sr for f in freqs]
    per_amp = amp / max(1, len(notes))
    for k in range(cnt):
        t = k * inv_sr
        att = min(1.0, t / 0.35)
        rel = 1.0 if t <= dur_s else math.exp(-(t - dur_s) * 4.5)
        env = att * rel * (0.85 + 0.15 * math.sin(2.0 * math.pi * 0.6 * t))
        sl = 0.0
        sr_v = 0.0
        for wl, wr in zip(det_l, det_r):
            sl += math.sin(wl * k) + 0.30 * math.sin(2.0 * wl * k) + 0.12 * math.sin(3.0 * wl * k)
            sr_v += math.sin(wr * k) + 0.30 * math.sin(2.0 * wr * k) + 0.12 * math.sin(3.0 * wr * k)
        idx = i0 + k
        left[idx] += sl * per_amp * env
        right[idx] += sr_v * per_amp * env


def add_bass_note(left: list[float], right: list[float], sr: int, start_s: float, dur_s: float, midi: float, amp: float) -> None:
    n = len(left)
    i0 = int(start_s * sr)
    cnt = min(int((dur_s + 0.15) * sr), n - i0)
    if cnt <= 0 or i0 < 0:
        return
    f = midi_to_hz(midi)
    w = 2.0 * math.pi * f / sr
    inv_sr = 1.0 / sr
    for k in range(cnt):
        t = k * inv_sr
        att = min(1.0, t / 0.015)
        env = att * math.exp(-t * 1.2)
        if t > dur_s:
            env *= math.exp(-(t - dur_s) * 16.0)
        sig = (math.sin(w * k) + 0.35 * math.sin(2.0 * w * k) * math.exp(-t * 3.5) + 0.12 * math.sin(3.0 * w * k) * math.exp(-t * 6.0)) * env * amp
        idx = i0 + k
        left[idx] += sig
        right[idx] += sig


def add_pluck_note(left: list[float], right: list[float], sr: int, start_s: float, midi: float, amp: float, pan: float = 0.0) -> None:
    n = len(left)
    i0 = int(start_s * sr)
    cnt = min(int(0.85 * sr), n - i0)
    if cnt <= 0 or i0 < 0:
        return
    f = midi_to_hz(midi)
    w = 2.0 * math.pi * f / sr
    pan_l = amp * math.cos((pan + 1.0) * math.pi * 0.25)
    pan_r = amp * math.sin((pan + 1.0) * math.pi * 0.25)
    inv_sr = 1.0 / sr
    for k in range(cnt):
        t = k * inv_sr
        att = min(1.0, t / 0.004)
        env = att * math.exp(-t * 4.2)
        bright = math.exp(-t * 11.0)
        sig = (math.sin(w * k) + 0.45 * bright * math.sin(2.0 * w * k) + 0.22 * bright * math.sin(3.0 * w * k) + 0.10 * bright * math.sin(4.0 * w * k)) * env
        idx = i0 + k
        left[idx] += sig * pan_l
        right[idx] += sig * pan_r


def add_kick(left: list[float], right: list[float], sr: int, start_s: float, amp: float) -> None:
    n = len(left)
    i0 = int(start_s * sr)
    cnt = min(int(0.28 * sr), n - i0)
    if cnt <= 0 or i0 < 0:
        return
    phase = 0.0
    inv_sr = 1.0 / sr
    for k in range(cnt):
        t = k * inv_sr
        freq = 48.0 + 105.0 * math.exp(-t * 28.0)
        phase += 2.0 * math.pi * freq * inv_sr
        env = math.exp(-t * 10.5)
        sig = math.sin(phase) * env * amp
        idx = i0 + k
        left[idx] += sig
        right[idx] += sig


def add_snare(left: list[float], right: list[float], sr: int, start_s: float, amp: float) -> None:
    n = len(left)
    i0 = int(start_s * sr)
    cnt = min(int(0.18 * sr), n - i0)
    if cnt <= 0 or i0 < 0:
        return
    inv_sr = 1.0 / sr
    seed = (i0 * 2654435761) & 0xFFFFFFFF
    lp = 0.0
    for k in range(cnt):
        t = k * inv_sr
        seed = (seed * 1664525 + 1013904223) & 0xFFFFFFFF
        noise = ((seed >> 16) / 32768.0) - 1.0
        lp = lp * 0.55 + noise * 0.45
        body = math.sin(2.0 * math.pi * 185.0 * t) * math.exp(-t * 24.0) * 0.45
        sig = (lp * math.exp(-t * 16.0) * 0.65 + body) * amp
        idx = i0 + k
        left[idx] += sig * 0.96
        right[idx] += sig * 1.04


def add_hat(left: list[float], right: list[float], sr: int, start_s: float, amp: float, pan: float = 0.25) -> None:
    n = len(left)
    i0 = int(start_s * sr)
    cnt = min(int(0.055 * sr), n - i0)
    if cnt <= 0 or i0 < 0:
        return
    inv_sr = 1.0 / sr
    seed = ((i0 + 13) * 1103515245) & 0xFFFFFFFF
    prev = 0.0
    pan_l = amp * math.cos((pan + 1.0) * math.pi * 0.25)
    pan_r = amp * math.sin((pan + 1.0) * math.pi * 0.25)
    for k in range(cnt):
        t = k * inv_sr
        seed = (seed * 1664525 + 1013904223) & 0xFFFFFFFF
        noise = ((seed >> 16) / 32768.0) - 1.0
        hp = noise - prev * 0.82
        prev = noise
        sig = hp * math.exp(-t * 68.0)
        idx = i0 + k
        left[idx] += sig * pan_l
        right[idx] += sig * pan_r


def apply_fade(left: list[float], right: list[float], sr: int, fade_in_s: float = 0.15, fade_out_s: float = 1.8) -> None:
    n = len(left)
    fi = min(n, int(fade_in_s * sr))
    fo = min(n, int(fade_out_s * sr))
    for i in range(fi):
        g = i / max(1, fi)
        left[i] *= g
        right[i] *= g
    for i in range(fo):
        g = (fo - 1 - i) / max(1, fo)
        idx = n - fo + i
        left[idx] *= g
        right[idx] *= g


def render_midnight_lofi(sr: int = 44100) -> tuple[list[float], list[float]]:
    # 80 BPM, 10 bars = 30.0 s (Dm9 -> G13 -> Cmaj9 -> A7b9)
    bpm = 80.0
    beat = 60.0 / bpm
    bars = 10
    dur = bars * 4 * beat + 1.2
    n = int(dur * sr)
    left = [0.0] * n
    right = [0.0] * n

    chords = [
        (38, [53, 57, 60, 64, 67]),  # Dm9
        (43, [53, 57, 59, 64, 67]),  # G13
        (36, [52, 55, 59, 62, 67]),  # Cmaj9
        (45, [55, 58, 61, 64, 69]),  # A7b9
    ]
    melody = [
        (0.5, 76, 0.8), (1.5, 74, 0.5), (2.25, 72, 0.75), (3.0, 69, 0.9),
        (0.0, 71, 1.0), (1.5, 72, 0.75), (2.5, 74, 1.0),
        (0.5, 76, 1.2), (2.0, 79, 0.75), (3.0, 76, 0.85),
        (0.0, 73, 1.0), (1.5, 74, 0.6), (2.25, 72, 0.7), (3.25, 69, 0.6),
    ]
    for bar in range(bars):
        t0 = bar * 4 * beat
        bass_n, notes = chords[bar % 4]
        for j, m in enumerate(notes):
            pan = -0.5 + (j / max(1, len(notes) - 1)) * 1.0
            add_rhodes_note(left, right, sr, t0 + j * 0.022, 3.6 * beat, m, 0.22, pan)
        add_bass_note(left, right, sr, t0, 1.8 * beat, bass_n, 0.42)
        add_bass_note(left, right, sr, t0 + 2.5 * beat, 1.2 * beat, bass_n + 7 if bar % 2 else bass_n, 0.34)
        # Soft lo-fi groove
        if bar >= 1:
            add_kick(left, right, sr, t0 + 0.0 * beat, 0.50)
            add_kick(left, right, sr, t0 + 2.5 * beat, 0.40)
            add_snare(left, right, sr, t0 + 1.0 * beat, 0.26)
            add_snare(left, right, sr, t0 + 3.0 * beat, 0.28)
            for s in range(8):
                swing = 0.04 * beat if (s % 2 == 1) else 0.0
                add_hat(left, right, sr, t0 + s * 0.5 * beat + swing, 0.08 if (s % 2 == 0) else 0.05, 0.3 if s % 2 else -0.2)
        # Melody enters bar 2
        if bar >= 2:
            mbar = bar % 4
            slices = [(0, 4), (4, 7), (7, 10), (10, 14)]
            lo, hi = slices[mbar]
            for off_b, mn, md in melody[lo:hi]:
                add_rhodes_note(left, right, sr, t0 + off_b * beat, md * beat, mn, 0.21, 0.25)

    add_stereo_delay(left, right, sr, 0.375, 0.562, 0.28, 0.22)
    apply_fade(left, right, sr)
    return left, right


def render_emerald_horizon(sr: int = 48000) -> tuple[list[float], list[float]]:
    # 108 BPM, 14 bars = ~31 s (Em -> C -> G -> D synthwave horizon)
    bpm = 108.0
    beat = 60.0 / bpm
    bars = 14
    dur = bars * 4 * beat + 1.2
    n = int(dur * sr)
    left = [0.0] * n
    right = [0.0] * n

    chords = [
        (40, [52, 55, 59, 64, 67]),  # Em
        (36, [48, 52, 55, 60, 64]),  # C
        (43, [50, 55, 59, 62, 67]),  # G
        (38, [50, 54, 57, 62, 66]),  # D
    ]
    arp_pat = [0, 1, 2, 4, 3, 2, 1, 3]
    for bar in range(bars):
        t0 = bar * 4 * beat
        bass_n, notes = chords[bar % 4]
        add_pad_chord(left, right, sr, t0, 3.85 * beat, notes, 0.30)
        # Pulsing 8th-note synthwave bass
        for step in range(8):
            add_bass_note(left, right, sr, t0 + step * 0.5 * beat, 0.36 * beat, bass_n, 0.29 if step % 2 == 0 else 0.20)
        # Sparkling stereo arp
        for step in range(8):
            mn = notes[arp_pat[step] % len(notes)] + 12
            pan = -0.55 if (step % 2 == 0) else 0.55
            add_pluck_note(left, right, sr, t0 + step * 0.5 * beat, mn, 0.17, pan)
        if bar >= 2:
            for b in range(4):
                add_kick(left, right, sr, t0 + b * beat, 0.45)
            add_snare(left, right, sr, t0 + 1.0 * beat, 0.24)
            add_snare(left, right, sr, t0 + 3.0 * beat, 0.24)
            for s in range(8):
                add_hat(left, right, sr, t0 + s * 0.5 * beat, 0.06, -0.35 if s % 2 else 0.35)

    add_stereo_delay(left, right, sr, beat * 0.75, beat * 0.5, 0.32, 0.25)
    apply_fade(left, right, sr)
    return left, right


def render_velvet_chords(sr: int = 44100) -> tuple[list[float], list[float]]:
    # 76 BPM, 10 bars = ~31.6 s (Fmaj7 -> Em7 -> Dm9 -> Cmaj9 dreamy neo-soul)
    bpm = 76.0
    beat = 60.0 / bpm
    bars = 10
    dur = bars * 4 * beat + 1.4
    n = int(dur * sr)
    left = [0.0] * n
    right = [0.0] * n

    chords = [
        (41, [53, 57, 60, 64, 67]),  # Fmaj9
        (40, [52, 55, 59, 62, 67]),  # Em7(add11)
        (38, [53, 57, 60, 64, 69]),  # Dm9
        (36, [52, 55, 59, 62, 64]),  # Cmaj9
    ]
    for bar in range(bars):
        t0 = bar * 4 * beat
        bass_n, notes = chords[bar % 4]
        add_pad_chord(left, right, sr, t0, 3.9 * beat, [m - 12 for m in notes[:3]] + notes[2:], 0.26)
        for j, m in enumerate(notes):
            add_rhodes_note(left, right, sr, t0 + j * 0.038, 3.5 * beat, m, 0.20, -0.45 + j * 0.22)
        if bar % 2 == 1:
            for j, m in enumerate(reversed(notes[1:])):
                add_rhodes_note(left, right, sr, t0 + 2.5 * beat + j * 0.03, 1.3 * beat, m + 12, 0.14, 0.4 - j * 0.2)
        add_bass_note(left, right, sr, t0, 3.6 * beat, bass_n, 0.36)

    add_stereo_delay(left, right, sr, 0.42, 0.63, 0.34, 0.26)
    apply_fade(left, right, sr)
    return left, right


def render_solstice_arp(sr: int = 48000) -> tuple[list[float], list[float]]:
    # 96 BPM, 8 bars = 20.0 s (Am -> F -> C -> G crystalline acoustic pluck + warm strings, lossless FLAC)
    bpm = 96.0
    beat = 60.0 / bpm
    bars = 8
    dur = bars * 4 * beat + 1.0
    n = int(dur * sr)
    left = [0.0] * n
    right = [0.0] * n

    chords = [
        (45, [57, 60, 64, 69, 72, 76]),  # Am
        (41, [53, 57, 60, 65, 69, 72]),  # F
        (36, [48, 52, 55, 60, 64, 67]),  # C
        (43, [55, 59, 62, 67, 71, 74]),  # G
    ]
    pat = [0, 2, 3, 5, 4, 3, 2, 1, 0, 3, 4, 5, 4, 2, 3, 1]
    for bar in range(bars):
        t0 = bar * 4 * beat
        bass_n, notes = chords[bar % 4]
        add_pad_chord(left, right, sr, t0, 3.85 * beat, notes[:4], 0.28)
        add_bass_note(left, right, sr, t0, 3.7 * beat, bass_n, 0.34)
        for s in range(16):
            mn = notes[pat[s]]
            pan = math.sin(s * 0.75) * 0.65
            add_pluck_note(left, right, sr, t0 + s * 0.25 * beat, mn, 0.21 if s % 4 == 0 else 0.14, pan)

    add_stereo_delay(left, right, sr, beat * 0.5, beat * 0.75, 0.30, 0.24)
    apply_fade(left, right, sr)
    return left, right


def main() -> None:
    os.makedirs(OUT_DIR, exist_ok=True)
    tracks = [
        ("Midnight-Lofi.mp3", 44100, render_midnight_lofi, ["-c:a", "libmp3lame", "-b:a", "128k", "-metadata", "title=Midnight Lofi", "-metadata", "artist=Ruby Studio"]),
        ("Emerald-Horizon.opus", 48000, render_emerald_horizon, ["-c:a", "libopus", "-b:a", "96k", "-metadata", "title=Emerald Horizon", "-metadata", "artist=Ruby Studio"]),
        ("Velvet-Chords.ogg", 44100, render_velvet_chords, ["-c:a", "libvorbis", "-q:a", "4", "-metadata", "title=Velvet Chords", "-metadata", "artist=Ruby Studio"]),
        ("Solstice-Arp.flac", 48000, render_solstice_arp, ["-c:a", "flac", "-compression_level", "8", "-metadata", "title=Solstice Arp", "-metadata", "artist=Ruby Studio"]),
    ]
    with tempfile.TemporaryDirectory() as tmp:
        for fname, sr, fn, ff_args in tracks:
            wav_p = os.path.join(tmp, fname + ".wav")
            out_p = os.path.join(OUT_DIR, fname)
            print(f"[gen] synthesizing {fname} ({sr} Hz)...")
            l, r = fn(sr)
            write_wav(wav_p, sr, l, r)
            subprocess.run(["ffmpeg", "-y", "-v", "error", "-i", wav_p, *ff_args, out_p], check=True)
            sz = os.path.getsize(out_p)
            print(f"[gen] wrote {out_p} ({sz // 1024} KiB)")


if __name__ == "__main__":
    main()
