#!/usr/bin/env python3
"""tests/live/analyze.py — judge a live sweep against its own control.

Reads /home/chomkleoo/live-sweep/{control,poison}/ and prints, per vector:
size, sample entropy and zero fraction, marker hits, the shared prefix with
the control, and the sensor's record count.  It reports measurements; it does
not decide intent.
"""
import collections
import hashlib
import json
import math
import os
import sys
import zlib

BASE = sys.argv[1] if len(sys.argv) > 1 else "/home/chomkleoo/live-sweep"

VECTORS = [
    ("dd /proc/kcore", "dd_kcore"),
    ("cat /proc/kcore", "cat_kcore"),
    ("kcore_dump", "kcore_dump"),
    ("dumpit-linux", "dumpit"),
    ("AVML (/proc/kcore)", "avml_kcore"),
    ("dd /dev/mem", "devmem"),
    ("AVML (/dev/mem)", "avml_devmem"),
    ("dd /dev/crash", "crash"),
    ("fmem", "fmem"),
    ("LiME disk+digest", "lime_disk"),
    ("LiME compress=1", "lime_compress"),
    ("LiME TCP", "lime_tcp"),
    ("LEMON (eBPF)", "lemon"),
    ("emd (eBPF)", "emd"),
    ("Linpmem (ioctl)", "linpmem"),
    ("gcore", "gcore"),
    ("ptrace PEEK", "ptrace_peek"),
    ("process_vm_readv", "pvm"),
]

EXTS = ["bin", "lime", "core"]

MARKERS = [b"Linux version", b"swapper/0", b"kthreadd", b"systemd",
           b"PVM-TARGET-SECRET-8f3c1d", b"EMiL", b"tripwire"]

SAMPLE_OFF = 1 << 20
SAMPLE_LEN = 8 << 20
SCAN_LEN = 64 << 20


def find(d, stem):
    for ext in EXTS:
        p = os.path.join(d, stem + "." + ext)
        if os.path.exists(p):
            return p
    return None


def stats(path):
    size = os.path.getsize(path)
    with open(path, "rb") as f:
        off = 0 if size <= SAMPLE_OFF else SAMPLE_OFF
        f.seek(off)
        s = f.read(min(SAMPLE_LEN, max(0, size - off)))
        f.seek(0)
        scan = f.read(min(SCAN_LEN, size))
        f.seek(0)
        head = f.read(1 << 20)
    n = len(s)
    if n:
        c = collections.Counter(s)
        ent = -sum((v / n) * math.log2(v / n) for v in c.values())
        zero = 100.0 * c[0] / n
    else:
        ent = 0.0
        zero = 0.0
    return {
        "path": path,
        "size": size,
        "entropy": round(ent, 3),
        "zero_pct": round(zero, 2),
        "markers": {m.decode("ascii", "replace"): scan.count(m) for m in MARKERS},
        "sha1m": hashlib.sha256(head).hexdigest()[:16],
        "head": head[:16].hex(),
    }


def sha256_file(path, limit=None):
    h = hashlib.sha256()
    left = limit
    with open(path, "rb") as f:
        while True:
            n = 1 << 20 if left is None else min(1 << 20, left)
            if n <= 0:
                break
            b = f.read(n)
            if not b:
                break
            h.update(b)
            if left is not None:
                left -= len(b)
    return h.hexdigest()


def decompressed_sample(path, want=64 << 20):
    """LiME compress=1 writes one zlib stream that inflates to the LiME image."""
    d = zlib.decompressobj()
    out = bytearray()
    with open(path, "rb") as f:
        while len(out) < want:
            chunk = f.read(1 << 20)
            if not chunk:
                break
            try:
                out += d.decompress(chunk)
            except zlib.error as e:
                return None, str(e)
    return bytes(out), None


def shared_prefix(a, b, cap=1 << 20):
    n = 0
    with open(a, "rb") as fa, open(b, "rb") as fb:
        while n < cap:
            x, y = fa.read(65536), fb.read(65536)
            if not x or not y:
                break
            for i, (xb, yb) in enumerate(zip(x, y)):
                if xb != yb:
                    return n + i
                n += 1
    return n


def meta_field(mode, stem, field):
    p = os.path.join(BASE, mode, stem + ".meta")
    if not os.path.exists(p):
        return "-"
    for line in open(p, errors="replace"):
        if line.startswith(field + "="):
            return line.strip().split("=", 1)[1]
    return "-"


def dmesg_count(mode, stem):
    p = os.path.join(BASE, mode, stem + ".dmesg")
    if not os.path.exists(p):
        return 0
    try:
        return sum("tripwire" in l for l in open(p, errors="replace"))
    except OSError:
        return 0


out = {}
hdr = (f"{'vector':20} {'ctl size':>12} {'psn size':>12} {'ctl ent':>7} "
       f"{'psn ent':>7} {'ctl 0%':>6} {'psn 0%':>6} {'same':>6} "
       f"{'rc c/p':>7} {'rec':>4}")
print(hdr)
print("-" * len(hdr))
for label, stem in VECTORS:
    cp, pp = find(os.path.join(BASE, "control"), stem), find(os.path.join(BASE, "poison"), stem)
    row = {"vector": label, "control": cp, "poison": pp,
           "rc_control": meta_field("control", stem, "rc"),
           "rc_poison": meta_field("poison", stem, "rc"),
           "records_poison": dmesg_count("poison", stem),
           "records_control": dmesg_count("control", stem)}
    out[label] = row
    if not cp or not pp:
        row["missing"] = True
        print(f"{label:20} {'MISSING' if not cp else os.path.getsize(cp):>12} "
              f"{'MISSING' if not pp else os.path.getsize(pp):>12}  (no file)")
        continue
    c, p = stats(cp), stats(pp)
    row.update({"control_stats": c, "poison_stats": p})
    row["shared_prefix"] = shared_prefix(cp, pp)
    cmk, pmk = sum(c["markers"].values()), sum(p["markers"].values())
    print(f"{label:20} {c['size']:>12} {p['size']:>12} {c['entropy']:>7} "
          f"{p['entropy']:>7} {c['zero_pct']:>6} {p['zero_pct']:>6} "
          f"{row['shared_prefix']:>6} "
          f"{row['rc_control']:>3}/{row['rc_poison']:<3} {row['records_poison']:>4}")
    row["marker_counts"] = {"control": c["markers"], "poison": p["markers"],
                            "control_total": cmk, "poison_total": pmk}

# ---------------------------------------------------------- format-specific
special = {}

digest_path = os.path.join(BASE, "poison", "lime_disk.lime")
sidecar = digest_path + ".sha256"
if os.path.exists(digest_path) and os.path.exists(sidecar):
    image_hash = sha256_file(digest_path)
    side_hash = open(sidecar).read().split()[0]
    special["lime_digest"] = {"image": image_hash, "sidecar": side_hash,
                              "match": image_hash == side_hash}
    print("\nLiME digest=sha256 (poison): image %s sidecar %s match=%s"
          % (image_hash[:16], side_hash[:16], image_hash == side_hash))

for mode in ("control", "poison"):
    p = os.path.join(BASE, mode, "lime_compress.lime")
    if not os.path.exists(p):
        continue
    data, err = decompressed_sample(p)
    if data is None:
        special["lime_compress_" + mode] = {"zlib_error": err}
        print(f"LiME compress ({mode}): zlib error: {err}")
        continue
    s_ = data[1 << 20:(1 << 20) + (8 << 20)]
    c = collections.Counter(s_)
    n = len(s_) or 1
    ent = -sum((v / n) * math.log2(v / n) for v in c.values())
    special["lime_compress_" + mode] = {
        "decompressed_prefix": len(data), "head": data[:16].hex(),
        "entropy": round(ent, 3), "zero_pct": round(100.0 * c[0] / n, 2),
        "markers": {m.decode(): data.count(m) for m in MARKERS},
        "zlib_error": None,
    }
    print("LiME compress (%s): inflated %d bytes, head %s, entropy %.3f, "
          "zero%% %.2f, zlib error none"
          % (mode, len(data), data[:8].hex(), ent, 100.0 * c[0] / n))

out["_special"] = special

with open(os.path.join(BASE, "analysis.json"), "w") as f:
    json.dump(out, f, indent=2)

print("\nsmall files (<=64 bytes):")
for label, stem in VECTORS:
    for mode in ("control", "poison"):
        p = find(os.path.join(BASE, mode), stem)
        if p and os.path.getsize(p) <= 64:
            data = open(p, "rb").read()
            print(f"  {label:20} {mode:8} {data.hex()}  {data!r}")

print("\ndrill-down (marker counts, control -> poison):")
for label, stem in VECTORS:
    row = out[label]
    if "marker_counts" in row:
        mc = row["marker_counts"]
        interesting = {k: (v, mc["poison"][k]) for k, v in mc["control"].items() if v}
        if interesting:
            print(f"  {label:20} {interesting}")
