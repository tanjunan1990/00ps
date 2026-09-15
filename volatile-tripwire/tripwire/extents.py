"""Countable extents for the physical-memory targets.

"Coverage" only means something if the denominator means something.  The
apparent st_size of /dev/mem, /dev/crash and /proc/kcore is useless for all
three, so for each target we compute a *countable extent*: the set of byte
intervals, expressed in that file's own offset space, that correspond to real
physical-RAM-backed data.

    coverage = (bytes read inside the countable extent) / (size of the extent)

Reads outside the extent count for nothing on either side of the fraction.

The three offset spaces are different and must not be confused:

    /dev/mem, /dev/crash   offsets ARE physical addresses
    /proc/<pid>/mem        offsets are virtual addresses in the target's space
    /proc/kcore            offsets are ELF file offsets into a sparse dump of
                           the KERNEL VIRTUAL address space
"""

import os
import struct

from .intervals import IntervalSet

IOMEM = "/proc/iomem"
KCORE = "/proc/kcore"

PT_LOAD = 1


# ---------------------------------------------------------------------------
# /proc/iomem -- the ground truth for how much physical RAM exists
# ---------------------------------------------------------------------------

def parse_iomem(path=IOMEM):
    """Return an IntervalSet of physical 'System RAM' ranges.

    Only top-level entries are considered.  Indented lines are sub-ranges
    ("Kernel code", "reserved") nested inside a parent range; counting them
    would double-count bytes already covered by their parent.

    iomem ranges are printed inclusive of the end address, so the half-open
    interval is [start, end + 1).

    Requires root.  An unprivileged reader sees every address zeroed out, which
    is why the caller must check that the result is non-empty and plausible.
    """
    ram = IntervalSet()
    with open(path) as fh:
        for line in fh:
            if line[:1].isspace():          # nested sub-range -- skip
                continue
            addr, _, name = line.partition(":")
            if name.strip() != "System RAM":
                continue
            lo, _, hi = addr.strip().partition("-")
            ram.add(int(lo, 16), int(hi, 16) + 1)
    return ram


# ---------------------------------------------------------------------------
# /proc/<pid>/maps
# ---------------------------------------------------------------------------

def parse_maps(pid):
    """Return an IntervalSet of a process's mapped virtual address ranges.

    Snapshotted at the time of the call, which for us is when the actor opened
    /proc/<pid>/mem.  Inherently racy: the target can map and unmap while it is
    being read.  Accepted; see the README's limitations section.
    """
    ext = IntervalSet()
    try:
        with open("/proc/%d/maps" % pid) as fh:
            for line in fh:
                rng = line.split(None, 1)[0]
                lo, _, hi = rng.partition("-")
                ext.add(int(lo, 16), int(hi, 16))
    except (IOError, OSError, ValueError, IndexError):
        return IntervalSet()
    return ext


# ---------------------------------------------------------------------------
# /proc/kcore -- the one that is easy to get wrong
# ---------------------------------------------------------------------------

def read_kcore_phdrs(path=KCORE):
    """Return the PT_LOAD program headers of /proc/kcore as tuples.

    Each tuple is (p_offset, p_vaddr, p_filesz).  Raises on anything that is
    not a little-endian ELF64 file.
    """
    with open(path, "rb") as fh:
        ehdr = fh.read(64)
        if len(ehdr) < 64 or ehdr[:4] != b"\x7fELF":
            raise ValueError("not an ELF file")
        if ehdr[4] != 2 or ehdr[5] != 1:
            raise ValueError("not little-endian ELF64")
        e_phoff = struct.unpack_from("<Q", ehdr, 0x20)[0]
        e_phentsize = struct.unpack_from("<H", ehdr, 0x36)[0]
        e_phnum = struct.unpack_from("<H", ehdr, 0x38)[0]
        if e_phentsize < 56 or e_phnum == 0 or e_phnum > 4096:
            raise ValueError("implausible program header table")

        fh.seek(e_phoff)
        raw = fh.read(e_phentsize * e_phnum)

    out = []
    for i in range(e_phnum):
        base = i * e_phentsize
        if base + 56 > len(raw):
            break
        p_type, _flags, p_offset, p_vaddr, _p_paddr, p_filesz = struct.unpack_from(
            "<IIQQQQ", raw, base
        )
        if p_type == PT_LOAD and p_filesz:
            out.append((p_offset, p_vaddr, p_filesz))
    if not out:
        raise ValueError("no PT_LOAD segments")
    return out


def kcore_countable_extent(ram, phdrs):
    """Map the physical RAM ranges into /proc/kcore file-offset space.

    Why this is not simply "the size of kcore":

    kcore exposes the whole kernel VIRTUAL address space.  On x86_64 that
    includes the vmalloc region, which is a 32 TiB window -- far larger than
    the direct map -- plus vmemmap, kernel text, and assorted holes.  The great
    majority of it is unbacked and reads as zero.  Coverage measured against
    kcore's apparent size is therefore meaningless, and (a subtler trap)
    "pick the largest PT_LOAD" picks the *vmalloc* segment, not RAM.

    What we actually want is the part of kcore backed by physical RAM.  The
    kernel direct map is a 1:1 mapping of physical memory, so for a segment
    belonging to it:

        virtual = physical + K          for a single constant K (PAGE_OFFSET)
        file_offset(physical P) = p_offset + (P + K - p_vaddr)

    K is randomised by KASLR, so it must not be hardcoded.  We recover it from
    the data instead: each (segment, RAM range) pair yields a candidate K under
    the hypothesis "this segment begins at this RAM range".  Score each
    candidate and keep the best.

    SCORING -- and this is the part that is easy to get wrong.  The obvious
    score, "how many bytes of RAM do the segments cover under K", is won by any
    hypothesis that drags the 32 TiB vmalloc segment over the RAM ranges: a
    blanket that large covers all of RAM no matter where you anchor it, so a
    wrong K ties with the right one and the winner is whichever the loop saw
    first.

    So a segment only scores if it lands ESSENTIALLY ENTIRELY inside System RAM
    -- a direct-map segment does, by construction, because it IS a RAM range;
    vmalloc, vmemmap and kernel text never can, because they are far larger
    than the RAM they would have to fit inside, or map nowhere near it.  The
    0.999 tolerance absorbs page-alignment slop between the pfn-rounded ranges
    the kernel walks to build kcore and the byte ranges /proc/iomem prints.

    Segments that do not fit contribute nothing, so non-RAM regions exclude
    themselves and we never have to identify them by address range.

    Returns (extent, page_offset) with ``extent`` in kcore file-offset space,
    or (None, None) if no candidate explains enough of RAM.
    """
    ram_bytes = ram.covered
    if ram_bytes == 0 or not phdrs:
        return None, None

    best_k, best_score = None, 0
    tried = set()
    for _p_off, p_vaddr, _p_filesz in phdrs:
        for r_start, _r_end in ram:
            k = p_vaddr - r_start
            if k <= 0 or k in tried:
                continue
            tried.add(k)
            score = _fitting_ram_bytes(ram, phdrs, k)
            if score > best_score:
                best_k, best_score = k, score

    # Demand that the winner explain nearly all of RAM.  A partial match means
    # our model of the layout is wrong, and a wrong model is worse than an
    # admitted unknown -- the caller degrades loudly instead.
    if best_k is None or best_score < ram_bytes * 0.9:
        return None, None

    extent = IntervalSet()
    for p_off, p_vaddr, p_filesz in phdrs:
        for lo, hi in _segment_ram_fit(ram, p_vaddr - best_k, p_filesz):
            # Translate physical -> this segment's file offsets.
            seg_phys_lo = p_vaddr - best_k
            extent.add(p_off + (lo - seg_phys_lo), p_off + (hi - seg_phys_lo))
    return extent, best_k


def _segment_ram_fit(ram, phys_lo, filesz):
    """Yield the RAM-backed sub-ranges of a segment, but ONLY if it fits.

    "Fits" means at least 99.9% of the segment lands inside System RAM.  A
    partial overlap means this is not a direct-map segment under the hypothesis
    being tested, so it yields nothing at all rather than its overlapping part.
    """
    phys_hi = phys_lo + filesz
    if phys_lo < 0 or filesz <= 0:
        return
    pieces = []
    inside = 0
    for s, e in ram.overlaps(phys_lo, phys_hi):
        lo, hi = max(s, phys_lo), min(e, phys_hi)
        if lo < hi:
            pieces.append((lo, hi))
            inside += hi - lo
    if inside < filesz * 0.999:
        return
    for piece in pieces:
        yield piece


def _fitting_ram_bytes(ram, phdrs, k):
    """Bytes of physical RAM explained by segments that FIT under hypothesis K."""
    covered = IntervalSet()
    for _p_off, p_vaddr, p_filesz in phdrs:
        for lo, hi in _segment_ram_fit(ram, p_vaddr - k, p_filesz):
            covered.add(lo, hi)
    return covered.covered


# ---------------------------------------------------------------------------
# The assembled view handed to the engine
# ---------------------------------------------------------------------------

class MemoryExtents:
    """Countable extents for every physical-memory target, built once at start.

    ``degraded`` is set when kcore's layout could not be modelled.  In that
    case kcore coverage falls back to "all bytes read / total RAM", which
    over-reports (sparse zero regions count), and the tool says so loudly at
    startup rather than quietly emitting a number that looks authoritative.
    """

    def __init__(self, iomem_path=IOMEM, kcore_path=KCORE):
        self.ram = parse_iomem(iomem_path)
        self.ram_bytes = self.ram.covered
        self.degraded = False
        self.degraded_reason = None
        self.page_offset = None
        self.kcore_extent = None

        if self.ram_bytes == 0:
            self.degraded = True
            self.degraded_reason = (
                "%s reported no 'System RAM' ranges (are we really root?)" % iomem_path
            )
            return

        try:
            phdrs = read_kcore_phdrs(kcore_path)
        except (IOError, OSError, ValueError) as exc:
            self.degraded = True
            self.degraded_reason = "could not parse %s program headers: %s" % (
                kcore_path,
                exc,
            )
            return

        extent, page_offset = kcore_countable_extent(self.ram, phdrs)
        if extent is None:
            self.degraded = True
            self.degraded_reason = (
                "no direct-map hypothesis explained >=90%% of RAM from %s "
                "program headers" % kcore_path
            )
            return
        self.kcore_extent = extent
        self.page_offset = page_offset

    # -- lookup ---------------------------------------------------------------

    def for_bucket(self, bucket, target_pid=0):
        """Return (extent, denominator) for a memory target.

        /dev/mem and /dev/crash index physical address space directly, so their
        extent is the System RAM set itself.  kcore needs the translated one.
        /proc/<pid>/mem is sized against that pid's mapped extent.
        """
        from .constants import B_CRASH, B_DEVMEM, B_KCORE, B_PIDMEM

        if bucket in (B_DEVMEM, B_CRASH):
            return self.ram, self.ram_bytes
        if bucket == B_KCORE:
            if self.kcore_extent is not None:
                return self.kcore_extent, self.kcore_extent.covered
            # Degraded: count everything, size against RAM.  Over-reports.
            return None, self.ram_bytes
        if bucket == B_PIDMEM:
            ext = parse_maps(target_pid)
            return ext, ext.covered
        return None, 0

    def summary(self):
        lines = [
            "physical RAM (from %s): %s across %d range(s)"
            % (IOMEM, human(self.ram_bytes), len(self.ram)),
        ]
        if self.kcore_extent is not None:
            lines.append(
                "%s RAM-backed extent: %s across %d run(s), PAGE_OFFSET=0x%x"
                % (
                    KCORE,
                    human(self.kcore_extent.covered),
                    len(self.kcore_extent),
                    self.page_offset,
                )
            )
        else:
            lines.append("%s extent: UNAVAILABLE (degraded)" % KCORE)
        return lines


def human(n):
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if n < 1024 or unit == "TiB":
            return "%.2f %s" % (n, unit) if unit != "B" else "%d B" % n
        n /= 1024.0
    return str(n)


def kcore_backed_ranges():
    """Convenience for the self-test: kcore file-offset ranges backed by RAM.

    Lives here rather than in the self-test so the self-test does not have to
    reimplement the layout maths.  The DETECTOR does not call this.
    """
    ram = parse_iomem()
    extent, _ = kcore_countable_extent(ram, read_kcore_phdrs())
    return extent


def page_size():
    return os.sysconf("SC_PAGE_SIZE")
