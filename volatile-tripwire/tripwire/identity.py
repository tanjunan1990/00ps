"""Who is this process, really?

Used only for the rare-door allowlist. The three whole-machine memory
interfaces -- /dev/mem, /dev/crash, /proc/kcore -- are different from every
other thing this tool watches: on a normal system essentially nothing opens
them. So for those three, and ONLY those three, we can ask a question that
would be hopeless elsewhere: "do I recognise this program?"

That question is deliberately NOT asked about the process and network
categories. Dozens of legitimate tools read /proc and the connection tables,
an allowlist for them would be endless, and the completeness-based logic
already handles them properly.

IDENTITY IS THE EXECUTABLE, NOT THE NAME.

  - The command line is attacker-controlled. A process can rewrite its own
    argv to say anything.
  - The process name (comm) is 15 characters, trivially set, and duplicated
    freely.
  - /proc/<pid>/exe is the KERNEL's own record of which file is executing,
    and cannot be forged by the process.

So we resolve /proc/<pid>/exe and hash its contents. A renamed copy of a
trusted binary still matches, because the bytes are the same. A different
binary at a trusted path does NOT match, because the bytes differ. That is
the property that makes this worth doing at all -- matching on a path alone
would be defeated by overwriting the file.
"""

import hashlib
import os

CHUNK = 1 << 20


class ExecIdentity(object):
    """What is running, as the kernel sees it."""

    __slots__ = ("pid", "path", "sha256", "size", "error")

    def __init__(self, pid, path=None, sha256=None, size=0, error=None):
        self.pid = pid
        self.path = path
        self.sha256 = sha256
        self.size = size
        self.error = error

    def as_dict(self):
        return {
            "pid": self.pid,
            "exe_path": self.path,
            "exe_sha256": self.sha256,
            "exe_size": self.size,
            "error": self.error,
        }

    def __repr__(self):
        return "ExecIdentity(pid=%s, path=%r, sha256=%s)" % (
            self.pid, self.path, (self.sha256 or "")[:12]
        )


class IdentityResolver(object):
    """Resolves and hashes executables, with a cache.

    Hashing is the slow part -- milliseconds for a large binary -- and it sits
    in the reaction path, so results are cached by (device, inode, size,
    mtime). Those four together change whenever the file's contents change, so
    a stale hit is not possible in practice, and a repeat run of the same
    binary costs one stat() instead of a full read.
    """

    def __init__(self):
        self._cache = {}
        self.hashes_computed = 0
        self.cache_hits = 0

    def resolve(self, pid):
        """Identify the executable behind ``pid``. Never raises."""
        try:
            path = os.readlink("/proc/%d/exe" % pid)
        except OSError as exc:
            # The process exited, or we lost the race with it. Report the
            # failure rather than silently treating it as unrecognised.
            return ExecIdentity(pid, error="cannot read /proc/%d/exe: %s" % (pid, exc))

        # A deleted binary still executes; readlink appends " (deleted)".
        # Worth keeping visible -- running from an unlinked file is itself
        # unusual -- but the suffix is not part of the path.
        deleted = path.endswith(" (deleted)")
        if deleted:
            path = path[: -len(" (deleted)")]

        try:
            # stat the MAGIC LINK, not the path. /proc/<pid>/exe points at the
            # actual running inode even when the file has been replaced or
            # unlinked on disk since it started.
            st = os.stat("/proc/%d/exe" % pid)
        except OSError as exc:
            return ExecIdentity(pid, path=path,
                                error="cannot stat executable: %s" % exc)

        key = (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns)
        cached = self._cache.get(key)
        if cached is not None:
            self.cache_hits += 1
            return ExecIdentity(pid, path=path, sha256=cached, size=st.st_size)

        try:
            digest = self._hash("/proc/%d/exe" % pid)
        except OSError as exc:
            return ExecIdentity(pid, path=path, size=st.st_size,
                                error="cannot hash executable: %s" % exc)

        self.hashes_computed += 1
        self._cache[key] = digest
        return ExecIdentity(pid, path=path, sha256=digest, size=st.st_size)

    @staticmethod
    def _hash(path):
        h = hashlib.sha256()
        with open(path, "rb") as fh:
            while True:
                block = fh.read(CHUNK)
                if not block:
                    break
                h.update(block)
        return h.hexdigest()


class Allowlist(object):
    """Programs permitted to open the rare memory doors.

    An entry is {"path": ..., "sha256": ...}. Both must match:

      - The hash alone would let a trusted binary be moved anywhere and still
        pass, so a copy dropped in /tmp would be accepted.
      - The path alone would be defeated by overwriting the file at that path,
        which is the obvious attack against a path-based allowlist.

    Requiring both means an allowlisted program must be the expected bytes AND
    in the expected place.

    An entry may omit "sha256" (recorded as unpinned) if you genuinely want to
    trust a path regardless of contents. That is weaker and the tool says so
    at startup rather than letting it pass unremarked.
    """

    def __init__(self, entries=None):
        self.entries = []
        self.unpinned = []
        for raw in entries or []:
            path = raw.get("path")
            if not path:
                raise ValueError("allowlist entry has no 'path': %r" % (raw,))
            digest = (raw.get("sha256") or "").strip().lower()
            if digest and len(digest) != 64:
                raise ValueError(
                    "allowlist entry for %s: sha256 must be 64 hex characters, "
                    "got %d" % (path, len(digest))
                )
            entry = {"path": os.path.realpath(path), "sha256": digest or None,
                     "comment": raw.get("comment")}
            self.entries.append(entry)
            if not digest:
                self.unpinned.append(path)

    def __len__(self):
        return len(self.entries)

    def check(self, identity):
        """Return (allowed, reason). Never raises.

        Fails CLOSED: if we could not identify the executable at all, it is
        not on the allowlist. An unidentifiable program opening /dev/mem is
        more suspicious than a merely unrecognised one, not less.
        """
        if identity.error or not identity.path:
            return False, "could not identify the executable (%s)" % (
                identity.error or "no path")

        real = os.path.realpath(identity.path)
        for entry in self.entries:
            if entry["path"] != real:
                continue
            if entry["sha256"] is None:
                return True, "path allowlisted (contents not pinned)"
            if identity.sha256 == entry["sha256"]:
                return True, "path and sha256 both match allowlist"
            return False, (
                "path is allowlisted but the CONTENTS DO NOT MATCH -- expected "
                "%s..., found %s..." % (entry["sha256"][:16],
                                        (identity.sha256 or "?")[:16])
            )
        return False, "executable is not on the allowlist"
