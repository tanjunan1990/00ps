"""Constants mirrored from bpf/probes.c.

These MUST stay in sync with the #defines in the eBPF C.  They are kept in one
small module so the mirroring is obvious and reviewable rather than scattered.
"""

# --- namespace buckets (bucket ids in EV_MEM_READ / EV_MEM_MMAP arg32) ------
B_NONE = 0
B_DEVMEM = 1
B_CRASH = 2
B_KCORE = 3
B_PIDMEM = 4
B_PROCMETA = 5
B_NETTABLE = 6

BUCKET_NAME = {
    B_DEVMEM: "/dev/mem",
    B_CRASH: "/dev/crash",
    B_KCORE: "/proc/kcore",
    B_PIDMEM: "/proc/<pid>/mem",
}

# --- per-pid metadata artifacts --------------------------------------------
# Tiering is by value: artifact >= A_SENSITIVE_FROM makes a pid "deep".
A_STAT = 0
A_STATM = 1
A_STATUS = 2
A_CMDLINE = 3
A_SENSITIVE_FROM = 4
A_ENVIRON = 4
A_MAPS = 5
A_SMAPS = 6
A_FD = 7
A_EXE = 8

ARTIFACT_NAME = {
    A_STAT: "stat",
    A_STATM: "statm",
    A_STATUS: "status",
    A_CMDLINE: "cmdline",
    A_ENVIRON: "environ",
    A_MAPS: "maps",
    A_SMAPS: "smaps",
    A_FD: "fd",
    A_EXE: "exe",
}


def is_sensitive(artifact):
    """A 'deep' read: one that exposes secrets, layout, or handles.

    stat/statm/status/cmdline are what any routine monitoring agent reads.
    environ/maps/smaps/fd/exe are what an acquisition reads.
    """
    return artifact >= A_SENSITIVE_FROM


# --- /proc/net tables -------------------------------------------------------
T_TCP = 0
T_TCP6 = 1
T_UDP = 2
T_UDP6 = 3
T_UNIX = 4
T_RAW = 5
T_RAW6 = 6

TABLE_NAME = {
    T_TCP: "tcp",
    T_TCP6: "tcp6",
    T_UDP: "udp",
    T_UDP6: "udp6",
    T_UNIX: "unix",
    T_RAW: "raw",
    T_RAW6: "raw6",
}

# --- event types ------------------------------------------------------------
EV_MEM_READ = 1
EV_MEM_MMAP = 2
EV_PROC_META = 3
EV_NET_TABLE = 4
EV_SOCK_DIAG = 5
EV_MODULE = 6
EV_RARE_OPEN = 7

# The "rare doors": whole-machine memory interfaces. On a normal system
# essentially nothing opens these, which is what makes an allowlist viable for
# them and hopeless for /proc or the network tables.
RARE_DOORS = (B_DEVMEM, B_CRASH, B_KCORE)

# Event tiers, in the order they can speak.
#
#   EARLY      fires on the rare-door allowlist check, before enough has been
#              read to judge completeness. Asks "do I recognise this program?"
#   STREAMING  fires a few megabytes into a read whose SHAPE says it is on
#              track to take everything. Asks "where is this going?"
#   CONFIRMED  the original threshold-based alert, unchanged. Asks "how much
#              was actually taken?"
TIER_EARLY = "early"
TIER_STREAMING = "streaming"
TIER_CONFIRMED = "confirmed"


def is_whole_machine(bucket):
    """Does this bucket expose ALL of physical memory, rather than one process?

    The distinction carries evidential weight: taking everything needs no
    corroboration from another namespace, where reading one process's memory
    might.
    """
    return bucket in RARE_DOORS

# --- namespace identifiers used by the engine and in the event record -------
NS_MEMORY = "memory"
NS_PROCESS = "process"
NS_NETWORK = "network"
ALL_NAMESPACES = (NS_MEMORY, NS_PROCESS, NS_NETWORK)
