"""Compile the production C batching helper with a recording emission sink.

This exercises helper behavior, not BPF compilation, verifier or attachment.
"""
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


def exercise_accounting(source):
    start = source.index('static __always_inline void account_read(')
    end = source.index('\n/* ===', start)
    helper = source[start:end]
    program = r'''
#include <stdint.h>
#include <assert.h>
#define __always_inline inline
#define B_PIDMEM 4
#define FLUSH_BYTES (4ULL << 20)
typedef uint64_t u64;
typedef uint32_t u32;
struct fdinfo_t { u64 pend_start, pend_end; unsigned bucket; };
static u64 emitted_bytes;
static int emissions;
static void flush_pending(void *ctx, struct fdinfo_t *fi, u32 tgid, u32 pid) {
    if (fi->pend_end > fi->pend_start) {
        emissions++;
        emitted_bytes += fi->pend_end - fi->pend_start;
        fi->pend_start = fi->pend_end = 0;
    }
}
''' + helper + r'''
int main(void) {
    struct fdinfo_t process = {0, 0, B_PIDMEM};
    account_read(0, &process, 0x1000, 4096, 100, 101);
    assert(emissions == 1 && emitted_bytes == 4096);
    account_read(0, &process, 0x2000, 0, 100, 101);
    assert(emissions == 1 && emitted_bytes == 4096);
    account_read(0, &process, 0x2000, 17, 100, 101);
    assert(emissions == 2 && emitted_bytes == 4113);
    struct fdinfo_t whole = {0, 0, 3};
    account_read(0, &whole, 0, 4096, 100, 101);
    assert(emissions == 2);
    account_read(0, &whole, 4096, FLUSH_BYTES - 4096, 100, 101);
    assert(emissions == 3 && emitted_bytes == 4113 + FLUSH_BYTES);
    return 0;
}
'''
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp)
        (path/'probe.c').write_text(program)
        subprocess.run([shutil.which('cc'), '-std=c99', str(path/'probe.c'),
                        '-o', str(path/'probe')], check=True, capture_output=True)
        return subprocess.run([str(path/'probe')], capture_output=True)


@unittest.skipUnless(shutil.which('cc'), 'C compiler required for helper test')
class ProbeAccountingTests(unittest.TestCase):
    def test_small_process_reads_emit_without_close_but_whole_memory_batches(self):
        source = (Path(__file__).resolve().parents[1]/'bpf/probes.c').read_text()
        result = exercise_accounting(source)
        self.assertEqual(result.returncode, 0, result.stderr.decode())
