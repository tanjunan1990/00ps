#!/usr/bin/env python3
"""Manual Linux probe fixture: read only memory allocated by our child processes.

Start the detector separately. Run this reader in a fresh session. Targets stay
alive and descriptors stay open for three seconds after the reads, allowing the
sensor to report small reads before close. No contents are saved.
"""
import argparse
import os
import subprocess
import sys
import time


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--targets', type=int, choices=(1, 5), default=5)
    parser.add_argument('--same-session', action='store_true')
    args = parser.parse_args()
    if sys.platform != 'linux':
        parser.error('requires Linux procfs; run on the sensor test host')
    child_code = '''
import ctypes, sys
memory = ctypes.create_string_buffer(8 << 20)
print(ctypes.addressof(memory), flush=True)
sys.stdin.buffer.read()
'''
    children, descriptors = [], []
    try:
        for _ in range(args.targets):
            child = subprocess.Popen([sys.executable, '-c', child_code],
                                     stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                     text=True, start_new_session=not args.same_session)
            children.append(child)
            address = int(child.stdout.readline())
            fd = os.open('/proc/%d/mem' % child.pid, os.O_RDONLY)
            descriptors.append(fd)
            data = os.pread(fd, 256 << 10, address)
            if len(data) != 256 << 10:
                raise RuntimeError('short fixture read: %d bytes' % len(data))
            print('read %d bytes from child %d' % (len(data), child.pid), flush=True)
            del data
        print('Reads complete; keeping descriptors open for 3 seconds.', flush=True)
        time.sleep(3)
    finally:
        for fd in descriptors:
            os.close(fd)
        for child in children:
            child.stdin.close()
        for child in children:
            child.wait()
            child.stdout.close()
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
