#!/usr/bin/env python3
"""Check that tested adapters are connected to the public BSD entry slots.

This source binding supplements, and does not replace, compiled adapter checks
or an actual matched guest execution.
"""
from pathlib import Path
import re

root = Path(__file__).resolve().parents[3]
emulation = root / 'darling/src/libsystem_kernel/emulation'
master = (root / 'bsd/kern/syscalls.master').read_text()
table = (emulation / 'src/xnu_syscall/bsd/bsd_syscall_table.c').read_text()
build = (emulation / 'CMakeLists.txt').read_text()
def require(condition, name):
    if not condition:
        raise SystemExit('FAIL: public paired-ID route binding: ' + name)

for number, name in ((126, 'setreuid'), (127, 'setregid')):
    require(re.search(r'^' + str(number) + r'\s+[^\n]*\bint ' + name + r'\(', master, re.M), name)
    require(re.findall(r'\[' + str(number) + r'\]\s*=\s*(\w+)\s*,', table) == ['sys_' + name], name)
    require(build.count('src/xnu_syscall/bsd/impl/unistd/' + name + '.c') == 1, name)
    entry = (root / ('gen/bsdsyscalls/___' + name + '.S')).read_text()
    require(re.search(r'\.set\s+_' + name + r',\s*___' + name + r'\b', entry), name)
print('CREDENTIAL_PAIRS_ROUTE_RESULT entries=2 source_bound=1 guest_executed=0')
