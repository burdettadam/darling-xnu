#!/usr/bin/env python3
"""Compile selected production fork accessors and parent sequence with the loader ABI."""
from pathlib import Path
import argparse
import subprocess
import tempfile

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--root', required=True, type=Path)
    parser.add_argument('--baseline-header', type=Path)
    parser.add_argument('--selected', action='store_true')
    parser.add_argument('--cc', default='cc')
    args = parser.parse_args()
    checkout = Path(__file__).resolve().parents[3]
    wrapper = (checkout / 'darling/src/libsystem_kernel/emulation/src/linux_premigration/elfcalls_wrapper.c').read_text()
    fork = (checkout / 'darling/src/libsystem_kernel/emulation/src/xnu_syscall/bsd/impl/process/fork.c').read_text()
    cmake = (checkout / 'darling/src/libsystem_kernel/emulation/CMakeLists.txt').read_text()
    if ('#if defined(DARLING_TEST_SELECTED_FORK_CHANNELS) && !defined(DARLING_TEST_SELECTED_FORK_BINDING_READY)' not in fork or
            'if(DARLING_TEST_SELECTED_FORK_CHANNELS AND NOT DARLING_SELECTED_FORK_BINDING_READY)' not in cmake):
        raise ValueError('selected route lacks build admission guard')
    start = wrapper.index('const struct elf_calls* native_fork_operations(void)')
    accessor = wrapper[start:wrapper.index('\n}', start) + 2]
    selected_accessor = ''
    selected_endpoint = ''
    if args.selected:
        start = wrapper.index('int native_fork_resource_operations(void)')
        selected_accessor = wrapper[start:wrapper.index('\n}', start) + 2]
        start = fork.index('static int selected_child_endpoint(const char* name)')
        selected_endpoint = fork[start:fork.index('\n}', start) + 2]
    start = fork.rindex('#ifdef DARLING_TEST_FORK_BIRTH')
    end = fork.index('#endif', start) + len('#endif')
    parent = fork[start:end]
    start = fork.rindex('#if ', 0, fork.index('uint32_t route = UINT32_MAX'))
    lines = fork[start:].splitlines(keepends=True)
    depth = 0
    end_line = 0
    for index, line in enumerate(lines):
        directive = line.lstrip()
        if directive.startswith(('#if ', '#ifdef ', '#ifndef ')):
            depth += 1
        elif directive.startswith('#endif'):
            depth -= 1
            if depth == 0:
                end_line = index + 1
                break
    if not end_line:
        raise ValueError('unbalanced route guard')
    route = ''.join(lines[:end_line])
    with tempfile.TemporaryDirectory(prefix='darling-fork-birth-') as temporary:
        work = Path(temporary)
        (work / 'accessor.inc').write_text(accessor + '\n')
        (work / 'selected-accessor.inc').write_text(selected_accessor + '\n')
        (work / 'selected-endpoint.inc').write_text(selected_endpoint + '\n')
        (work / 'parent.inc').write_text(parent + '\n')
        (work / 'route.inc').write_text(route + '\n')
        command = [args.cc, '-std=gnu11', '-Wall', '-Wextra', '-Werror',
                   '-DDARLING_TEST_FORK_BIRTH=1',
                   '-I' + str(args.root.resolve() / 'src/startup/mldr/elfcalls'),
                   '-DACCESSOR_INC="' + str(work / 'accessor.inc') + '"',
                   '-DPARENT_INC="' + str(work / 'parent.inc') + '"',
                   '-DROUTE_INC="' + str(work / 'route.inc') + '"',
                   str(Path(__file__).with_name('host.c')), '-o', str(work / 'test')]
        subprocess.run(command, check=True, timeout=30)
        if subprocess.run([str(work / 'test')], timeout=15).returncode:
            return 1
        old = (args.baseline_header.read_text() if args.baseline_header else
               subprocess.run(['git', 'show', '9003ad5e:src/startup/mldr/elfcalls/elfcalls.h'],
                              cwd=args.root, check=True, text=True, capture_output=True).stdout)
        (work / 'elfcalls.h').write_text(old)
        default = [args.cc, '-std=gnu11', '-Wall', '-Wextra', '-Werror', '-I' + str(work),
                   '-DACCESSOR_INC="' + str(work / 'accessor.inc') + '"',
                   '-DPARENT_INC="' + str(work / 'parent.inc') + '"',
                   str(Path(__file__).with_name('default-host.c')), '-o', str(work / 'default-test')]
        subprocess.run(default, check=True, timeout=30)
        result = subprocess.run([str(work / 'default-test')], timeout=15).returncode
        if result or not args.selected:
            return result
        selected = [args.cc, '-std=gnu11', '-Wall', '-Wextra', '-Werror',
                    '-I' + str(args.root.resolve() / 'src/startup/mldr/elfcalls'),
                    '-DACCESSOR_INC="' + str(work / 'selected-accessor.inc') + '"',
                    '-DENDPOINT_INC="' + str(work / 'selected-endpoint.inc') + '"',
                    str(Path(__file__).with_name('selected-host.c')), '-o', str(work / 'selected-test')]
        subprocess.run(selected, check=True, timeout=30)
        return subprocess.run([str(work / 'selected-test')], timeout=15).returncode

if __name__ == '__main__':
    raise SystemExit(main())
