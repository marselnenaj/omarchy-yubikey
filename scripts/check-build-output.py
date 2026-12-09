#!/usr/bin/env python3
"""Check that Cargo build scripts do not leak inherited environment values.

Build keyring-unlock in a fresh target directory with synthetic canary values
and inspect both verbose Cargo output and persisted build-script stdout without
printing either stream. Also confirm the direct system libfido2 link directive.
"""
import os
from pathlib import Path
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[1]


def main():
    canaries = {
        'OMARCHY_BUILD_CANARY': 'synthetic-build-canary-alpha-0418',
        'OMARCHY_BUILD_MULTILINE': 'synthetic-build-canary-beta-0418\n"quoted"=value',
    }
    with tempfile.TemporaryDirectory(prefix='omarchy-build-output-') as temporary:
        target = Path(temporary)
        result = subprocess.run(
            ['cargo', 'check', '--locked', '-vv', '-p', 'keyring-unlock', '--target-dir', str(target)],
            cwd=ROOT, env=dict(os.environ, **canaries),
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=False,
        )
        if result.returncode:
            raise SystemExit('keyring-unlock build-output check failed; captured output was withheld')
        outputs = (
            list((target / 'debug' / 'build').glob('keyring-unlock-*/output'))
            + list((target / 'debug' / 'build').glob('keyring-unlock/*/run/stdout'))
        )
        if not outputs:
            raise SystemExit('keyring-unlock check produced no build-script output')
        streams = [result.stdout, *(path.read_bytes() for path in outputs)]
        for value in canaries.values():
            marker = value.split('\n', 1)[0].encode()
            if any(marker in output for output in streams):
                raise SystemExit('Synthetic environment canary leaked into Cargo build output')
        if not any(b'cargo:rustc-link-lib=fido2' in path.read_bytes() for path in outputs):
            raise SystemExit('The system libfido2 link directive was not emitted')
    print('Build-output regression check passed (verbose log and persisted stdout)')


if __name__ == '__main__':
    main()
