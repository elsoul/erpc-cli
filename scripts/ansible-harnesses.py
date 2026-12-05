# SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
# SPDX-License-Identifier: Apache-2.0
"""Run the play harnesses that cargo does not call, under the pinned Ansible.

The `ansible` job in .github/workflows/ci.yml runs this after
`cargo test --workspace`, with the venv built from
crates/erpc-ops/node/requirements.txt first on PATH. cargo already runs
every harness a .rs file names, by path or through a crate's `fixtures!`
list or name list; with the venv first on PATH their `python3` is the
venv's. HARNESSES is the rest: the tests/*.py under crates/erpc-ops and
crates/erpc-chain-* that use Ansible and that no .rs file calls. Add a new
one here, or call it from a .rs test.

Each runs with ERPC_TEST_ANSIBLE_PYTHON from the repository root.
arc's validator_play.py reads the compiled capture that cargo's
`actual_compiled_profile_bundle_and_external_entrypoints_are_executed_inertly`
test writes to ERPC_TEST_ARC_CAPTURE, so that variable must name the file
the cargo run wrote. It fails when any harness fails.

    python3 scripts/ansible-harnesses.py [--list]
"""

import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]

# Harness -> whether it reads the arc capture on stdin.
HARNESSES = {
    "crates/erpc-ops/tests/ansible_isolation.py": False,
    "crates/erpc-chain-arc/tests/validator_play.py": True,
    "crates/erpc-chain-avax/tests/publication.py": False,
    "crates/erpc-chain-avax/tests/render.py": False,
    "crates/erpc-chain-bsc/tests/publication_test.py": False,
    "crates/erpc-chain-hyperliquid/tests/validator_volume_publication.py": False,
    "crates/erpc-chain-kaia/tests/publication_test.py": False,
    "crates/erpc-chain-monad/tests/data_publication.py": False,
    "crates/erpc-chain-near/tests/publication.py": False,
    "crates/erpc-chain-solana-native/tests/migration_play.py": False,
}


def main():
    if "--list" in sys.argv[1:]:
        print("\n".join(HARNESSES))
        return
    python = os.environ.get("ERPC_TEST_ANSIBLE_PYTHON")
    if not python:
        sys.exit("ERPC_TEST_ANSIBLE_PYTHON is not set: point it at the pinned venv's python")
    capture = os.environ.get("ERPC_TEST_ARC_CAPTURE")
    failed = []
    for name, reads_capture in HARNESSES.items():
        if not (ROOT / name).is_file():
            sys.exit(f"{name} is listed but missing: update HARNESSES")
        print(f"::group::{name}", flush=True)
        if reads_capture:
            if not capture or not Path(capture).is_file():
                print("ERPC_TEST_ARC_CAPTURE does not name the capture cargo test wrote", flush=True)
                code = 1
            else:
                with open(capture, "rb") as stdin:
                    code = subprocess.run([python, name], cwd=ROOT, stdin=stdin).returncode
        else:
            code = subprocess.run([python, name], cwd=ROOT, stdin=subprocess.DEVNULL).returncode
        print("::endgroup::", flush=True)
        print(f"{'ok  ' if code == 0 else 'FAIL'} {name}", flush=True)
        if code != 0:
            failed.append(name)
    if failed:
        sys.exit("failed: " + ", ".join(failed))
    print(f"{len(HARNESSES)} harnesses passed")


if __name__ == "__main__":
    main()
