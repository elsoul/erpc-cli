#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
# SPDX-License-Identifier: Apache-2.0
#
# Regression check for .github/actions/windows-unzip, which gives the pinned
# taiki-e/install-action an `unzip` on a Windows runner image that has none.
# It checks:
#
#   - with no unzip but 7z on PATH, provide-unzip.sh adds one directory to
#     GITHUB_PATH, and the `unzip -q <archive>` there runs
#     `7z x -tzip -y -bso0 -bsp0 -- <archive>` in the current directory;
#   - that `unzip` refuses every other form without running 7z;
#   - with unzip on PATH it adds nothing, and with neither it fails;
#   - every job that installs cargo-zigbuild with install-action on a
#     Windows runner (ci.yml's worker agents, release-preflight.yml,
#     build-setup.yml and the release.yml dist generates from it) runs the
#     action, on Windows, before that install.
#
# 7z is a stand-in that records its arguments: this runs on any OS.
set -uo pipefail

export LC_ALL=C

repo_root="$(git rev-parse --show-toplevel)"
cd "$repo_root" || exit 2
command -v python3 >/dev/null || { echo "python3 is not on PATH" >&2; exit 2; }

action=.github/actions/windows-unzip
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
fail=0
bad() { echo "FAIL: $*" >&2; fail=1; }

# A PATH with only what the scripts use: no system unzip on it.
base="$work/base"
mkdir -p "$base"
for tool in bash mkdir cp chmod; do
  ln -s "$(command -v "$tool")" "$base/$tool"
done
seven="$work/seven"
mkdir -p "$seven"
cat >"$seven/7z" <<EOF
#!/usr/bin/env bash
printf '%s\n' "\$PWD" "\$*" >"$work/7z-call"
EOF
chmod +x "$seven/7z"
system_unzip="$work/system-unzip"
mkdir -p "$system_unzip"
printf '#!/usr/bin/env bash\nexit 0\n' >"$system_unzip/unzip"
chmod +x "$system_unzip/unzip"

provide() { # provide <case> <PATH>
  local dir="$work/$1"
  mkdir -p "$dir/temp"
  : >"$dir/github_path"
  PATH="$2" RUNNER_TEMP="$dir/temp" GITHUB_PATH="$dir/github_path" \
    "$base/bash" "$action/provide-unzip.sh" >"$dir/out" 2>&1
}

# No unzip, 7z on PATH: one directory added, its unzip runs 7z.
if ! provide missing "$base:$seven"; then
  bad "provide-unzip.sh failed with 7z on PATH: $(cat "$work/missing/out")"
fi
want="$work/missing/temp/windows-unzip/bin"
if [ "$(cat "$work/missing/github_path")" != "$want" ]; then
  bad "GITHUB_PATH is '$(cat "$work/missing/github_path")', not '$want'"
fi
extract="$work/extract"
mkdir -p "$extract"
rm -f "$work/7z-call"
if ! (cd "$extract" && PATH="$want:$base:$seven" unzip -q tmp); then
  bad "the provided unzip failed on 'unzip -q tmp'"
fi
if [ "$(cat "$work/7z-call" 2>/dev/null)" != "$(printf '%s\n%s' "$extract" "x -tzip -y -bso0 -bsp0 -- tmp")" ]; then
  bad "7z was run as '$(cat "$work/7z-call" 2>/dev/null)', not 'x -tzip -y -bso0 -bsp0 -- tmp' in $extract"
fi

# Any other form is refused, and 7z does not run.
for args in "tmp" "-q" "-q a b" "-o tmp" "-q -d tmp"; do
  rm -f "$work/7z-call"
  # shellcheck disable=SC2086 # the words are the arguments
  (cd "$extract" && PATH="$want:$base:$seven" unzip $args) 2>/dev/null
  rc=$?
  [ "$rc" -eq 2 ] || bad "'unzip $args' exited $rc, not 2"
  [ ! -e "$work/7z-call" ] || bad "'unzip $args' ran 7z"
done

# unzip already on PATH: nothing added.
if ! provide present "$base:$system_unzip:$seven"; then
  bad "provide-unzip.sh failed with unzip on PATH"
fi
[ ! -s "$work/present/github_path" ] || bad "GITHUB_PATH changed although unzip is on PATH"

# Neither unzip, 7z nor Python 3: it fails and adds nothing.
if provide neither "$base"; then
  bad "provide-unzip.sh passed with neither unzip, 7z nor Python 3 on PATH"
fi
[ ! -s "$work/neither/github_path" ] || bad "GITHUB_PATH changed with neither unzip, 7z nor Python 3 on PATH"

# No unzip and no 7z, but Python 3 (`python`) on PATH: extracts a real .zip and
# refuses unsupported argument forms without extracting.
pybin="$work/pybin"
mkdir -p "$pybin"
ln -s "$(command -v python3)" "$pybin/python"
if ! provide pyfallback "$base:$pybin"; then
  bad "provide-unzip.sh failed with Python 3 on PATH: $(cat "$work/pyfallback/out")"
fi
pywant="$work/pyfallback/temp/windows-unzip/bin"
if [ "$(cat "$work/pyfallback/github_path")" != "$pywant" ]; then
  bad "GITHUB_PATH for Python 3 fallback is '$(cat "$work/pyfallback/github_path")', not '$pywant'"
fi
pyextract="$work/pyextract"
mkdir -p "$pyextract/src"
printf 'hello-zip\n' >"$pyextract/src/payload.txt"
python3 -c '
import sys, zipfile
with zipfile.ZipFile(sys.argv[1], "w") as zf:
    zf.write(sys.argv[2], "payload.txt")
' "$pyextract/sample.zip" "$pyextract/src/payload.txt"
mkdir -p "$pyextract/out"
if ! (cd "$pyextract/out" && PATH="$pywant:$base:$pybin" unzip -q "$pyextract/sample.zip"); then
  bad "Python 3 fallback unzip failed on a valid .zip archive"
fi
if [ "$(cat "$pyextract/out/payload.txt" 2>/dev/null)" != "hello-zip" ]; then
  bad "Python 3 fallback unzip did not extract payload.txt"
fi
for args in "$pyextract/sample.zip" "-q" "-o $pyextract/sample.zip"; do
  mkdir -p "$pyextract/bad"
  # shellcheck disable=SC2086
  (cd "$pyextract/bad" && PATH="$pywant:$base:$pybin" unzip $args) 2>/dev/null
  rc=$?
  [ "$rc" -eq 2 ] || bad "Python 3 fallback 'unzip $args' exited $rc, not 2"
  [ ! -e "$pyextract/bad/payload.txt" ] || bad "Python 3 fallback 'unzip $args' extracted unexpectedly"
  rm -rf "$pyextract/bad"
done

# Non-Python-3 stub (e.g. Microsoft Store stub or Python 2) is rejected.
badpy="$work/badpy"
mkdir -p "$badpy"
printf '#!/usr/bin/env bash\nexit 9009\n' >"$badpy/python"
chmod +x "$badpy/python"
if provide stubpy "$base:$badpy"; then
  bad "provide-unzip.sh accepted a broken python stub"
fi
[ ! -s "$work/stubpy/github_path" ] || bad "GITHUB_PATH changed for a broken python stub"

# The wiring, on the real files and on weakened copies.
python3 - "$repo_root" <<'PY' || fail=1
import re
import sys
from pathlib import Path

root = Path(sys.argv[1])


def steps(text, indent):
    """The steps at this indent, each as its text."""
    marker = re.compile(r"^" + " " * indent + r"- ", re.M)
    starts = [m.start() for m in marker.finditer(text)]
    return [text[a:b] for a, b in zip(starts, starts[1:] + [len(text)])]


def job(text, name):
    m = re.search(r"^  " + name + r":\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)", text, re.M | re.S)
    return m[1] if m else ""


def wired(text, indent):
    """The action runs on Windows before the first install-action call."""
    seen = False
    for step in steps(text, indent):
        if re.search(r"""uses: "?\./\.github/actions/windows-unzip"?\s*$""", step, re.M):
            seen = re.search(r"""if: "?runner\.os == 'Windows'"?\s*$""", step, re.M) is not None
        elif "taiki-e/install-action@" in step:
            return seen
    return False


def no_install_action(text):
    return "taiki-e/install-action@" not in text


cases = [
    ("ci.yml worker-agents", lambda: job((root / ".github/workflows/ci.yml").read_text(), "worker-agents"), 6),
    ("release-preflight.yml archive", lambda: job((root / ".github/workflows/release-preflight.yml").read_text(), "archive"), 6),
]
failed = False
for label, path in [("build-setup.yml", ".github/build-setup.yml"), ("release.yml", ".github/workflows/release.yml")]:
    if not no_install_action((root / path).read_text()):
        print(f"FAIL: {label}: uses install-action without being listed in cases", file=sys.stderr)
        failed = True
for name, read, indent in cases:
    text = read()
    if not wired(text, indent):
        print(f"FAIL: {name}: windows-unzip does not run on Windows before the cargo-zigbuild install", file=sys.stderr)
        failed = True
        continue
    removed = re.sub(r"""\./\.github/actions/windows-unzip""", "./.github/actions/other", text)
    unconditional = re.sub(r"""runner\.os == 'Windows'""", "runner.os == 'Linux'", text)
    parts = steps(text, indent)
    head = text[: text.index(parts[0])]
    ours = [p for p in parts if "./.github/actions/windows-unzip" in p]
    moved = head + "".join([p for p in parts if p not in ours] + ours)
    for label, weak in [("removed", removed), ("not on Windows", unconditional), ("after the install", moved)]:
        if wired(weak, indent):
            print(f"FAIL: {name}: the check accepted a copy with the step {label}", file=sys.stderr)
            failed = True
sys.exit(1 if failed else 0)
PY

if [ "$fail" -ne 0 ]; then
  exit 1
fi
echo "windows-unzip: provides a 7z unzip only where unzip is missing, refuses 5 other forms, and runs before every Windows install-action call"
