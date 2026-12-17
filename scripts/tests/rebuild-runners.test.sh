#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
# SPDX-License-Identifier: Apache-2.0
#
# Asserts that rebuild-compare in release-publish.yml rebuilds each Linux
# target on the runner and in the container image `dist plan` builds it on
# and in, with the same system packages and without a cross linker.
#
# The rebuild compares binary hashes, so it only means something when both
# builds ran in one environment. It first ran on ubuntu-latest with
# cargo-zigbuild while dist built natively on ubuntu-22.04 (x86_64) and
# ubuntu-22.04-arm (aarch64) with musl-gcc; aws-lc-sys is C, so the hashes
# could not have matched and the first tag would have failed at the
# comparison. Later both ran on the same runner label, but GitHub rolls a new
# runner image out over days, and two jobs of one release got images whose
# gcc-11 packages differed; gcc writes its package version into what it
# compiles, so the binaries differed. Both now build in one container image
# pinned by digest. The runners and the image are chosen in
# dist-workspace.toml and read back through dist, hence a test that asks
# dist rather than a comment.
#
# Needs `dist` (cargo-dist) and `jq`; CI runs it in the dist-plan job. It is
# not in the gates-bash32 job because that runner has no cargo-dist, and the
# script uses nothing beyond bash 3.2 that the other tests do not.
set -uo pipefail

export LC_ALL=C

repo_root="$(git rev-parse --show-toplevel)"
custom="$repo_root/.github/workflows/release-publish.yml"
[ -f "$custom" ] || { echo "missing $custom" >&2; exit 2; }
command -v dist >/dev/null || { echo "dist (cargo-dist) is not on PATH" >&2; exit 2; }
command -v jq >/dev/null || { echo "jq is not on PATH" >&2; exit 2; }

pass=0
fail=0
ok()  { pass=$((pass + 1)); printf 'ok   %s\n' "$1"; }
bad() { fail=$((fail + 1)); printf 'FAIL %s\n   %s\n' "$1" "${2:-}"; }

plan=$(cd "$repo_root" && dist plan --output-format=json 2>/dev/null) || {
  echo "dist plan failed" >&2; exit 2;
}

job=$(awk '
  /^  rebuild-compare:/ { inside = 1; next }
  inside && /^  [a-z]/ { exit }
  inside && /^[[:space:]]*#/ { next }
  inside { print }
' "$custom")
[ -n "$job" ] || { echo "could not find the rebuild-compare job in $custom" >&2; exit 2; }

# "target runner" pairs from the include: matrix.
pairs=$(printf '%s\n' "$job" | awk '
  /- target:/ { t = $NF }
  /runner:/ && t != "" { print t, $NF; t = "" }
')

if [ -z "$pairs" ]; then
  bad "rebuild-compare lists its targets with runners" \
      "no '- target:' / 'runner:' pairs in the job's matrix"
fi

# 1. Every Linux target dist builds is rebuilt, on the same runner.
dist_linux=$(printf '%s' "$plan" | jq -r '
  .ci.github.artifacts_matrix.include[]
  | select(.targets[0] | test("linux"))
  | "\(.targets[0]) \(.runner)"' | sort)
mine=$(printf '%s\n' "$pairs" | sed '/^$/d' | sort)
if [ -n "$dist_linux" ] && [ "$dist_linux" = "$mine" ]; then
  ok "each Linux target is rebuilt on the runner dist builds it on"
else
  bad "each Linux target is rebuilt on the runner dist builds it on" \
      "dist plan: $(printf '%s' "$dist_linux" | tr '\n' ';') rebuild-compare: $(printf '%s' "$mine" | tr '\n' ';')"
fi

# 1b. dist builds every Linux target in one container image pinned by
#     digest, and the rebuild runs in that image. The untagged preflight
#     builds its Linux legs there too, so the image is exercised before a
#     tag. On the bare runner the compiler is whatever the runner image
#     carries, and two jobs of one release can get different images.
plan_images=$(printf '%s' "$plan" | jq -r '
  [.ci.github.artifacts_matrix.include[]
   | select(.targets[0] | test("linux"))
   | (.container.image // "none")] | unique | join(" ")')
job_image=$(printf '%s\n' "$job" | sed -n 's/^    container:[[:space:]]*//p')
preflight_job=$(awk '
  /^  archive:/ { inside = 1; next }
  inside && /^  [a-z]/ { exit }
  inside && !/^[[:space:]]*#/ { print }
' "$repo_root/.github/workflows/release-preflight.yml")
if printf '%s\n' "$plan_images" | grep -Eqx '[^[:space:]@]+@sha256:[0-9a-f]{64}' \
   && [ "$job_image" = "$plan_images" ] \
   && printf '%s\n' "$preflight_job" | grep -Fqx "    container: \${{ startsWith(matrix.runner, 'ubuntu-') && '$plan_images' || '' }}"; then
  ok "dist, the rebuild and the preflight build the Linux targets in one image pinned by digest"
else
  bad "dist, the rebuild and the preflight build the Linux targets in one image pinned by digest" \
      "dist plan: ${plan_images:-none}; rebuild-compare: ${job_image:-none}; the preflight's Linux legs must use the plan's image"
fi

# 1c. The rebuild's steps are bash, and the checks below run them in bash. In
#     a container GitHub gives a step without `shell:` to `sh -e`, which is
#     dash in that image and stops at `set -o pipefail`. No pull request runs
#     this job, so the first to see it would be a tag.
job_shell=$(printf '%s\n' "$job" | awk '
  /^    defaults:$/ { d = 1; next }
  d && /^      run:$/ { r = 1; next }
  d && r && /^        shell:/ { print $2; exit }
  /^    [a-z]/ { d = 0; r = 0 }
')
step_shells=$(printf '%s\n' "$job" | sed -n 's/^        shell:[[:space:]]*//p' | sort -u | tr '\n' ' ')
if [ "$job_shell" = bash ] && [ "$step_shells" = "bash " ]; then
  ok "the rebuild runs its steps in bash, in the container too"
else
  bad "the rebuild runs its steps in bash, in the container too" \
      "the job's defaults.run.shell: ${job_shell:-none}; every shell named: ${step_shells:-none}"
fi

# 2. The job uses the matrix runner rather than a fixed runner.
if printf '%s\n' "$job" | grep -qE '^    runs-on:[[:space:]]*\$\{\{[[:space:]]*matrix\.runner[[:space:]]*\}\}'; then
  ok "rebuild-compare runs on matrix.runner"
else
  bad "rebuild-compare runs on matrix.runner" \
      "runs-on is not \${{ matrix.runner }}, so the pairs above are not what runs"
fi

# 3. The packages dist installs are installed for the rebuild too.
missing=""
for pkg in $(printf '%s' "$plan" | jq -r '
  .ci.github.artifacts_matrix.include[]
  | select(.targets[0] | test("linux"))
  | .packages_install // empty' \
  | grep -oE 'apt-get install( -[a-z]+)* .*' | sed -E 's/^apt-get install( -[a-z]+)* //' | tr ' ' '\n' | sed '/^-/d;/^$/d' | sort -u); do
  printf '%s\n' "$job" | grep -qE "apt-get install.*[[:space:]]$pkg([[:space:]]|\$)" || missing="$missing $pkg"
done
if [ -z "$missing" ]; then
  ok "the rebuild installs the packages dist installs"
else
  bad "the rebuild installs the packages dist installs" "not installed by rebuild-compare:$missing"
fi

# 4. No cross linker for erpc itself: dist builds it natively. The worker
#    agents erpc embeds are cross-built with cargo-zigbuild on purpose, the
#    same way on every runner (scripts/build-worker-agents.sh, run by
#    release.yml's build setup and by this job), so that script and the tool
#    install are the only lines where the word may appear.
agent_free=$(printf '%s\n' "$job" \
  | grep -vxE '[[:space:]]*run: scripts/build-worker-agents\.sh' \
  | grep -vxE '[[:space:]]*tool: cargo-dist@0\.32\.0,cargo-zigbuild@0\.24\.0')
if printf '%s\n' "$agent_free" | grep -q zigbuild; then
  bad "the rebuild does not use cargo-zigbuild for erpc" "zig links differently from the native musl-gcc build"
else
  ok "the rebuild does not use cargo-zigbuild for erpc"
fi

# 4b. cargo-auditable decides the format of the audit data it embeds, so
#     the rebuild must install it as release.yml does, with the plan's own
#     command. The step's own script is run here against stub plans: it
#     must run the plan's command, stop when the plan has none, stop when
#     the command fails, and stop at a failing line of the command; and the
#     step must contain `bash -e -c "$cmd"`. No other line of the job that
#     does not start with `#` may contain the text cargo-auditable (or
#     `cargo install … auditable`); lines that start with `#` are not read
#     here, and inside a `run:` block they can still be script text. This is
#     a text check, a guard rather than a proof: an install hidden in a
#     script, an expression or such a line is not seen here, and if it
#     changed the rebuilt binary, the comparison on the tag would fail.
step=$(printf '%s\n' "$job" | awk '
  /^      - name: install cargo-auditable as the release build does$/ { inside = 1; next }
  inside && /^      - / { exit }
  inside && /^        run: \|/ { run = 1; next }
  inside && run { sub(/^          /, ""); print }
')
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
stub_plan() { # $1 target, $2 command or empty
  if [ -n "$2" ]; then
    jq -n --arg t "$1" --arg c "$2" '{ci:{github:{artifacts_matrix:{include:[{targets:[$t],install_cargo_auditable:{run:$c}}]}}}}'
  else
    jq -n --arg t "$1" '{ci:{github:{artifacts_matrix:{include:[{targets:[$t]}]}}}}'
  fi
}
ran_ok=no; refused_ok=no; failed_ok=no; stops_ok=no
if [ -n "$step" ]; then
  PLAN=$(stub_plan aarch64-unknown-linux-musl "touch $tmp/ran") TARGET=aarch64-unknown-linux-musl \
    bash -c "$step" >/dev/null 2>&1 && [ -f "$tmp/ran" ] && ran_ok=yes
  PLAN=$(stub_plan aarch64-unknown-linux-musl "") TARGET=aarch64-unknown-linux-musl \
    bash -c "$step" >/dev/null 2>&1 || refused_ok=yes
  PLAN=$(stub_plan aarch64-unknown-linux-musl "false") TARGET=aarch64-unknown-linux-musl \
    bash -c "$step" >/dev/null 2>&1 || failed_ok=yes
  PLAN=$(stub_plan aarch64-unknown-linux-musl "false; touch $tmp/after") TARGET=aarch64-unknown-linux-musl \
    bash -c "$step" >/dev/null 2>&1
  [ -f "$tmp/after" ] || stops_ok=yes
fi
# Any other line of the job not starting with `#` and containing the text
# cargo-auditable (or `cargo install … auditable`) fails the check; only the
# step's own name and its stop line may contain it. Lines are matched whole against that fixed
# list, never against patterns the file supplies.
# shellcheck disable=SC2016   # the allowed lines are literal workflow text
other=$(printf '%s\n' "$job" | grep -E 'cargo-auditable|cargo install[^|]*auditable' \
  | grep -vxF -e '      - name: install cargo-auditable as the release build does' \
      -e '          [ -n "$cmd" ] || { echo "the plan gives no cargo-auditable install for $TARGET"; exit 1; }' \
  || true)
# The step contains the line that runs the plan's command under bash -e, so
# that it stops at a failing line, as release.yml's step does.
same_shell=no
# shellcheck disable=SC2016   # a literal line of the step's script
printf '%s\n' "$step" | grep -qxF 'bash -e -c "$cmd"' && same_shell=yes
if [ "$ran_ok" = yes ] && [ "$refused_ok" = yes ] && [ "$failed_ok" = yes ] && [ "$stops_ok" = yes ] && [ "$same_shell" = yes ] && [ -z "$other" ] \
   && grep -q 'matrix.install_cargo_auditable.run' "$repo_root/.github/workflows/release.yml"; then
  ok "the rebuild runs the plan's cargo-auditable install, and no other uncommented job line names cargo-auditable"
else
  bad "the rebuild runs the plan's cargo-auditable install, and no other uncommented job line names cargo-auditable" \
      "runs the plan's command: $ran_ok; stops with none: $refused_ok; stops when it fails: $failed_ok; stops at a failing line: $stops_ok; contains bash -e -c: $same_shell; other installs: ${other:-none}"
fi

# 5. The rebuild embeds the worker agents as the release build does, or the
#    binaries cannot match: release.yml runs the same script before each build.
generated="$repo_root/.github/workflows/release.yml"
if printf '%s\n' "$job" | grep -q 'run: scripts/build-worker-agents\.sh' \
   && grep -q 'scripts/build-worker-agents\.sh' "$generated"; then
  ok "the rebuild builds the worker agents as release.yml does"
else
  bad "the rebuild builds the worker agents as release.yml does" \
      "scripts/build-worker-agents.sh must run in rebuild-compare and in the generated release.yml"
fi

# The worker-agent preflight must exercise every runner in the release plan.
# Both macOS targets build on the elsoul self-hosted Mac (dist's runner
# `macmini`); CI's worker-agents job reaches that machine through its
# macos-15 leg, routed to the Mac's labels, with macos-15 as the fallback for
# a fork's pull request. So `macmini` in the plan stands for that leg here.
release_runners=$(printf '%s' "$plan" | jq -r '.ci.github.artifacts_matrix.include[].runner' | sed 's/^macmini$/macos-15/' | sort -u)
ci_runners=$(sed -n 's/.*runner: \[\(.*\)\].*/\1/p' "$repo_root/.github/workflows/ci.yml" | tr ',' '\n' | sed 's/^[[:space:]]*//;s/[[:space:]]*$//' | sort -u)
if [ -n "$release_runners" ] && [ "$release_runners" = "$ci_runners" ]; then
  ok "worker-agent CI covers the exact release runner set"
else
  bad "worker-agent CI covers the exact release runner set" "CI and cargo-dist runner sets differ"
fi
worker_agents=$(awk '
  /^  worker-agents:/ { inside = 1; next }
  inside && /^  [a-z]/ { exit }
  inside && !/^[[:space:]]*#/ { print }
' "$repo_root/.github/workflows/ci.yml")
# shellcheck disable=SC2016   # literal workflow text
if printf '%s\n' "$worker_agents" | grep -Fxq "        matrix.runner == 'macos-15'" \
   && printf '%s\n' "$worker_agents" | grep -Fxq "        && fromJSON('[\"self-hosted\",\"macOS\",\"ARM64\"]')" \
   && printf '%s\n' "$worker_agents" | grep -Fxq '        || matrix.runner'; then
  ok "worker-agent CI routes its macos-15 leg to the self-hosted Mac"
else
  bad "worker-agent CI routes its macos-15 leg to the self-hosted Mac" "the release builds there; CI must too"
fi
apple_runner=$(printf '%s' "$plan" | jq -r '.ci.github.artifacts_matrix.include[] | select(.targets[] == "aarch64-apple-darwin") | .runner')
if [ "$apple_runner" = macmini ]; then
  ok "Apple Silicon releases build on the self-hosted Mac"
else
  bad "Apple Silicon releases build on the self-hosted Mac" "$apple_runner"
fi
# The Intel macOS binary is cross-compiled on the same Apple Silicon machine:
# the macos-15-intel image was the slowest release build (15 to 43 minutes).
intel_runner=$(printf '%s' "$plan" | jq -r '.ci.github.artifacts_matrix.include[] | select(.targets[] == "x86_64-apple-darwin") | .runner')
if [ "$intel_runner" = macmini ]; then
  ok "Intel macOS releases are cross-compiled on the self-hosted Mac"
else
  bad "Intel macOS releases are cross-compiled on the self-hosted Mac" "$intel_runner"
fi
# On that machine the release build must not read what CI writes there
# (.github/build-setup.yml): no sccache, its own CARGO_HOME, no tool cache.
setup="$repo_root/.github/build-setup.yml"
if grep -Fxq '      echo "RUSTC_WRAPPER="' "$setup" \
   && grep -Fxq '      echo "CARGO_HOME=$cargo_home"' "$setup" \
   && [ "$(grep -c '^    use-tool-cache: false$' "$setup")" = 1 ] \
   && grep -q '^- name: Isolate the build' "$setup" \
   && grep -Fq 'Isolate the build from the machine' "$repo_root/.github/workflows/release.yml"; then
  ok "the release build on the self-hosted Mac uses no sccache and none of the machine's caches"
else
  bad "the release build on the self-hosted Mac uses no sccache and none of the machine's caches" \
      ".github/build-setup.yml must isolate the build, and release.yml must be regenerated from it"
fi

smoke_targets=$(awk '
  /^  smoke-archives:/ { inside = 1; next }
  inside && /^  [a-z]/ { exit }
  inside && /- target:/ { print $NF }
' "$custom" | sort)
dist_targets=$(printf '%s\n' "$plan" | jq -r '.ci.github.artifacts_matrix.include[].targets[]' | sort)
if [ -n "$dist_targets" ] && [ "$smoke_targets" = "$dist_targets" ]; then
  ok "the release smoke test covers every archive in the dist plan"
else
  bad "the release smoke test covers every archive in the dist plan" "smoke and dist target sets differ"
fi

preflight="$repo_root/.github/workflows/release-preflight.yml"
preflight_targets=$(awk '/- target:/ { print $NF }' "$preflight" | sort)
if [ -n "$dist_targets" ] && [ "$preflight_targets" = "$dist_targets" ]; then
  ok "the untagged preflight builds and smokes every target in the dist plan"
else
  bad "the untagged preflight builds and smokes every target in the dist plan" "preflight and dist target sets differ"
fi

printf '\n%s passed, %s failed\n' "$pass" "$fail"
[ "$fail" -eq 0 ]
