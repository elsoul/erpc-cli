#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
# SPDX-License-Identifier: Apache-2.0
#
# Asserts that:
#   - release-rebuild.yml rebuilds each Linux target in parallel on the runner
#     and in the digest-pinned container image `dist plan` builds it on and in,
#     with the same system packages, the plan's cargo-auditable install, no
#     cross linker for erpc, and the verified prebuilt worker agents;
#   - release-agents.yml prebuilds and independently rebuilds both Linux worker
#     agents in that same digest-pinned container image before the platform
#     builds start, and .github/build-setup.yml consumes `verified-worker-agents`;
#   - release-publish.yml's rebuild-compare compares the published archive
#     against `rebuilt-linux-*`, and `sign` depends on `rebuild-compare`;
#   - macOS releases build on `macmini` and Windows releases build on
#     `elsoul-windows`, with self-hosted state isolated under $RUNNER_TEMP.
#
# Needs `dist` (cargo-dist) and `jq`; CI runs it in the dist-plan job.
set -uo pipefail

export LC_ALL=C

repo_root="$(git rev-parse --show-toplevel)"
rebuild_wf="$repo_root/.github/workflows/release-rebuild.yml"
agents_wf="$repo_root/.github/workflows/release-agents.yml"
custom="$repo_root/.github/workflows/release-publish.yml"
generated="$repo_root/.github/workflows/release.yml"
for f in "$rebuild_wf" "$agents_wf" "$custom" "$generated"; do
  [ -f "$f" ] || { echo "missing $f" >&2; exit 2; }
done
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
' "$rebuild_wf")
[ -n "$job" ] || { echo "could not find the rebuild-compare job in $rebuild_wf" >&2; exit 2; }

pairs=$(printf '%s\n' "$job" | awk '
  /- target:/ { t = $NF }
  /runner:/ && t != "" { print t, $NF; t = "" }
')

if [ -z "$pairs" ]; then
  bad "release-rebuild lists its targets with runners" \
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
      "dist plan: $(printf '%s' "$dist_linux" | tr '\n' ';') release-rebuild: $(printf '%s' "$mine" | tr '\n' ';')"
fi

# 1b. dist, release-agents, release-rebuild and release-preflight all build
#     their Linux targets in the one digest-pinned container image.
plan_images=$(printf '%s' "$plan" | jq -r '
  [.ci.github.artifacts_matrix.include[]
   | select(.targets[0] | test("linux"))
   | (.container.image // "none")] | unique | join(" ")')
job_image=$(printf '%s\n' "$job" | sed -n 's/^    container:[[:space:]]*//p')
agents_image=$(awk '
  /^  build:/ { inside = 1; next }
  inside && /^  [a-z]/ { exit }
  inside && !/^[[:space:]]*#/ { print }
' "$agents_wf" | sed -n 's/^    container:[[:space:]]*//p')
preflight_job=$(awk '
  /^  archive:/ { inside = 1; next }
  inside && /^  [a-z]/ { exit }
  inside && !/^[[:space:]]*#/ { print }
' "$repo_root/.github/workflows/release-preflight.yml")
if printf '%s\n' "$plan_images" | grep -Eqx '[^[:space:]@]+@sha256:[0-9a-f]{64}' \
   && [ "$job_image" = "$plan_images" ] \
   && [ "$agents_image" = "$plan_images" ] \
   && printf '%s\n' "$preflight_job" | grep -Fqx "    container: \${{ startsWith(matrix.runner, 'ubuntu-') && '$plan_images' || '' }}"; then
  ok "dist, release-agents, release-rebuild and the preflight build Linux targets in one image pinned by digest"
else
  bad "dist, release-agents, release-rebuild and the preflight build Linux targets in one image pinned by digest" \
      "dist plan: ${plan_images:-none}; release-rebuild: ${job_image:-none}; release-agents: ${agents_image:-none}"
fi

# 1c. The rebuild's steps are bash, in the container too.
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
  ok "release-rebuild runs on matrix.runner"
else
  bad "release-rebuild runs on matrix.runner" \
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
  bad "the rebuild installs the packages dist installs" "not installed by release-rebuild:$missing"
fi

# 4. No cross linker for erpc itself.
if printf '%s\n' "$job" | grep -q zigbuild; then
  bad "the rebuild does not use cargo-zigbuild for erpc" "zig links differently from the native musl-gcc build"
else
  ok "the rebuild does not use cargo-zigbuild for erpc"
fi

# 4b. cargo-auditable install matches the plan's exact command.
step=$(printf '%s\n' "$job" | awk '
  /^      - name: install cargo-auditable as the release build does$/ { inside = 1; next }
  inside && /^      - / { exit }
  inside && /^        run: \|/ { run = 1; next }
  inside && run { sub(/^          /, ""); print }
')
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
stub_plan() {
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
# shellcheck disable=SC2016
other=$(printf '%s\n' "$job" | grep -E 'cargo-auditable|cargo install[^|]*auditable' \
  | grep -vxF -e '      - name: install cargo-auditable as the release build does' \
      -e '          [ -n "$cmd" ] || { echo "the plan gives no cargo-auditable install for $TARGET"; exit 1; }' \
  || true)
same_shell=no
# shellcheck disable=SC2016
printf '%s\n' "$step" | grep -qxF 'bash -e -c "$cmd"' && same_shell=yes
if [ "$ran_ok" = yes ] && [ "$refused_ok" = yes ] && [ "$failed_ok" = yes ] && [ "$stops_ok" = yes ] && [ "$same_shell" = yes ] && [ -z "$other" ] \
   && grep -q 'matrix.install_cargo_auditable.run' "$generated"; then
  ok "the rebuild runs the plan's cargo-auditable install, and no other uncommented job line names cargo-auditable"
else
  bad "the rebuild runs the plan's cargo-auditable install, and no other uncommented job line names cargo-auditable" \
      "runs the plan's command: $ran_ok; stops with none: $refused_ok; stops when it fails: $failed_ok; stops at a failing line: $stops_ok; contains bash -e -c: $same_shell; other installs: ${other:-none}"
fi

# 5. Both the release build and release-rebuild consume the verified worker
#    agents produced by release-agents.yml, and release-publish.yml gates sign
#    on rebuild-compare.
sign_needs=$(awk '
  /^  sign:/ { inside = 1; next }
  inside && /^  [a-z]/ { exit }
  inside && /^    needs:/ { print; exit }
' "$custom")
if grep -q 'name: verified-worker-agents' "$agents_wf" \
   && printf '%s\n' "$job" | grep -q 'name: verified-worker-agents' \
   && grep -q 'verified-worker-agents' "$generated" \
   && grep -q 'rebuilt-linux-' "$custom" \
   && printf '%s\n' "$sign_needs" | grep -q 'rebuild-compare'; then
  ok "release-agents produces verified-worker-agents for both builds, and sign depends on rebuild-compare"
else
  bad "release-agents produces verified-worker-agents for both builds, and sign depends on rebuild-compare" \
      "missing verified-worker-agents or rebuild-compare -> sign wiring"
fi

# 6. Worker-agent CI covers the exact release runner set (macmini -> macos-15,
#    elsoul-windows -> windows-2022) and routes both self-hosted legs.
release_runners=$(printf '%s' "$plan" | jq -r '.ci.github.artifacts_matrix.include[].runner' \
  | sed -e 's/^macmini$/macos-15/' -e 's/^elsoul-windows$/windows-2022/' | sort -u)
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
# shellcheck disable=SC2016
if printf '%s\n' "$worker_agents" | grep -Fxq "        matrix.runner == 'macos-15'" \
   && printf '%s\n' "$worker_agents" | grep -Fxq "        && fromJSON('[\"self-hosted\",\"macOS\",\"ARM64\"]')" \
   && printf '%s\n' "$worker_agents" | grep -Fxq "        || matrix.runner == 'windows-2022'" \
   && printf '%s\n' "$worker_agents" | grep -Fxq '        && vars.CI_SELF_HOSTED_WINDOWS' \
   && printf '%s\n' "$worker_agents" | grep -Fxq '        || matrix.runner'; then
  ok "worker-agent CI routes its macOS and Windows legs to the self-hosted runners"
else
  bad "worker-agent CI routes its macOS and Windows legs to the self-hosted runners" "the releases build there; CI must too"
fi
apple_runner=$(printf '%s' "$plan" | jq -r '.ci.github.artifacts_matrix.include[] | select(.targets[] == "aarch64-apple-darwin") | .runner')
if [ "$apple_runner" = macmini ]; then
  ok "Apple Silicon releases build on the self-hosted Mac"
else
  bad "Apple Silicon releases build on the self-hosted Mac" "$apple_runner"
fi
intel_runner=$(printf '%s' "$plan" | jq -r '.ci.github.artifacts_matrix.include[] | select(.targets[] == "x86_64-apple-darwin") | .runner')
if [ "$intel_runner" = macmini ]; then
  ok "Intel macOS releases are cross-compiled on the self-hosted Mac"
else
  bad "Intel macOS releases are cross-compiled on the self-hosted Mac" "$intel_runner"
fi
win_runner=$(printf '%s' "$plan" | jq -r '.ci.github.artifacts_matrix.include[] | select(.targets[] == "x86_64-pc-windows-msvc") | .runner')
if [ "$win_runner" = elsoul-windows ]; then
  ok "Windows releases build on the self-hosted Windows fleet"
else
  bad "Windows releases build on the self-hosted Windows fleet" "$win_runner"
fi

# Self-hosted release builds isolate CARGO_HOME and disable compiler wrappers.
setup="$repo_root/.github/build-setup.yml"
if grep -Fxq '      echo "RUSTC_WRAPPER="' "$setup" \
   && grep -Fxq '      echo "CARGO_HOME=$cargo_home"' "$setup" \
   && ! grep -q 'use-tool-cache:[[:space:]]*true' "$setup" \
   && grep -q '^- name: Isolate the build' "$setup" \
   && grep -Fq 'Isolate the build from the machine' "$generated"; then
  ok "self-hosted release builds use no sccache and none of the machine's caches"
else
  bad "self-hosted release builds use no sccache and none of the machine's caches" \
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

preflight_targets=$(printf '%s\n' "$preflight_job" | awk '/- target:/ { print $NF }' | sort)
if [ -n "$dist_targets" ] && [ "$preflight_targets" = "$dist_targets" ]; then
  ok "the untagged preflight builds and smokes every target in the dist plan"
else
  bad "the untagged preflight builds and smokes every target in the dist plan" "preflight and dist target sets differ"
fi

# 7. Behavioral check on release-publish.yml's rebuild-compare script: passes
#    when the archive's erpc binary matches the parallel rebuild digest, and
#    fails closed on a hash mismatch, an invalid digest, or a missing archive.
compare_step=$(awk '
  /^  rebuild-compare:/ { job = 1; next }
  job && /^  [a-z]/ { exit }
  job && /^      - name: compare published archive against parallel independent rebuild$/ { step = 1; next }
  job && step && /^      - / { exit }
  job && step && /^        run: \|/ { run = 1; next }
  job && step && run { sub(/^          /, ""); print }
' "$custom")
cmp_dir="$tmp/cmp"
mkdir -p "$cmp_dir/pkg" "$cmp_dir/artifacts" "$cmp_dir/rebuilt"
printf 'deterministic-erpc-binary\n' > "$cmp_dir/pkg/erpc"
good_hash=$( (if command -v sha256sum >/dev/null 2>&1; then sha256sum "$cmp_dir/pkg/erpc"; else shasum -a 256 "$cmp_dir/pkg/erpc"; fi) | cut -d' ' -f1 )
tar -C "$cmp_dir/pkg" -cJf "$cmp_dir/artifacts/erpc-x86_64-unknown-linux-musl.tar.xz" erpc
if ! command -v sha256sum >/dev/null 2>&1; then
  mkdir -p "$tmp/shim"
  printf '#!/usr/bin/env bash\nexec shasum -a 256 "$@"\n' > "$tmp/shim/sha256sum"
  chmod +x "$tmp/shim/sha256sum"
  PATH="$tmp/shim:$PATH"
fi
printf '%s\n' "$good_hash" > "$cmp_dir/rebuilt/erpc-x86_64-unknown-linux-musl.sha256"
cmp_pass=no; cmp_mismatch=no; cmp_invalid=no; cmp_missing=no
if [ -n "$compare_step" ]; then
  (cd "$cmp_dir" && TARGET=x86_64-unknown-linux-musl bash -c "$compare_step") >/dev/null 2>&1 && cmp_pass=yes
  rm -rf "$cmp_dir/a"
  printf '0000000000000000000000000000000000000000000000000000000000000000\n' > "$cmp_dir/rebuilt/erpc-x86_64-unknown-linux-musl.sha256"
  (cd "$cmp_dir" && TARGET=x86_64-unknown-linux-musl bash -c "$compare_step") >/dev/null 2>&1 || cmp_mismatch=yes
  rm -rf "$cmp_dir/a"
  printf 'not-a-sha256\n' > "$cmp_dir/rebuilt/erpc-x86_64-unknown-linux-musl.sha256"
  (cd "$cmp_dir" && TARGET=x86_64-unknown-linux-musl bash -c "$compare_step") >/dev/null 2>&1 || cmp_invalid=yes
  rm -rf "$cmp_dir/a"
  (cd "$cmp_dir" && TARGET=aarch64-unknown-linux-musl bash -c "$compare_step") >/dev/null 2>&1 || cmp_missing=yes
fi
if [ "$cmp_pass" = yes ] && [ "$cmp_mismatch" = yes ] && [ "$cmp_invalid" = yes ] && [ "$cmp_missing" = yes ]; then
  ok "rebuild-compare passes on matching digests and fails closed on mismatched, malformed or missing artifacts"
else
  bad "rebuild-compare passes on matching digests and fails closed on mismatched, malformed or missing artifacts" \
      "pass=$cmp_pass mismatch_rejected=$cmp_mismatch invalid_rejected=$cmp_invalid missing_rejected=$cmp_missing"
fi

printf '\n%s passed, %s failed\n' "$pass" "$fail"
[ "$fail" -eq 0 ]
