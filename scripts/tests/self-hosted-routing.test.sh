#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
# SPDX-License-Identifier: Apache-2.0
#
# Regression check for where the workflows' jobs run. It reads the
# workflows with patterns written for the layout they use here, not as YAML,
# so it catches the edits a maintainer is likely to make by mistake; it does
# not replace review. For each job in .github/workflows (*.yml, *.yaml), it
# expects runs-on to be one of:
#   - a GitHub-hosted label from HOSTED_LABELS below;
#   - ${{ matrix.<key> }} whose listed values are such labels;
#   - in release.yml only, ${{ matrix.runner }} over the `dist plan` matrix,
#     whose runner set scripts/tests/rebuild-runners.test.sh ties to ci.yml's
#     worker-agents matrix;
#   - a self-hosted routing expression: one or more routes joined by ||,
#     each with exactly the conditions below, then a GitHub-hosted fallback.
#     A route ends in vars.CI_SELF_HOSTED_LINUX (the Linux runners), in
#     vars.CI_SELF_HOSTED_WINDOWS (the Windows runner) or in
#     fromJSON('["self-hosted","macOS","ARM64"]') (the elsoul self-hosted
#     macOS runner); in a job whose fallback is matrix.<key>, each route
#     starts with `matrix.<key> == '<label>'`, a macos-* label for the
#     macOS route, a windows-* label for the Windows route and neither for
#     the Linux one; the macOS route may instead start with
#     `startsWith(matrix.<key>, 'macos-')`. The Windows route must have a
#     matrix guard.
# In a routed job, it expects a step that uses an action named like a cache,
# or passes an input named cache*, to carry exactly
# `if: runner.environment == 'github-hosted'`. In a job routed to the macOS
# runner, which is persistent and shared: a step that uses
# dtolnay/rust-toolchain (it runs `rustup default`) must not run there; one
# that uses taiki-e/install-action (it writes to ~/.cargo/bin) must not run
# there either unless it sets HOME under ${{ runner.temp }}; and one that uses
# mlugg/setup-zig must pass `use-tool-cache: false`.
#
# The current workflows must pass, and each weakened copy below must fail.
#
#   scripts/tests/self-hosted-routing.test.sh
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
python3 - <<'PY'
from pathlib import Path
import re

# GitHub-hosted labels these workflows may use. A label GitHub adds goes here
# in the change that first uses it.
HOSTED_LABELS = {
    "ubuntu-latest", "ubuntu-22.04", "ubuntu-22.04-arm", "ubuntu-24.04", "ubuntu-24.04-arm",
    "macos-latest", "macos-14", "macos-15", "macos-15-intel",
    "windows-latest", "windows-2022", "windows-2025",
}

BOTS = "fromJSON('[\"dependabot[bot]\",\"dependabot-preview[bot]\",\"renovate[bot]\",\"elsoul-maintenance-bot[bot]\"]')"
REQUIRED = sorted(
    [
        "vars.CI_SELF_HOSTED_LINUX != ''",
        "(github.event_name != 'pull_request' || github.event.pull_request.head.repo.full_name == github.repository)",
        "github.event_name != 'merge_group'",
    ]
    + [
        f"!contains({BOTS}, {who})"
        for who in (
            "github.actor",
            "github.triggering_actor",
            "github.event.sender.login",
            "github.event.pull_request.user.login",
        )
    ]
    + [
        f"!contains({ref}, '{prefix}')"
        for ref in ("github.head_ref", "github.ref")
        for prefix in ("dependabot/", "renovate/", "maintenance-fix/")
    ]
)
# The Windows route: the same conditions with the Windows variable.
REQUIRED_WINDOWS = sorted(
    [c for c in REQUIRED if c != "vars.CI_SELF_HOSTED_LINUX != ''"]
    + ["vars.CI_SELF_HOSTED_WINDOWS != ''"]
)
# The macOS route: the same conditions without the Linux variable, plus a
# switch that sends the jobs back to GitHub-hosted runners.
MACOS_LABELS = "fromJSON('[\"self-hosted\",\"macOS\",\"ARM64\"]')"
REQUIRED_MACOS = sorted(
    [c for c in REQUIRED if c != "vars.CI_SELF_HOSTED_LINUX != ''"]
    + ["vars.CI_MACOS_GITHUB_HOSTED != 'true'"]
)
NOT_ON_MACOS = ("dtolnay/rust-toolchain", "taiki-e/install-action")
TEMP_HOME = re.compile(r"^\s+HOME:[ \t]*\$\{\{ runner\.temp \}\}/[A-Za-z0-9._-]+[ \t]*$", re.M)
OFF_MACOS_SELF_HOSTED = (
    "runner.environment == 'github-hosted'",
    "runner.os != 'macOS' || runner.environment == 'github-hosted'",
)
DIST_PLAN_MATRIX = "${{ fromJson(needs.plan.outputs.val).ci.github.artifacts_matrix }}"
HOSTED_ONLY = ("runner.environment == 'github-hosted'", "${{ runner.environment == 'github-hosted' }}")


def code(text):
    """The text without comment-only lines."""
    return "\n".join(line for line in text.split("\n") if not line.lstrip().startswith("#"))


def jobs(text):
    """(name, body) for each job under the top-level `jobs:` key."""
    top = re.search(r"^jobs:\n(.*)", text, re.M | re.S)
    if not top:
        return []
    parts = re.split(r"^  ([A-Za-z0-9_-]+):[ \t]*\n", top[1], flags=re.M)
    return list(zip(parts[1::2], parts[2::2]))


def runs_on(body):
    """The job's runs-on with whitespace collapsed; None without one; '' for
    a block sequence or mapping, which this script does not read."""
    match = re.search(r"^    runs-on:[ \t]*(.*)\n((?:      .*\n|[ \t]*\n)*)", body, re.M)
    if not match:
        return None
    head = match[1].strip()
    if head in (">-", ">", "|", "|-"):
        head = match[2]
    elif head == "":
        return ""
    return " ".join(head.split())


def split_top(expr, op):
    """Split an expression on ` op ` outside parentheses and quotes."""
    parts, depth, quoted, start, i = [], 0, False, 0, 0
    token = f" {op} "
    while i < len(expr):
        c = expr[i]
        if c == "'":
            quoted = not quoted
        elif not quoted and c == "(":
            depth += 1
        elif not quoted and c == ")":
            depth -= 1
        elif not quoted and depth == 0 and expr.startswith(token, i):
            parts.append(expr[start:i])
            i += len(token)
            start = i
            continue
        i += 1
    parts.append(expr[start:])
    return [p.strip() for p in parts]


def matrix_values(body, key):
    """Every value the job's matrix gives `key`, or None if it cannot tell."""
    block = re.search(r"^      matrix:[ \t]*(.*)\n((?:        .*\n|[ \t]*\n)*)", body, re.M)
    if not block:
        return None
    if block[1].strip():
        return None
    values = []
    for inline in re.findall(rf"^        {re.escape(key)}:[ \t]*\[(.*)\][ \t]*$", block[2], re.M):
        values += [v.strip().strip("'\"") for v in inline.split(",") if v.strip()]
    values += [v.strip().strip("'\"") for v in re.findall(rf"^ +(?:- )?{re.escape(key)}:[ \t]*([^\[\n]+)$", block[2], re.M)]
    return values or None


def hosted_label(value, body):
    value = value.strip()
    if re.fullmatch(r"'[^']*'|\"[^\"]*\"", value):
        value = value[1:-1]
    if (value in HOSTED_LABELS):
        return True
    key = re.fullmatch(r"matrix\.([A-Za-z0-9_-]+)", value)
    if key:
        values = matrix_values(body, key[1])
        return bool(values) and all((v in HOSTED_LABELS) for v in values)
    return False


def problems(files):
    found = []
    routed, routed_macos, routed_windows = 0, 0, 0
    for path, text in sorted(files.items()):
        text = code(text)
        read_runs_on, read_mentions, read_macos, read_windows = 0, 0, 0, 0
        for name, body in jobs(text):
            where = f"{path}: job {name}"
            value = runs_on(body)
            if value is None:
                continue
            read_runs_on += 1
            read_mentions += value.count("CI_SELF_HOSTED_LINUX")
            read_macos += value.count(MACOS_LABELS)
            read_windows += value.count("CI_SELF_HOSTED_WINDOWS")
            if value == "":
                found.append(f"{where}: runs-on is a list or mapping, which this check does not accept")
                continue
            expr = re.fullmatch(r"\$\{\{(.*)\}\}", value)
            if not expr:
                if not hosted_label(value, body):
                    found.append(f"{where}: runs-on {value!r} is not a GitHub-hosted label")
                continue
            inner = expr[1].strip()
            if "CI_SELF_HOSTED_LINUX" not in inner and "CI_SELF_HOSTED_WINDOWS" not in inner and MACOS_LABELS not in inner:
                if (
                    path.endswith("/release.yml")
                    and inner == "matrix.runner"
                    and re.search(r"^      matrix: " + re.escape(DIST_PLAN_MATRIX) + r"\s*$", body, re.M)
                ):
                    continue
                if not re.fullmatch(r"matrix\.[A-Za-z0-9_-]+", inner) or not hosted_label(inner, body):
                    found.append(f"{where}: runs-on {value!r} does not resolve to GitHub-hosted labels only")
                continue
            either = split_top(inner, "||")
            if len(either) < 2:
                found.append(f"{where}: runs-on must be `<conditions> && <runner> || ... || <hosted label>`")
                continue
            routes, fallback = either[:-1], either[-1]
            if not hosted_label(fallback, body):
                found.append(f"{where}: the fallback {fallback!r} is not a GitHub-hosted label")
            by_matrix = re.fullmatch(r"matrix\.([A-Za-z0-9_-]+)", fallback)
            kinds = []
            for route in routes:
                clauses = split_top(route, "&&")
                if clauses[-1] == "vars.CI_SELF_HOSTED_LINUX":
                    kind, required = "linux", REQUIRED
                elif clauses[-1] == "vars.CI_SELF_HOSTED_WINDOWS":
                    kind, required = "windows", REQUIRED_WINDOWS
                elif clauses[-1] == MACOS_LABELS:
                    kind, required = "macos", REQUIRED_MACOS
                else:
                    found.append(
                        f"{where}: a route ends in {clauses[-1]!r}, not vars.CI_SELF_HOSTED_LINUX, "
                        f"vars.CI_SELF_HOSTED_WINDOWS or {MACOS_LABELS}"
                    )
                    continue
                kinds.append(kind)
                clauses = clauses[:-1]
                guard = clauses and re.fullmatch(r"matrix\.([A-Za-z0-9_-]+) == '([^']*)'", clauses[0])
                prefix = clauses and re.fullmatch(r"startsWith\(matrix\.([A-Za-z0-9_-]+), '([^']*)'\)", clauses[0])
                if prefix:
                    clauses = clauses[1:]
                    if kind != "macos" or prefix[2] != "macos-":
                        found.append(f"{where}: only the macos route may be guarded by startsWith(matrix.<key>, 'macos-')")
                    elif not by_matrix or prefix[1] != by_matrix[1]:
                        found.append(f"{where}: the {kind} route's matrix guard does not test the fallback's key")
                elif guard:
                    clauses = clauses[1:]
                    if not by_matrix or guard[1] != by_matrix[1]:
                        found.append(f"{where}: the {kind} route's matrix guard does not test the fallback's key")
                    elif guard[2] not in (matrix_values(body, guard[1]) or []):
                        found.append(f"{where}: the {kind} route's matrix guard names no value of the matrix")
                    elif (kind == "macos") != guard[2].startswith("macos-") or (kind == "windows") != guard[
                        2
                    ].startswith("windows-"):
                        found.append(f"{where}: the {kind} route's matrix guard {guard[2]!r} is the wrong OS")
                elif kind == "windows":
                    found.append(f"{where}: the windows route has no matrix guard")
                elif by_matrix:
                    found.append(f"{where}: the {kind} route has no matrix guard, so every matrix leg takes it")
                if sorted(clauses) != required:
                    missing = sorted(set(required) - set(clauses))
                    extra = sorted(set(clauses) - set(required))
                    found.append(f"{where}: {kind} routing conditions differ (missing {missing}, unexpected {extra})")
            if len(kinds) != len(set(kinds)):
                found.append(f"{where}: the same runners are routed to twice")
            if "linux" in kinds:
                routed += 1
            if "macos" in kinds:
                routed_macos += 1
            if "windows" in kinds:
                routed_windows += 1
            for step in re.split(r"^      - ", body, flags=re.M)[1:]:
                uses = re.search(r"^(?:      )?\s*uses:[ \t]*['\"]?([^'\"\s]+)", step, re.M)
                cond = re.search(r"^(?:\s*)if:[ \t]*(.*?)[ \t]*$", step, re.M)
                caches = (uses and re.search("cache", uses[1], re.I)) or re.search(r"^\s+cache[A-Za-z-]*:", step, re.M)
                if caches and (not cond or cond[1] not in HOSTED_ONLY):
                    found.append(f"{where}: a cache step can run on the self-hosted runners")
                action = uses[1].split("@")[0] if uses else ""
                if (
                    "macos" in kinds
                    and action in NOT_ON_MACOS
                    and (not cond or cond[1] not in OFF_MACOS_SELF_HOSTED)
                    and not (action == "taiki-e/install-action" and TEMP_HOME.search(step))
                ):
                    found.append(f"{where}: {action} can run on the self-hosted macOS runner")
                if (
                    "macos" in kinds
                    and action == "mlugg/setup-zig"
                    and not re.search(r"^\s+use-tool-cache:[ \t]*false[ \t]*$", step, re.M)
                ):
                    found.append(f"{where}: mlugg/setup-zig can use the self-hosted macOS runner's tool cache")
        if len(re.findall(r"^\s*-?\s*runs-on:", text, re.M)) != read_runs_on:
            found.append(f"{path}: has a runs-on this check cannot read")
        if text.count("CI_SELF_HOSTED_LINUX") != read_mentions:
            found.append(f"{path}: mentions CI_SELF_HOSTED_LINUX outside a runs-on this check read")
        if text.count(MACOS_LABELS) != read_macos:
            found.append(f"{path}: names the self-hosted macOS labels outside a runs-on this check read")
        if text.count("CI_SELF_HOSTED_WINDOWS") != read_windows:
            found.append(f"{path}: mentions CI_SELF_HOSTED_WINDOWS outside a runs-on this check read")
    if not routed:
        found.append("no job is routed through CI_SELF_HOSTED_LINUX; update this check with the workflows")
    if not routed_macos:
        found.append("no job is routed to the self-hosted macOS runner; update this check with the workflows")
    if not routed_windows:
        found.append("no job is routed through CI_SELF_HOSTED_WINDOWS; update this check with the workflows")
    return found


root = Path(".github/workflows")
workflows = {str(p): p.read_text() for p in sorted([*root.glob("*.yml"), *root.glob("*.yaml")])}
actual = problems(workflows)
assert not actual, "the workflows fail the runner check:\n" + "\n".join(actual)

CI = ".github/workflows/ci.yml"
PUBLISH = ".github/workflows/release-publish.yml"
PREFLIGHT = ".github/workflows/release-preflight.yml"
RELEASE = ".github/workflows/release.yml"


def mutated(path, old, new, count=-1):
    text = workflows[path]
    assert old in text, f"mutation source not found in {path}: {old!r}"
    return {**workflows, path: text.replace(old, new, count)}


def added(path, text):
    return {**workflows, path: text}


CACHE_IF = "      - if: runner.environment == 'github-hosted'\n        uses: Swatinem/rust-cache@"
bad = {
    "fork condition dropped": mutated(
        CI, "&& (github.event_name != 'pull_request' || github.event.pull_request.head.repo.full_name == github.repository)\n", ""),
    "conditions bypassed with ||": mutated(
        CI, "&& vars.CI_SELF_HOSTED_LINUX || 'ubuntu-latest'", "|| true && vars.CI_SELF_HOSTED_LINUX || 'ubuntu-latest'"),
    "an extra condition": mutated(
        CI, "&& !contains(github.ref, 'renovate/')", "&& !contains(github.ref, 'renovate/') && github.run_attempt == 1", 1),
    "a condition negated twice": mutated(CI, f"&& !contains({BOTS}, github.actor)", f"&& !!contains({BOTS}, github.actor)", 1),
    "clippy falls back to the runners": mutated(
        CI, "&& vars.CI_SELF_HOSTED_LINUX || 'ubuntu-latest'", "&& vars.CI_SELF_HOSTED_LINUX || vars.CI_SELF_HOSTED_LINUX"),
    "test falls back to the runners": mutated(
        CI, "        || matrix.os\n", "        || vars.CI_SELF_HOSTED_LINUX\n"),
    "macOS kill switch dropped": mutated(CI, "        && vars.CI_MACOS_GITHUB_HOSTED != 'true'\n", "", 1),
    "macOS fork condition dropped": mutated(
        CI, "        && (github.event_name != 'pull_request' || github.event.pull_request.head.repo.full_name == github.repository)\n"
            "        && github.event_name != 'merge_group'\n"
            "        && !contains(fromJSON('[\"dependabot[bot]\",\"dependabot-preview[bot]\",\"renovate[bot]\",\"elsoul-maintenance-bot[bot]\"]'), github.actor)\n"
            "        && !contains(fromJSON('[\"dependabot[bot]\",\"dependabot-preview[bot]\",\"renovate[bot]\",\"elsoul-maintenance-bot[bot]\"]'), github.triggering_actor)\n"
            "        && !contains(fromJSON('[\"dependabot[bot]\",\"dependabot-preview[bot]\",\"renovate[bot]\",\"elsoul-maintenance-bot[bot]\"]'), github.event.sender.login)\n"
            "        && !contains(fromJSON('[\"dependabot[bot]\",\"dependabot-preview[bot]\",\"renovate[bot]\",\"elsoul-maintenance-bot[bot]\"]'), github.event.pull_request.user.login)\n"
            "        && !contains(github.head_ref, 'dependabot/') && !contains(github.head_ref, 'renovate/')\n"
            "        && !contains(github.head_ref, 'maintenance-fix/')\n"
            "        && !contains(github.ref, 'dependabot/') && !contains(github.ref, 'renovate/')\n"
            "        && !contains(github.ref, 'maintenance-fix/')\n"
            "        && fromJSON('[\"self-hosted\",\"macOS\",\"ARM64\"]')\n        || 'macos-latest'",
        "        && github.event_name != 'merge_group'\n"
            "        && !contains(fromJSON('[\"dependabot[bot]\",\"dependabot-preview[bot]\",\"renovate[bot]\",\"elsoul-maintenance-bot[bot]\"]'), github.actor)\n"
            "        && !contains(fromJSON('[\"dependabot[bot]\",\"dependabot-preview[bot]\",\"renovate[bot]\",\"elsoul-maintenance-bot[bot]\"]'), github.triggering_actor)\n"
            "        && !contains(fromJSON('[\"dependabot[bot]\",\"dependabot-preview[bot]\",\"renovate[bot]\",\"elsoul-maintenance-bot[bot]\"]'), github.event.sender.login)\n"
            "        && !contains(fromJSON('[\"dependabot[bot]\",\"dependabot-preview[bot]\",\"renovate[bot]\",\"elsoul-maintenance-bot[bot]\"]'), github.event.pull_request.user.login)\n"
            "        && !contains(github.head_ref, 'dependabot/') && !contains(github.head_ref, 'renovate/')\n"
            "        && !contains(github.head_ref, 'maintenance-fix/')\n"
            "        && !contains(github.ref, 'dependabot/') && !contains(github.ref, 'renovate/')\n"
            "        && !contains(github.ref, 'maintenance-fix/')\n"
            "        && fromJSON('[\"self-hosted\",\"macOS\",\"ARM64\"]')\n        || 'macos-latest'"),
    "macOS job falls back to the runner": mutated(
        CI, "        || 'macos-latest'\n", "        || fromJSON('[\"self-hosted\",\"macOS\",\"ARM64\"]')\n"),
    "macOS route sends Windows to the Mac": mutated(
        CI, "        || matrix.os == 'macos-latest'\n", "        || matrix.os == 'windows-latest'\n"),
    "macOS route without its matrix guard": mutated(CI, "        || matrix.os == 'macos-latest'\n        && ", "        || "),
    "macOS route to a bare self-hosted label": mutated(
        CI, "        && fromJSON('[\"self-hosted\",\"macOS\",\"ARM64\"]')\n        || matrix.os",
        "        && 'self-hosted'\n        || matrix.os"),
    "rust-toolchain runs on the Mac": mutated(
        CI, "      - if: runner.os != 'macOS' || runner.environment == 'github-hosted'\n        uses: dtolnay/rust-toolchain@",
        "      - uses: dtolnay/rust-toolchain@", 1),
    "install-action on the Mac without a temporary HOME": mutated(
        CI, "          HOME: ${{ runner.temp }}/tools-home\n", "          HOME: /tmp/tools-home\n", 1),
    "setup-zig on the Mac with the tool cache": mutated(CI, "          use-tool-cache: false\n", "", 1),
    "a startsWith guard on a non-macOS prefix": mutated(
        PREFLIGHT, "        startsWith(matrix.runner, 'macos-')\n", "        startsWith(matrix.runner, 'ubuntu-')\n"),
    "smoke archives without the fork condition": mutated(
        PUBLISH, "        && (github.event_name != 'pull_request' || github.event.pull_request.head.repo.full_name == github.repository)\n", ""),
    "install-action runs on the Mac": mutated(
        CI, "      - if: runner.os != 'macOS' || runner.environment == 'github-hosted'\n        uses: taiki-e/install-action@",
        "      - if: runner.os != 'Windows'\n        uses: taiki-e/install-action@", 1),
    "a runner label in the routed matrix": mutated(
        CI, "os: [ubuntu-latest, macos-latest, windows-latest]", "os: [ubuntu-latest, macos-latest, windows-latest, self-hosted]"),
    "a runner label in a hosted matrix": mutated(
        CI, "runner: [ubuntu-22.04, ubuntu-22.04-arm, macos-15, windows-2022]",
        "runner: [ubuntu-22.04, ubuntu-22.04-arm, macos-15, windows-2022, self-hosted]"),
    "a runner label in a matrix include": mutated(PUBLISH, "runner: ubuntu-22.04-arm", "runner: self-hosted"),
    "a matrix this check cannot read": mutated(RELEASE, DIST_PLAN_MATRIX, "${{ fromJson(inputs.matrix) }}"),
    "rust-cache unguarded": mutated(CI, CACHE_IF, "      - uses: Swatinem/rust-cache@", 1),
    "rust-cache guard weakened": mutated(
        CI, CACHE_IF, "      - if: runner.environment == 'github-hosted' || true\n        uses: Swatinem/rust-cache@", 1),
    "rust-cache quoted and unguarded": mutated(CI, CACHE_IF, "      - uses: \"Swatinem/rust-cache@", 1),
    "an unguarded actions/cache step": mutated(
        CI, "      - run: cargo clippy", "      - uses: actions/cache@0000000000000000000000000000000000000000\n      - run: cargo clippy"),
    "an unguarded cache input": mutated(
        CI, "      - run: cargo clippy",
        "      - uses: actions/setup-node@0000000000000000000000000000000000000000\n        with:\n          cache: npm\n      - run: cargo clippy"),
    "a runner label written directly": mutated(CI, "  fmt:\n    name: rustfmt\n    runs-on: ubuntu-latest",
                                                  "  fmt:\n    name: rustfmt\n    runs-on: self-hosted"),
    "runs-on as a list": mutated(CI, "  fmt:\n    name: rustfmt\n    runs-on: ubuntu-latest",
                                  "  fmt:\n    name: rustfmt\n    runs-on:\n      - self-hosted"),
    "runs-on as a mapping": mutated(CI, "  fmt:\n    name: rustfmt\n    runs-on: ubuntu-latest",
                                     "  fmt:\n    name: rustfmt\n    runs-on:\n      labels: [some-runner]"),
    "a .yaml workflow": added(".github/workflows/extra.yaml",
                              "on: push\njobs:\n  x:\n    runs-on: self-hosted\n    steps:\n      - run: true\n"),
    "a workflow indented by four": added(".github/workflows/extra.yml",
                                         "on: push\njobs:\n    x:\n        runs-on: ${{ vars.CI_SELF_HOSTED_LINUX }}\n"),
    "the dist plan matrix outside release.yml": added(
        ".github/workflows/extra.yml",
        "on: push\njobs:\n  build:\n    strategy:\n      matrix: " + DIST_PLAN_MATRIX + "\n    runs-on: ${{ matrix.runner }}\n"),
    "a label GitHub does not host": mutated(CI, "  fmt:\n    name: rustfmt\n    runs-on: ubuntu-latest",
                                            "  fmt:\n    name: rustfmt\n    runs-on: ubuntu-1"),
}
WIN_ROUTE_END = "        && vars.CI_SELF_HOSTED_WINDOWS\n        || matrix.os\n"


def win_mutated(old, new):
    """Weaken the Windows route of ci.yml only."""
    text = workflows[CI]
    start = text.index("        || matrix.os == 'windows-latest'\n")
    end = text.index(WIN_ROUTE_END, start)
    route = text[start:end]
    assert old in route, f"mutation source not found in the Windows route: {old!r}"
    return {**workflows, CI: text[:start] + route.replace(old, new, 1) + text[end:]}

bad.update({
    "Windows fork condition dropped": mutated(
        CI, "        && vars.CI_SELF_HOSTED_WINDOWS != ''\n"
            "        && (github.event_name != 'pull_request' || github.event.pull_request.head.repo.full_name == github.repository)\n",
        "        && vars.CI_SELF_HOSTED_WINDOWS != ''\n"),
    "Windows variable check dropped": mutated(CI, "        && vars.CI_SELF_HOSTED_WINDOWS != ''\n", ""),
    "Windows route removed": {**workflows, CI: re.sub(
        r"        \|\| matrix\.os == 'windows-latest'\n.*?        && vars\.CI_SELF_HOSTED_WINDOWS\n", "",
        workflows[CI], count=1, flags=re.S)},
    "Windows route without its matrix guard": mutated(
        CI, "        || matrix.os == 'windows-latest'\n        && ", "        || "),
    "Windows route sends Linux to Windows": mutated(
        CI, "        || matrix.os == 'windows-latest'\n", "        || matrix.os == 'ubuntu-latest'\n"),
    "Windows route sends macOS to Windows": mutated(
        CI, "        || matrix.os == 'windows-latest'\n", "        || matrix.os == 'macos-latest'\n"),
    "Linux route sends Windows to Linux": mutated(
        CI, "        matrix.os == 'ubuntu-latest'\n        && vars.CI_SELF_HOSTED_LINUX != ''",
        "        matrix.os == 'windows-latest'\n        && vars.CI_SELF_HOSTED_LINUX != ''"),
    "Windows route bypassed with ||": mutated(
        CI, WIN_ROUTE_END, "        || vars.CI_SELF_HOSTED_WINDOWS\n        || matrix.os\n"),
    "Windows job falls back to the runner": mutated(
        CI, WIN_ROUTE_END, "        && vars.CI_SELF_HOSTED_WINDOWS\n        || vars.CI_SELF_HOSTED_WINDOWS\n"),
    "a job without a matrix routed to Windows": mutated(
        CI, "&& vars.CI_SELF_HOSTED_LINUX || 'ubuntu-latest'",
        "&& vars.CI_SELF_HOSTED_LINUX || vars.CI_SELF_HOSTED_WINDOWS != ''\n"
            "        && (github.event_name != 'pull_request' || github.event.pull_request.head.repo.full_name == github.repository)\n"
            "        && github.event_name != 'merge_group'\n"
            + "".join(f"        && !contains({BOTS}, {who})\n" for who in (
                "github.actor", "github.triggering_actor", "github.event.sender.login", "github.event.pull_request.user.login"))
            + "        && !contains(github.head_ref, 'dependabot/') && !contains(github.head_ref, 'renovate/')\n"
            "        && !contains(github.head_ref, 'maintenance-fix/')\n"
            "        && !contains(github.ref, 'dependabot/') && !contains(github.ref, 'renovate/')\n"
            "        && !contains(github.ref, 'maintenance-fix/')\n"
            "        && vars.CI_SELF_HOSTED_WINDOWS || 'ubuntu-latest'", 1),
    **{f"Windows route without {what}": win_mutated(old, new) for what, old, new in (
        ("the merge queue condition", "        && github.event_name != 'merge_group'\n", ""),
        ("the maintenance App as actor",
         "\"renovate[bot]\",\"elsoul-maintenance-bot[bot]\"]'), github.actor)",
         "\"renovate[bot]\"]'), github.actor)"),
        ("the maintenance-fix/ head_ref condition", "        && !contains(github.head_ref, 'maintenance-fix/')\n", ""),
        ("the maintenance-fix/ ref condition", "        && !contains(github.ref, 'maintenance-fix/')\n", ""),
    )},
    "Windows variable read outside runs-on": mutated(
        CI, "      - run: cargo clippy", "      - run: echo ${{ vars.CI_SELF_HOSTED_WINDOWS }}\n      - run: cargo clippy"),
})
for who in ("github.actor", "github.triggering_actor", "github.event.sender.login", "github.event.pull_request.user.login"):
    bad[f"bot check on {who} dropped"] = mutated(CI, f"&& !contains({BOTS}, {who})\n", "")
bad["merge_group condition dropped"] = mutated(CI, "        && github.event_name != 'merge_group'\n", "", 1)
bad["maintenance bot left out of the bot list"] = mutated(CI, ',"elsoul-maintenance-bot[bot]"', "", 1)
for ref in ("github.head_ref", "github.ref"):
    for prefix in ("dependabot/", "renovate/", "maintenance-fix/"):
        bad[f"{prefix} check on {ref} dropped"] = mutated(CI, f"!contains({ref}, '{prefix}')", "true")

accepted = [name for name, files in bad.items() if not problems(files)]
assert not accepted, "the check accepted weakened workflows: " + ", ".join(accepted)
print(f"runner check: workflows pass; {len(bad)} weakened copies rejected")
PY
