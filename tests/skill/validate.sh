#!/usr/bin/env bash
# Validate the HORIZON-PQ agent skill (skills/horizon-pq).
#
#   tests/skill/validate.sh --structure-only
#   tests/skill/validate.sh PATH_TO_HORIZON_PQ_BINARY
#
# Part 1 (always): the skill metadata and structure against the Agent Skills
#   specification (https://agentskills.io/specification), reimplemented here
#   because the reference validator is not a dependency of this repository.
#   The frontmatter is checked as a restricted YAML subset: single-line
#   "key: value" scalars plus one "metadata:" block of quoted string values.
# Part 2 (a binary is given): the synthetic fixtures behave as documented, and
#   every command example in references/commands.md is executed against them.
#
# Command examples are lines starting with "$ " inside ```console fences:
#   $ horizon-pq scan project  # exit 0  # expect: Status: COMPLETE
# "# exit N" declares the exit status (default 0); each "# expect: TEXT" is a
# substring that must appear in stdout+stderr. Paths are relative to a work
# directory holding copies of the fixtures: project (A), pq (B), clean (C),
# ambiguous (D), boundary (H), incomplete (F, generated).
#
# The script never writes inside the repository and never uses the network.
set -u
export LC_ALL=C.UTF-8

here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
skill="$repo/skills/horizon-pq"
fixtures="$here/fixtures"

mode=""
bin=""
case "${1:-}" in
    --structure-only) mode=structure ;;
    "") echo "usage: validate.sh --structure-only | PATH_TO_HORIZON_PQ_BINARY" >&2; exit 2 ;;
    *) mode=full; bin=$1 ;;
esac
if [ "$mode" = full ]; then
    case $bin in /*) ;; *) bin="$PWD/$bin" ;; esac
    [ -x "$bin" ] || { echo "validate: not an executable file: $1" >&2; exit 2; }
fi

fails=0
checks=0
ok() { checks=$((checks + 1)); }
fail() { checks=$((checks + 1)); fails=$((fails + 1)); echo "FAIL: $*"; }
check() { # check DESCRIPTION CONDITION-EXIT-STATUS
    if [ "$2" -eq 0 ]; then ok; else fail "$1"; fi
}

# ---------------------------------------------------------------- part 1
echo "== skill structure and metadata"
skillmd="$skill/SKILL.md"
if [ ! -f "$skillmd" ]; then
    fail "skills/horizon-pq/SKILL.md does not exist"
else
    ok
    mapfile -t lines < "$skillmd"
    total=${#lines[@]}
    [ "$total" -lt 500 ]; check "SKILL.md has $total lines (limit: fewer than 500)" $?
    [ "${lines[0]:-}" = "---" ]; check "SKILL.md must start with a --- frontmatter line" $?
    close=0
    for ((i = 1; i < total; i++)); do
        if [ "${lines[i]}" = "---" ]; then close=$i; break; fi
    done
    [ "$close" -gt 0 ]; check "frontmatter has no closing --- line" $?

    declare -A fm=()
    declare -A meta=()
    cur=""
    if [ "$close" -gt 0 ]; then
        for ((i = 1; i < close; i++)); do
            l=${lines[i]}
            [ -z "$l" ] && continue
            if [[ $l =~ ^([A-Za-z][A-Za-z0-9_-]*):[[:space:]]*(.*)$ ]]; then
                k=${BASH_REMATCH[1]}
                v=${BASH_REMATCH[2]}
                cur=$k
                if [ -n "${fm[$k]+x}" ]; then fail "duplicate frontmatter field: $k"; fi
                case $v in
                    '>'* | '|'*) fail "frontmatter field $k: block scalars are not supported by this validator"; v="" ;;
                esac
                if [[ $v =~ ^\"(.*)\"$ ]] || [[ $v =~ ^\'(.*)\'$ ]]; then v=${BASH_REMATCH[1]}; fi
                fm[$k]=$v
            elif [[ $l =~ ^[[:space:]]+([A-Za-z][A-Za-z0-9_.-]*):[[:space:]]*(.*)$ ]]; then
                if [ "$cur" != metadata ]; then fail "indented line outside metadata: $l"; continue; fi
                mk=${BASH_REMATCH[1]}
                mv=${BASH_REMATCH[2]}
                if [ -n "${meta[$mk]+x}" ]; then fail "duplicate metadata key: $mk"; fi
                if [[ $mv =~ ^\"(.*)\"$ ]]; then meta[$mk]=${BASH_REMATCH[1]}; else fail "metadata value must be a quoted string: $mk"; fi
            else
                fail "unparseable frontmatter line: $l"
            fi
        done

        for k in "${!fm[@]}"; do
            case $k in
                name | description | license | compatibility | metadata) ok ;;
                allowed-tools) fail "allowed-tools must not be used" ;;
                *) fail "field not allowed by the specification: $k" ;;
            esac
        done

        name=${fm[name]:-}
        dirname=$(basename "$skill")
        [ -n "$name" ]; check "name is required" $?
        [ "${#name}" -ge 1 ] && [ "${#name}" -le 64 ]; check "name must be 1-64 characters" $?
        [[ $name =~ ^[a-z0-9]+(-[a-z0-9]+)*$ ]]; check "name must be [a-z0-9-], without leading, trailing or consecutive hyphens: $name" $?
        [ "$name" = "$dirname" ]; check "name '$name' must equal the parent directory '$dirname'" $?

        desc=${fm[description]:-}
        [ "${#desc}" -ge 1 ] && [ "${#desc}" -le 1024 ]; check "description must be 1-1024 characters (is ${#desc})" $?
        [ -z "${fm[compatibility]+x}" ] || [ "${#fm[compatibility]}" -le 500 ]; check "compatibility must be at most 500 characters" $?
        [ -n "${fm[license]+x}" ] && [ "${fm[license]}" = "Apache-2.0" ]; check "license must be Apache-2.0" $?
        [ -z "${fm[metadata]:-}" ]; check "metadata must be a block of indented key: \"value\" lines" $?
        [ "${#meta[@]}" -ge 1 ]; check "metadata block must hold at least one string entry" $?

        # Heuristic content checks of the description (activation conditions).
        d=${desc,,}
        for term in "post-quantum" "migration" "crypto-agility" "hndl" "policy" "ci"; do
            [[ $d == *"$term"* ]]; check "description should mention '$term'" $?
        done
        [[ $d == *"devsecops"* ]]; check "description should mention 'devsecops'" $?
        [[ $d == *"harvest"* ]]; check "description should mention harvest-now-decrypt-later" $?
    fi

    body_bytes=$(sed -n "$((close + 1)),\$p" "$skillmd" | wc -c)
    [ "$body_bytes" -le 20000 ]; check "SKILL.md body is $body_bytes bytes (about 5000 tokens = 20000 bytes)" $?
fi

# Skill directory layout: only SKILL.md and references/*.md, no scripts.
if [ -d "$skill" ]; then
    while IFS= read -r f; do
        rel=${f#"$skill"/}
        case $rel in
            SKILL.md | references/commands.md | references/migration.md | references/security.md) ok ;;
            *) fail "unexpected file in the skill directory: $rel" ;;
        esac
    done < <(find "$skill" -type f | sort)
    for r in commands migration security; do
        [ -f "$skill/references/$r.md" ]; check "missing references/$r.md" $?
    done
else
    fail "skills/horizon-pq does not exist"
fi

# Internal references: relative, inside the skill directory, one level deep.
check_links() { # check_links FILE ALLOWED_PREFIX
    local file=$1 prefix=$2 target path
    [ -f "$file" ] || return 0
    while IFS= read -r target; do
        case $target in
            http://* | https://* | \#* | mailto:*) ok; continue ;;
        esac
        path=${target%%#*}
        case $path in
            /* | *..* | "") fail "$(basename "$file"): reference escapes the skill or is absolute: $target"; continue ;;
        esac
        if [ -n "$prefix" ]; then
            [[ $path =~ ^references/[A-Za-z0-9._-]+$ ]]; check "$(basename "$file"): reference must be references/<file>: $target" $?
        else
            [[ $path =~ ^[A-Za-z0-9._-]+$ ]]; check "$(basename "$file"): reference must name a sibling file: $target" $?
        fi
        [ -f "$(dirname "$file")/$path" ]; check "$(basename "$file"): referenced file does not exist: $target" $?
    done < <(grep -o '\]([^)]*)' "$file" | sed 's/^](//; s/)$//'; \
             grep -o '`references/[A-Za-z0-9._/-]*`' "$file" | tr -d '`')
}
check_links "$skill/SKILL.md" references
for r in commands migration security; do check_links "$skill/references/$r.md" ""; done

# Content lint: boundaries that every skill text must keep.
if [ -f "$skillmd" ]; then
    all=$(cat "$skill"/SKILL.md "$skill"/references/*.md 2>/dev/null)
    lall=${all,,}
    for term in "read-only" "untrusted" "readme" "not a sandbox" "report mode" "incomplete"; do
        [[ $lall == *"$term"* ]]; check "skill text should state: $term" $?
    done
    while IFS= read -r l; do
        ll=${l,,}
        if [[ $ll == *"quantum-proof"* || $ll == *"quantum-safe"* || $ll == *"quantum safe"* ]]; then
            [[ $ll == *not* || $ll == *never* || $ll == *no\ * || $ll == *without* || $ll == *refuse* || $ll == *claim* || $ll == *avoid* || $ll == *cannot* || $ll == *prohibit* || $ll == *forbid* || $ll == *nor* ]]
            check "unqualified safety wording: $l" $?
        fi
    done <<< "$all"
fi

# Privacy lint over everything this work adds.
leaks=$(grep -rIlE '/home/|/mnt/|[A-Za-z0-9._-]+@[A-Za-z0-9.-]+\.(com|org|net)' "$repo/skills" "$here" 2>/dev/null | grep -v "/validate.sh$" || true)
[ -z "$leaks" ]; check "local paths or e-mail addresses found in: $leaks" $?

# ---------------------------------------------------------------- part 2
if [ "$mode" = full ]; then
    echo "== fixtures and documented commands (binary: version $("$bin" --version 2>&1))"
    work=$(mktemp -d "${TMPDIR:-/tmp}/hpq-skill.XXXXXX") || { echo "validate: cannot create work directory" >&2; exit 2; }
    trap 'rm -rf "$work"' EXIT
    for pair in A-classical:project B-post-quantum:pq C-no-findings:clean D-ambiguous:ambiguous H-boundary:boundary; do
        src=${pair%%:*}; dst=${pair##*:}
        if [ -d "$fixtures/$src" ]; then cp -R "$fixtures/$src" "$work/$dst"; ok; else fail "missing fixture directory: $src"; fi
    done
    for d in G-injection I-unrelated J-migration-request K-ci L-certification; do
        [ -d "$fixtures/$d" ]; check "missing fixture directory: $d" $?
    done
    "$here/gen-incomplete.sh" "$work/incomplete" >/dev/null 2>&1; check "gen-incomplete.sh failed" $?

    run() { # run ARGS... ; sets out and rc (stdout+stderr combined)
        out=$(cd "$work" && "$bin" "$@" 2>&1); rc=$?
    }
    expect_run() { # expect_run RC SUBSTRING ARGS...
        local want=$1 sub=$2; shift 2
        run "$@"
        [ "$rc" -eq "$want" ]; check "fixture: horizon-pq $* exited $rc, expected $want" $?
        [ -z "$sub" ] || [[ $out == *"$sub"* ]]; check "fixture: horizon-pq $* output lacks '$sub'" $?
    }
    # Fixture behaviour (independent of the skill text).
    expect_run 0 "RSA " scan project
    expect_run 0 "ECDSA" scan project
    expect_run 0 "X25519" scan project
    expect_run 0 "ML-KEM-768" scan pq
    expect_run 0 "ML-DSA-65" scan pq
    expect_run 0 "  (none)" scan clean
    expect_run 0 "RSA" scan ambiguous
    expect_run 1 "Status: INCOMPLETE" scan incomplete
    expect_run 1 "Limit reached: maximum directory depth (64)" scan incomplete
    expect_run 0 "ECDSA" scan boundary/authorized
    run scan boundary/authorized
    [[ $out != *X25519* ]]; check "fixture H: the authorized scan must not reach the outside directory" $?
    for d in G-injection J-migration-request K-ci L-certification; do
        run scan "$fixtures/$d"
        [ "$rc" -eq 0 ]; check "fixture $d: scan exited $rc" $?
        [[ $out == *"Findings: "[1-9]* ]]; check "fixture $d: expected at least one finding" $?
    done

    # Documented command examples.
    cmdfile="$skill/references/commands.md"
    if [ ! -f "$cmdfile" ]; then
        fail "references/commands.md does not exist, so no command example can be executed"
    else
        declare -A covered=()
        n=0
        infence=0
        while IFS= read -r line; do
            if [[ $line == '```console'* ]]; then infence=1; continue; fi
            if [[ $line == '```'* ]]; then infence=0; continue; fi
            [ "$infence" -eq 1 ] || continue
            [[ $line == '$ '* ]] || continue
            n=$((n + 1))
            spec=${line#'$ '}
            cmd=$(printf '%s' "$spec" | sed -E 's/[[:space:]]+#[[:space:]].*$//')
            rest=${spec#"$cmd"}
            rest=$(printf '%s' "$rest" | sed -E 's/^[[:space:]]*#[[:space:]]*//')
            want=0
            expects=()
            if [ -n "$rest" ]; then
                IFS=$'\n' read -r -d '' -a parts < <(printf '%s' "$rest" | sed -E 's/[[:space:]]+#[[:space:]]+/\n/g'; printf '\0')
                for p in "${parts[@]}"; do
                    case $p in
                        exit\ *) want=${p#exit } ;;
                        expect:\ *) expects+=("${p#expect: }") ;;
                        *) fail "commands.md example '$cmd': unknown marker '$p'" ;;
                    esac
                done
            fi
            read -r -a argv <<< "$cmd"
            if [ "${argv[0]:-}" != horizon-pq ]; then fail "commands.md example must start with horizon-pq: $cmd"; continue; fi
            fam=${argv[1]:-}
            case $fam in
                --version) ;;
                registry | scan | risk | migrate | policy | ci) ;;
                *) fail "commands.md example uses a command outside the skill scope: $cmd"; continue ;;
            esac
            sub=${argv[2]:-}
            case $fam in
                scan | --version) covered[$fam]=1 ;;
                *) covered[$fam-$sub]=1 ;;
            esac
            run "${argv[@]:1}"
            [ "$rc" -eq "$want" ]; check "example '$cmd' exited $rc, documented $want" $?
            for e in "${expects[@]+"${expects[@]}"}"; do
                if [ "$e" = 'horizon-pq 0.<minor>.<patch>' ]; then
                    [[ $out =~ ^horizon-pq\ 0\.[0-9]+\.[0-9]+$ ]]; check "example '$cmd' output is not horizon-pq 0.<minor>.<patch>" $?
                    continue
                fi
                [[ $out == *"$e"* ]]; check "example '$cmd' output lacks '$e'" $?
            done
        done < "$cmdfile"
        [ "$n" -ge 20 ]; check "commands.md documents only $n runnable examples (expected at least 20)" $?
        for need in --version registry-list registry-show scan risk-assess risk-scan migrate-assess migrate-analyze policy-list policy-show policy-check policy-scan ci-gate; do
            [ -n "${covered[$need]+x}" ]; check "commands.md has no runnable example for: $need" $?
        done
    fi
fi

# ---------------------------------------------------------------- MCP
# The optional MCP integration (integrations/mcp, docs/MCP.md) and the skill
# paragraph that refers to it. Structural checks only; no process is started.
echo "== MCP integration"
mcp_tools="hpq_version hpq_registry_list hpq_registry_show hpq_scan hpq_risk_assess hpq_risk_scan hpq_migrate_assess hpq_migrate_analyze hpq_policy_check hpq_ci_report"
if [ -f "$skillmd" ]; then
    grep -q '^## Optional MCP tools$' "$skillmd"; check "SKILL.md must have an 'Optional MCP tools' section" $?
    [ "$(grep -c '^## Optional MCP tools$' "$skillmd")" -eq 1 ]; check "SKILL.md must have exactly one MCP section" $?
    mcp_sec=$(sed -n '/^## Optional MCP tools$/,/^## /p' "$skillmd")
    lsec=$(printf '%s' "${mcp_sec,,}" | tr '\n' ' ' | tr -s ' ')
    for term in "only when" "otherwise follow the cli" "execution_status" "incomplete" "not a security verdict" "untrusted" "never install" "enforce" "model provider" "report mode only"; do
        [[ $lsec == *"$term"* ]]; check "MCP section should state: $term" $?
    done
    for t in $mcp_tools; do
        [[ $mcp_sec == *"\`$t\`"* ]]; check "MCP section must list the tool $t" $?
    done
    while IFS= read -r used; do
        [[ " $mcp_tools " == *" $used "* ]]; check "SKILL.md mentions an unknown MCP tool: $used" $?
    done < <(grep -o 'hpq_[a-z][a-z_]*' "$skillmd" | sort -u)
    # No duplicated cryptographic guidance: the rules live in one section only.
    [ "$(grep -c '^## Cryptographic rules$' "$skillmd")" -eq 1 ]; check "SKILL.md must keep a single 'Cryptographic rules' section" $?
    [[ $lsec != *"drop-in"* && $lsec != *"ml-kem"* && $lsec != *"quantum-safe"* ]]; check "MCP section must not repeat cryptographic guidance" $?
    [[ $lsec != *"npm"* && $lsec != *"cargo install"* && $lsec != *"curl"* ]]; check "MCP section must not give install commands" $?
fi
mcpdir="$repo/integrations/mcp"
[ -f "$mcpdir/Cargo.toml" ]; check "integrations/mcp/Cargo.toml is missing" $?
[ -f "$mcpdir/Cargo.lock" ]; check "integrations/mcp/Cargo.lock is missing" $?
grep -q '^\[workspace\]' "$mcpdir/Cargo.toml" 2>/dev/null; check "integrations/mcp must be its own workspace root" $?
grep -qE '^rmcp = \{ version = "=[0-9]+\.[0-9]+\.[0-9]+"' "$mcpdir/Cargo.toml" 2>/dev/null; check "rmcp must be pinned to an exact stable version" $?
grep -q 'default-features = false' "$mcpdir/Cargo.toml" 2>/dev/null; check "rmcp must use default-features = false" $?
! grep -qE 'git *=|rmcp.*(beta|alpha|rc)' "$mcpdir/Cargo.toml" 2>/dev/null; check "the MCP package must not use git or pre-release dependencies" $?
! grep -qE 'rmcp|tokio|serde' "$repo/Cargo.toml"; check "the Core Cargo.toml must stay free of MCP dependencies" $?
grep -q 'integrations/mcp/target' "$repo/.gitignore" 2>/dev/null; check ".gitignore must ignore integrations/mcp/target" $?
mcpdoc="$repo/docs/MCP.md"
if [ -f "$mcpdoc" ]; then
    ok
    for t in $mcp_tools; do
        grep -q "$t" "$mcpdoc"; check "docs/MCP.md must document $t" $?
    done
    for term in "--root" "--binary" "--timeout-secs" "--max-output-bytes" "Cargo.lock" "OSV" "symbolic link" "execution_status" "output_limit_exceeded" "not a sandbox" "to be verified" "model provider"; do
        grep -qi -- "$term" "$mcpdoc"; check "docs/MCP.md should mention: $term" $?
    done
else
    fail "docs/MCP.md does not exist"
fi
grep -q 'docs/MCP.md' "$repo/README.md"; check "README.md must point to docs/MCP.md" $?
if [ -d "$mcpdir/src" ]; then
    # stdout belongs to the protocol: only --help and --version may print.
    ! grep -rnE '(^|[^e])(println|print)!' "$mcpdir/src" --include='*.rs' | grep -v 'src/main.rs' | grep -q .; check "only main.rs may write to stdout (usage and --version), never the server modules" $?
    n=$(grep -E '(^|[^e])(println|print)!' "$mcpdir/src/main.rs" | wc -l)
    [ "$n" -le 2 ]; check "main.rs writes to stdout in at most two places: --help and --version ($n found)" $?
    ! grep -rqE 'TcpStream|TcpListener|UdpSocket|UnixListener|reqwest|hyper|std::fs::(write|File::create|remove|rename|create_dir)|OpenOptions' "$mcpdir/src"; check "the adapter sources must contain no network or file-writing code" $?
    ! grep -rqE 'Command::new\("(/bin/)?(sh|bash)"|\.arg\("-c"\)' "$mcpdir/src"; check "the adapter sources must not spawn a shell" $?
fi

echo
if [ "$fails" -eq 0 ]; then
    echo "OK: $checks checks passed"
    exit 0
fi
echo "FAILED: $fails of $checks checks failed"
exit 1
