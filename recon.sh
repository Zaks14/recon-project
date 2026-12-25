#!/usr/bin/env bash
#
# recon.sh - passive subdomain enumeration and live host discovery.
# Use only against targets you are authorized to test.

set -euo pipefail
export LC_ALL=C
umask 077

readonly VERSION="1.1.0"
readonly PROG="${0##*/}"

# Defaults, overridable by command line options.
PORTS="80,443,8080,8443,3000"
SOURCE_TIMEOUT=600
RATE_LIMIT=50
EXCLUDE_FILE=""
OUTDIR=""
PROBE=true
ASSUME_YES=false
DOMAIN=""
WORKDIR=""

log()  { printf '[*] %s\n' "$*" >&2; }
warn() { printf '[!] %s\n' "$*" >&2; }
die()  { warn "$*"; exit 1; }
has()  { command -v "$1" >/dev/null 2>&1; }
count() { awk 'END { print NR }' "$1"; }

usage() {
    cat <<USAGE
$PROG $VERSION - passive subdomain enumeration and live host discovery

Usage: $PROG [options] <domain>

Options:
  -o DIR    Output directory (default: results/<domain>)
  -x FILE   Out-of-scope list: one host or *.host per line, # for comments
  -p PORTS  Ports to probe (default: $PORTS)
  -t SEC    Time limit per source, in seconds (default: $SOURCE_TIMEOUT)
  -r NUM    Maximum HTTP requests per second (default: $RATE_LIMIT)
  -y        Install missing tools without asking
  -n        Enumerate only, do not send any request to the target
  -h        Show this help
  -V        Show version

Example:
  $PROG -x out-of-scope.txt example.com
USAGE
}

parse_args() {
    local opt
    while getopts ':o:x:p:t:r:ynhV' opt; do
        case "$opt" in
            o) OUTDIR="$OPTARG" ;;
            x) EXCLUDE_FILE="$OPTARG" ;;
            p) PORTS="$OPTARG" ;;
            t) SOURCE_TIMEOUT="$OPTARG" ;;
            r) RATE_LIMIT="$OPTARG" ;;
            n) PROBE=false ;;
            y) ASSUME_YES=true ;;
            h) usage; exit 0 ;;
            V) echo "$VERSION"; exit 0 ;;
            :) die "Option -$OPTARG needs a value" ;;
            *) die "Unknown option -$OPTARG (see -h)" ;;
        esac
    done
    shift $((OPTIND - 1))

    [[ $# -eq 1 ]] || { usage >&2; exit 1; }
    DOMAIN=$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]')

    local label='[a-z0-9]([a-z0-9-]*[a-z0-9])?'
    [[ "$DOMAIN" =~ ^($label\.)+[a-z]{2,}$ ]] || die "Invalid domain: $1"
    [[ "$PORTS" =~ ^[0-9]+(,[0-9]+)*$ ]] || die "Invalid port list: $PORTS"
    [[ "$SOURCE_TIMEOUT" =~ ^[1-9][0-9]*$ ]] || die "Invalid timeout: $SOURCE_TIMEOUT"
    [[ "$RATE_LIMIT" =~ ^[1-9][0-9]*$ ]] || die "Invalid rate limit: $RATE_LIMIT"
    [[ -z "$EXCLUDE_FILE" || -r "$EXCLUDE_FILE" ]] || die "Cannot read: $EXCLUDE_FILE"
    OUTDIR="${OUTDIR:-results/$DOMAIN}"
}

# --- Dependencies: check first, install what is missing ----------------------

is_pd_httpx() {
    local help
    has httpx || return 1
    help=$(httpx -h 2>&1 || true)
    [[ "$help" == *-tech-detect* ]]
}

confirm() {
    $ASSUME_YES && return 0
    [[ -t 0 ]] || return 1
    local answer
    read -r -p "[?] $1 [y/N] " answer
    [[ "$answer" == [yY] ]]
}

install_system() {
    has apt-get || { warn "Automatic install needs apt-get: install $* manually"; return 1; }
    local -a sudo_cmd=()
    if (( EUID != 0 )); then sudo_cmd=(sudo); fi
    "${sudo_cmd[@]}" apt-get update && "${sudo_cmd[@]}" apt-get install -y "$@"
}

install_go_tool() {
    if ! has go; then
        install_system golang-go ca-certificates || return 1
    fi
    log "Installing $1 (this can take a few minutes)"
    # GOTOOLCHAIN=auto lets an older Go fetch the version a tool requires.
    GOTOOLCHAIN=auto GOBIN="$HOME/go/bin" go install "$2@latest"
}

check_dependencies() {
    # Tools installed with "go install" live here.
    export PATH="$PATH:$HOME/go/bin"
    if [[ -x "$HOME/go/bin/httpx" ]] && ! is_pd_httpx; then
        export PATH="$HOME/go/bin:$PATH"
    fi

    local tool
    local -a system=() go_tools=()
    for tool in curl jq timeout; do
        has "$tool" && continue
        if [[ "$tool" == timeout ]]; then system+=(coreutils); else system+=("$tool"); fi
    done
    has subfinder || go_tools+=(subfinder)
    has assetfinder || go_tools+=(assetfinder)
    if $PROBE && ! is_pd_httpx; then go_tools+=(httpx); fi

    if (( ${#system[@]} + ${#go_tools[@]} > 0 )); then
        warn "Missing tools: ${system[*]} ${go_tools[*]}"
        if confirm "Install them now?"; then
            if (( ${#system[@]} > 0 )); then
                install_system "${system[@]}" || warn "System package install failed"
            fi
            for tool in "${go_tools[@]}"; do
                case "$tool" in
                    subfinder) install_go_tool "$tool" github.com/projectdiscovery/subfinder/v2/cmd/subfinder ;;
                    assetfinder) install_go_tool "$tool" github.com/tomnomnom/assetfinder ;;
                    httpx)
                        install_go_tool "$tool" github.com/projectdiscovery/httpx/cmd/httpx
                        export PATH="$HOME/go/bin:$PATH"
                        ;;
                esac || warn "Could not install $tool"
            done
            hash -r
        fi
    fi

    # Required tools must exist now. Optional sources are skipped if missing.
    for tool in curl jq timeout; do
        has "$tool" || die "Required tool not found: $tool"
    done
    if $PROBE && ! is_pd_httpx; then
        die "ProjectDiscovery httpx is required (rerun with -y to install, or use -n)"
    fi
}

# --- Sources: each one prints candidate host names to stdout -----------------

source_assetfinder() { timeout "$SOURCE_TIMEOUT" assetfinder --subs-only "$DOMAIN"; }
source_subfinder()   { timeout "$SOURCE_TIMEOUT" subfinder -d "$DOMAIN" -all -silent; }
source_amass()       { timeout "$SOURCE_TIMEOUT" amass enum -passive -d "$DOMAIN"; }

source_crtsh() {
    local attempt response
    for attempt in 1 2 3 4 5; do
        if response=$(curl -fsS --max-time 60 "https://crt.sh/?q=%25.${DOMAIN}&output=json") \
            && jq -er 'type == "array"' >/dev/null 2>&1 <<<"$response"; then
            jq -r '.[].name_value' <<<"$response"
            return 0
        fi
        if (( attempt < 5 )); then sleep $((attempt * ${RETRY_DELAY:-5})); fi
    done
    return 1
}

# Run every available source in parallel. Partial output is kept on failure.
enumerate() {
    local name i
    local -a names=() pids=()

    for name in assetfinder subfinder amass crtsh; do
        if [[ "$name" != crtsh ]] && ! has "$name"; then
            warn "$name not installed, skipping"
            continue
        fi
        log "Starting $name"
        "source_$name" >"$WORKDIR/$name.raw" 2>"$OUTDIR/logs/$name.log" &
        names+=("$name")
        pids+=("$!")
    done

    local succeeded=0
    for i in "${!pids[@]}"; do
        if wait "${pids[$i]}"; then
            succeeded=$((succeeded + 1))
        else
            warn "${names[$i]} failed or timed out (see logs/${names[$i]}.log)"
        fi
    done

    cat "$WORKDIR"/*.raw >"$WORKDIR/all.raw"
    if (( succeeded == 0 )) && [[ ! -s "$WORKDIR/all.raw" ]]; then
        die "All sources failed, previous results were left untouched"
    fi
}

# Keep only the target domain and its subdomains, one clean name per line.
normalize() {
    tr '[:upper:]' '[:lower:]' \
        | tr -s ' \t\r,' '\n' \
        | sed -e 's/^\*\.//' -e 's/\.$//' \
        | awk -v domain="$DOMAIN" '
            /^[a-z0-9_.-]+$/ {
                suffix = "." domain
                if ($0 == domain || substr($0, length($0) - length(suffix) + 1) == suffix)
                    print
            }' \
        | sort -u
}

# Drop out-of-scope hosts. "*.a.com" excludes a.com and everything below it.
apply_exclusions() {
    if [[ -z "$EXCLUDE_FILE" ]]; then
        cat
        return
    fi
    awk '
        NR == FNR {
            sub(/#.*/, ""); gsub(/[ \t\r]/, ""); $0 = tolower($0); sub(/\.$/, "")
            if (sub(/^\*\./, "")) wild[$0] = 1
            else if ($0 != "") exact[$0] = 1
            next
        }
        {
            if ($0 in exact) next
            name = $0
            while (name != "") {
                if (name in wild) next
                if (!sub(/^[^.]*\./, "", name)) name = ""
            }
            print
        }
    ' "$EXCLUDE_FILE" -
}

probe() {
    local json="$OUTDIR/alive.jsonl"
    : >"$json"
    if [[ -s "$OUTDIR/subs.txt" ]]; then
        log "Probing hosts with httpx"
        httpx -silent -json -l "$OUTDIR/subs.txt" -ports "$PORTS" \
            -rate-limit "$RATE_LIMIT" -status-code -title -tech-detect -cdn \
            -o "$json" >/dev/null 2>"$OUTDIR/logs/httpx.log" \
            || die "httpx failed (see logs/httpx.log)"
    fi

    jq -r '.url' "$json" | sort -u >"$OUTDIR/alive_urls.txt"
    jq -r '[.url, .status_code, (.title // ""), ((.tech // []) | join(","))] | @tsv' \
        "$json" >"$OUTDIR/alive_hosts.tsv"
}

# Write entries of $1 never seen before to $3, then remember them in $2.
record_new() {
    local current="$1" history="$2" fresh="$3"
    touch "$history"
    comm -23 "$current" <(sort -u "$history") >"$fresh"
    cat "$fresh" >>"$history"
}

main() {
    parse_args "$@"
    check_dependencies

    mkdir -p "$OUTDIR/logs" "$OUTDIR/history"
    WORKDIR=$(mktemp -d)
    trap 'rm -rf "$WORKDIR"' EXIT

    log "Target: $DOMAIN"
    enumerate
    normalize <"$WORKDIR/all.raw" | apply_exclusions >"$OUTDIR/subs.txt"
    record_new "$OUTDIR/subs.txt" "$OUTDIR/history/subs.txt" "$OUTDIR/new_subs.txt"
    log "Subdomains: $(count "$OUTDIR/subs.txt") ($(count "$OUTDIR/new_subs.txt") new)"

    if $PROBE; then
        probe
        record_new "$OUTDIR/alive_urls.txt" "$OUTDIR/history/urls.txt" "$OUTDIR/new_urls.txt"
        log "Live URLs: $(count "$OUTDIR/alive_urls.txt") ($(count "$OUTDIR/new_urls.txt") new)"
    fi

    log "Results saved in $OUTDIR"
}

main "$@"
