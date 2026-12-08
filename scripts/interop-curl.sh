#!/usr/bin/env bash
# Sourced by interop.sh. 0 = curl succeeds, 1 = remote failure reproduced,
# 2 = comparison unavailable (never an excuse to pass a failing shb case).
curl_probe() {
    local proto=$1 url=$2
    shift 2
    local version features flag result rc=0 code http_version err
    local -a args=(--request GET)
    CURL_PROBE_NOTE=""
    version=$(timeout 10 "${CURL:-curl}" --disable --version) || {
        CURL_PROBE_NOTE="curl could not start"; return 2;
    }
    features=$(printf '%s\n' "$version" | sed -n 's/^Features: //p')
    case "$proto" in
        h1) flag=--http1.1 ;;
        h2)
            [[ " $features " == *" HTTP2 "* ]] || {
                CURL_PROBE_NOTE="curl lacks HTTP/2"; return 2;
            }
            flag=--http2-prior-knowledge ;;
        h3)
            [[ " $features " == *" HTTP3 "* ]] || {
                CURL_PROBE_NOTE="curl lacks HTTP/3"; return 2;
            }
            flag=--http3-only ;;
        *) CURL_PROBE_NOTE="unknown protocol $proto"; return 2 ;;
    esac
    # Preserve the method, headers and literal body from the endpoint's shb
    # arguments. Unknown options need an explicit mapping, not a different test.
    while [ "$#" -gt 0 ]; do
        [ "$#" -ge 2 ] || { CURL_PROBE_NOTE="missing argument for $1"; return 2; }
        case "$1" in
            -m|--method) args+=(--request "$2") ;;
            -H|--header) args+=(--header "$2") ;;
            -d|--data) args+=(--data-raw "$2") ;;
            *) CURL_PROBE_NOTE="unmapped shb option $1"; return 2 ;;
        esac
        shift 2
    done
    err=$(mktemp) || return 2
    # Like shb: direct connection, no certificate verification, no redirects,
    # no implicit User-Agent/Accept/Content-Type, and any final status is valid.
    result=$(timeout 45 "${CURL:-curl}" --disable "$flag" --noproxy '*' \
        --insecure --silent --show-error --connect-timeout 10 --max-time 40 \
        --user-agent '' --header 'Accept:' --header 'Content-Type:' \
        --output /dev/null --write-out '%{http_code} %{http_version}' \
        "${args[@]}" "$url" 2>"$err") || rc=$?
    CURL_PROBE_NOTE="curl exit=$rc response=$result"
    if [ -s "$err" ]; then sed 's/^/       curl: /' "$err" >&2; fi
    rm -f "$err"
    case "$rc" in
        0)
            read -r code http_version <<< "$result"
            # A fallback to a different protocol is not evidence that shb
            # should have succeeded (nor proof of a transport failure).
            case "$proto:$http_version" in
                h1:1|h1:1.0|h1:1.1|h2:2|h3:3) ;;
                *) CURL_PROBE_NOTE+=" (wrong protocol)"; return 2 ;;
            esac
            [[ "$code" =~ ^[2-5][0-9][0-9]$ ]] && return 0
            CURL_PROBE_NOTE+=" (no final HTTP status)"
            return 2 ;;
        # DNS, connect, protocol, partial response, timeout, TLS, send/recv,
        # HTTP/2 stream, HTTP/3 or QUIC failures. Local setup/IO errors,
        # missing features, Docker failures and crashes are inconclusive.
        6|7|8|16|18|28|35|52|55|56|92|95|96) return 1 ;;
        *) return 2 ;;
    esac
}
