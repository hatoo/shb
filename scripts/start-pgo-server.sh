#!/usr/bin/env bash
# Start the host-network PGO peer, retaining evidence before any recreation.
set -euo pipefail
cd "$(dirname "$0")/.."
compose=(docker compose -p shb-pgo -f docker/pgo.yml)
log_dir=${PGO_LOG_DIR:-${RUNNER_TEMP:-/tmp}/shb-pgo}
mkdir -p "$log_dir"

diagnose() {
    {
        "${compose[@]}" ps --all || true
        "${compose[@]}" logs --no-color --tail 200 || true
        local id
        for id in $("${compose[@]}" ps --all --quiet nginx); do
            docker inspect --format '{{json .State}}' "$id" || true
        done
        ss -lntup || true
    } 2>&1 | tee "$log_dir/diagnostics.log"
}
trap 'status=$?; if (( status != 0 )); then diagnose; fi' EXIT

# Pull/configuration failures should fail directly, not be hidden by retries.
"${compose[@]}" pull nginx
"${compose[@]}" run --rm --no-deps nginx nginx -t

for attempt in 1 2; do
    attempt_dir="$log_dir/attempt-$attempt"
    mkdir -p "$attempt_dir"
    echo "Starting PGO nginx (attempt $attempt/2)"
    if "${compose[@]}" up --detach --no-deps --force-recreate nginx; then
        id=$("${compose[@]}" ps --all --quiet nginx)
        deadline=$((SECONDS + 60))
        while (( SECONDS < deadline )); do
            state=$(docker inspect --format '{{.State.Status}}' "$id")
            if [[ "$state" == exited || "$state" == dead ]]; then
                echo "PGO nginx stopped: $state"
                break
            fi
            # Probe both listeners, bypass proxies, and bound each request.
            # Check the body as well: an unrelated host listener is not ready.
            if curl --noproxy '*' -fskS --connect-timeout 2 --max-time 3 \
                    http://127.0.0.1/ > "$attempt_dir/http.body" 2> "$attempt_dir/http.error" \
                && curl --noproxy '*' -fskS --connect-timeout 2 --max-time 3 \
                    https://127.0.0.1/ > "$attempt_dir/https.body" 2> "$attempt_dir/https.error" \
                && [[ "$(cat "$attempt_dir/http.body")" == 'hello, world!' ]] \
                && [[ "$(cat "$attempt_dir/https.body")" == 'hello, world!' ]]; then
                echo "PGO nginx is ready on HTTP and HTTPS"
                exit 0
            fi
            sleep 1
        done
    fi
    echo "PGO nginx failed readiness attempt $attempt"
    diagnose
    cp "$log_dir/diagnostics.log" "$attempt_dir/diagnostics.log"
    cat "$attempt_dir/"*.error 2>/dev/null || true
    if (( attempt == 1 )); then
        echo "Recreating PGO nginx once after the failed startup"
    fi
done

echo "PGO nginx did not become ready after two attempts" >&2
exit 1
