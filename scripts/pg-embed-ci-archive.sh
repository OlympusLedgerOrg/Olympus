#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# CI-only mirror of the source-pinned Linux/amd64 archive, never an extracted cache.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
pin=vendor/pg-embed-local/src/pg_fetch.rs
version=$(sed -nE 's/^pub const PG_V15: PostgresVersion = PostgresVersion\("([0-9]+\.[0-9]+\.[0-9]+)"\);$/\1/p' "$pin")
digest=$(sed -nE '/^const PG_V15_LINUX_AMD64_SHA256: &str =$/ { n; s/^    "([a-f0-9]{64})";$/\1/p; }' "$pin")
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ && "$digest" =~ ^[a-f0-9]{64}$ ]]
jar=embedded-postgres-binaries-linux-amd64-${version}.jar
route=maven2/io/zonky/test/postgres/embedded-postgres-binaries-linux-amd64/$version/$jar

verify() {
    printf '%s  %s\n' "$digest" "$1" | sha256sum --check --strict
}

case "${1:-}" in
    name) printf 'pg-embed-linux-amd64-%s-%s\n' "$version" "$digest" ;;
    seed)
        output="${2:?missing archive path}"
        curl --fail --silent --show-error --location --retry 1 --max-time 90 \
            "https://repo.maven.apache.org/$route" -o "$output"
        verify "$output"
        ;;
    test)
        # Before the first trusted archive is published, run the real cold
        # test against upstream rather than skip the required check.
        sandbox=$(mktemp -d)
        server_pid=
        cleanup() {
            if [[ -n "$server_pid" ]]; then kill "$server_pid" 2>/dev/null || true; fi
            chmod -R u+w "$sandbox"
            rm -rf "$sandbox"
        }
        trap cleanup EXIT
        export XDG_CACHE_HOME="$sandbox/cache"
        unset OLYMPUS_PG_EMBED_TEST_HOST
        if [[ -n "${2:-}" ]]; then
            verify "$2"
            mkdir -p "$sandbox/http/$(dirname "$route")"
            cp -- "$2" "$sandbox/http/$route"
            python3 -u -m http.server 0 --bind 127.0.0.1 --directory "$sandbox/http" \
                >"$sandbox/http.log" 2>&1 &
            server_pid=$!
            port=
            for _ in {1..50}; do
                port=$(sed -nE 's/^Serving HTTP on 127\.0\.0\.1 port ([0-9]+) .*$/\1/p' "$sandbox/http.log")
                [[ -n "$port" ]] && break
                kill -0 "$server_pid"
                sleep 0.1
            done
            [[ "$port" =~ ^[0-9]+$ ]] || { cat "$sandbox/http.log" >&2; exit 1; }
            export OLYMPUS_PG_EMBED_TEST_HOST="http://127.0.0.1:$port"
            export NO_PROXY="127.0.0.1${NO_PROXY:+,$NO_PROXY}"
            export no_proxy="127.0.0.1${no_proxy:+,$no_proxy}"
        fi
        cargo test --locked --manifest-path vendor/pg-embed-local/Cargo.toml \
            --tests --no-default-features --features rt_tokio_migrate \
            -- --test-threads=1 --nocapture
        if [[ -n "$server_pid" ]]; then
            # Prove the required gate hit the archive cold rather than passing
            # with a warm installation or escaping to the upstream fallback.
            grep -F "GET /$route HTTP/1.1\" 200" "$sandbox/http.log"
        fi
        ;;
    *) echo "usage: $0 name | seed ARCHIVE | test [ARCHIVE]" >&2; exit 2 ;;
esac
