#!/bin/bash
# adfilter ClickHouse açılışı: kullanıcı parolalarını secret dosyalarından okur
# (users.d/adfilter.xml bunları from_env ile kullanır) ve imajın kendi
# entrypoint'ini çalıştırır. İmajın kullanıcı kurulumu atlanır; kullanıcılar
# users.d/adfilter.xml'de tanımlıdır.
set -euo pipefail

read_secret() {
    local v
    v="$(tr -d '\r\n' < "$1")"
    if [ -z "$v" ]; then
        echo "$1 boş; ./scripts/init-secrets.sh çalıştırın" >&2
        exit 1
    fi
    printf '%s' "$v"
}

CLICKHOUSE_API_PASSWORD="$(read_secret "${CLICKHOUSE_API_PASSWORD_FILE:-/run/secrets/clickhouse_api_password}")"
CLICKHOUSE_NODE_PASSWORD="$(read_secret "${CLICKHOUSE_NODE_PASSWORD_FILE:-/run/secrets/clickhouse_node_password}")"
export CLICKHOUSE_API_PASSWORD CLICKHOUSE_NODE_PASSWORD
export CLICKHOUSE_SKIP_USER_SETUP=1
exec /entrypoint.sh "$@"
