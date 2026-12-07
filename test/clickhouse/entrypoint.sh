#!/bin/bash
# Test ClickHouse'u (make testch): geçici bir CA ve "clickhouse" adına sunucu
# sertifikası üretir, sabit test parolalarını yazar ve deploy/clickhouse
# entrypoint'ini çalıştırır. CA ve parolalar /out volume'unda testlere verilir.
set -euo pipefail
out=/out
if [ ! -f "$out/ca.pem" ]; then
    cd "$out"
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 \
        -subj "/CN=adfilter test CA" -addext basicConstraints=critical,CA:TRUE \
        -addext keyUsage=critical,keyCertSign,cRLSign -keyout ca.key -out ca.pem 2>/dev/null
    openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=clickhouse" \
        -keyout key.pem -out server.csr 2>/dev/null
    printf 'subjectAltName=DNS:clickhouse,DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n' > server.ext
    openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 30 \
        -extfile server.ext -out cert.pem 2>/dev/null
    printf 'api-test-parola\n' > api_password
    printf 'node-test-parola\n' > node_password
    chmod 644 ./*.pem ./*_password
fi
mkdir -p /run/secrets
ln -sf "$out/cert.pem" /run/secrets/tls_cert
ln -sf "$out/key.pem" /run/secrets/tls_key
export CLICKHOUSE_API_PASSWORD_FILE="$out/api_password" CLICKHOUSE_NODE_PASSWORD_FILE="$out/node_password"
exec /adfilter-entrypoint.sh
