#!/bin/sh
# docker compose için ./secrets altında sırları üretir (var olanlara dokunmaz).
# Üretimde tls/cert.pem ve tls/key.pem iç CA'nın imzaladığı filtre sertifikası,
# tls/ca.pem iç CA'nın kök sertifikası ile değiştirilmelidir (KURULUM.md "İç CA (openssl)").
# Docker ve imaj çekebilen bir ağ gerekir (geliştirme sertifikası Go imajıyla üretilir).
# adfilter.keytab samba-tool domain exportkeytab ile üretilip buraya kopyalanır.
set -eu
cd "$(dirname "$0")/.."
umask 077
mkdir -p secrets/tls
# Dizin daha önce (zip, git, başka umask ile) açılmış olabilir: yalnızca sahibi okur.
chmod 700 secrets secrets/tls
# .env'deki ADFILTER_FQDN geliştirme sertifikasının SAN'ına girer; kabuk ortamı önceliklidir.
if [ -z "${ADFILTER_FQDN:-}" ] && [ -f .env ]; then
  ADFILTER_FQDN=$(sed -n 's/^ADFILTER_FQDN=//p' .env | tail -1 | tr -d '\r"'"'"' ')
fi

rand() { head -c 32 /dev/urandom | base64 | tr -d '/+=\n' | cut -c1-40; }

[ -s secrets/db_password ] || rand > secrets/db_password
[ -s secrets/database_url ] || \
  printf 'postgres://adfilter:%s@postgres:5432/adfilter?sslmode=disable\n' "$(cat secrets/db_password)" > secrets/database_url
[ -s secrets/admin_token ] || rand > secrets/admin_token
# Düğüm token'ı API çalıştıktan sonra POST /api/v1/nodes ile alınır (KURULUM.md "Kurulum (docker compose)").
[ -e secrets/node_token ] || : > secrets/node_token
# Keytab DC'de üretilir (KURULUM.md "AD kurulumu (Samba AD DC)"); yoksa compose'un açılabilmesi için boş dosya.
[ -e secrets/adfilter.keytab ] || : > secrets/adfilter.keytab
# ClickHouse kullanıcıları: adfilter_api (API) ve adfilter_node (DNS düğümleri;
# uzak düğümlere de bu dosya kopyalanır).
[ -s secrets/clickhouse_api_password ] || rand > secrets/clickhouse_api_password
[ -s secrets/clickhouse_node_password ] || rand > secrets/clickhouse_node_password
# /metrics (8443) için token; izin listesi ADFILTER_METRICS_ALLOW ile verilir.
[ -s secrets/metrics_token ] || rand > secrets/metrics_token
# RADIUS (hotspot) oturum API'sinin token'ı; RADIUS sunucusuna kopyalanır.
# Özellik ADFILTER_RADIUS_CALLERS/SUBNETS verilmedikçe kapalıdır.
[ -s secrets/radius_token ] || rand > secrets/radius_token
# Veritabanındaki sırları (SMTP parolası) şifreleyen anahtar: 32 bayt, base64.
# Veritabanı yedeklerine girmez; ayrıca yedekleyin.
[ -s secrets/secret_key ] || head -c 32 /dev/urandom | base64 > secrets/secret_key

if [ ! -s secrets/tls/cert.pem ]; then
  docker run --rm -u "$(id -u):$(id -g)" -v "$PWD":/src -w /src \
    -v adfilter-gocache:/cache -e GOMODCACHE=/cache/mod -e GOCACHE=/cache/build -e HOME=/tmp \
    "${GO_IMAGE:-golang:1.27.4}" go run ./cmd/adfilter-api dev-cert -out secrets/tls -hosts "adfilter-api,clickhouse,${ADFILTER_FQDN:-filtre.example.internal}"
  cp secrets/tls/cert.pem secrets/tls/ca.pem
fi
# Konteynerler root olmayan kullanıcıyla (65532, ClickHouse 101) çalışır; compose secrets dosyaları
# bind mount ettiği için okunabilir olmalıdır. secrets/ dizininin kendisi 700 kalır.
chmod 644 secrets/db_password secrets/database_url secrets/admin_token secrets/node_token secrets/tls/*.pem \
  secrets/adfilter.keytab secrets/clickhouse_api_password secrets/clickhouse_node_password secrets/metrics_token secrets/radius_token secrets/secret_key
echo "sırlar ./secrets altında hazır (yönetici token'ı: secrets/admin_token)"
