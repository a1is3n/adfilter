# Testler için Samba AD DC. Üretimdeki DC ile aynı olması için Debian'ın kendi
# samba paketi kullanılır. Yalnızca test ağında çalışır; parolalar test amaçlıdır.
FROM debian:trixie-slim
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
        samba samba-ad-dc samba-ad-provision samba-dsdb-modules winbind krb5-user ldb-tools openssl ca-certificates procps >/dev/null \
    && rm -rf /var/lib/apt/lists/*
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh
EXPOSE 88/tcp 88/udp 389 636
ENTRYPOINT ["/entrypoint.sh"]
