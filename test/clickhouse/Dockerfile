# Test ClickHouse'u (make testch). Bağlam depo köküdür: üretimdeki
# deploy/clickhouse yapılandırması aynen kullanılır.
FROM clickhouse/clickhouse-server:26.3.52.9
COPY deploy/clickhouse/config.d/adfilter.xml /etc/clickhouse-server/config.d/adfilter.xml
COPY deploy/clickhouse/users.d/adfilter.xml /etc/clickhouse-server/users.d/adfilter.xml
COPY deploy/clickhouse/entrypoint.sh /adfilter-entrypoint.sh
COPY test/clickhouse/entrypoint.sh /test-entrypoint.sh
ENTRYPOINT ["/test-entrypoint.sh"]
