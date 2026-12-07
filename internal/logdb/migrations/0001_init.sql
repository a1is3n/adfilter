-- Ham sorgu logları. DNS düğümleri yazar (adfilter_node: yalnızca INSERT).
-- client_ip IPv6'dır; IPv4 adresler ::ffff:a.b.c.d olarak saklanır.
-- Saklama süresi (TTL) ayarlardan gelir ve API tarafından uygulanır; buradaki
-- 90 gün yalnızca ilk değerdir.
-- non_replicated_deduplication_window: düğümün yeniden gönderdiği gövde
-- (aynı insert_deduplication_token) iki kez yazılmaz.
CREATE TABLE IF NOT EXISTS dns_log
(
    ts         DateTime64(3, 'UTC'),
    node       LowCardinality(String),
    client_ip  IPv6,
    username   LowCardinality(String),
    grp        LowCardinality(String),
    qname      String,
    qtype      LowCardinality(String),
    action     Enum8('allow' = 1, 'block' = 2),
    reason     LowCardinality(String),
    match_kind LowCardinality(String),
    matched    String,
    cname      String,
    category   LowCardinality(String),
    rule_id    UInt32,
    policy_id  UInt32,
    rcode      LowCardinality(String),
    latency_ms UInt16
)
ENGINE = MergeTree
PARTITION BY toYYYYMMDD(ts)
ORDER BY (ts, client_ip)
TTL toDateTime(ts) + toIntervalDay(90)
SETTINGS ttl_only_drop_parts = 1, non_replicated_deduplication_window = 1000;

-- Saatlik özetler (dashboard ve raporlar). Ham loglardan bağımsız, daha uzun
-- saklanabilir (varsayılan 365 gün). Materialized view'lar API kullanıcısının
-- yetkisiyle çalışır (SQL SECURITY DEFINER): düğüm kullanıcısının yalnızca
-- dns_log'a INSERT yetkisi vardır.

-- Genel sayaçlar: zaman serisi, engellenen oranı, kategori dağılımı, gecikme.
CREATE TABLE IF NOT EXISTS dns_hourly
(
    hour           DateTime('UTC'),
    node           LowCardinality(String),
    action         Enum8('allow' = 1, 'block' = 2),
    reason         LowCardinality(String),
    category       LowCardinality(String),
    policy_id      UInt32,
    queries        UInt64,
    latency_ms_sum UInt64
)
ENGINE = SummingMergeTree
PARTITION BY toYYYYMM(hour)
ORDER BY (hour, node, action, reason, category, policy_id)
TTL hour + toIntervalDay(365)
SETTINGS non_replicated_deduplication_window = 1000;

CREATE MATERIALIZED VIEW IF NOT EXISTS dns_hourly_mv TO dns_hourly
DEFINER = CURRENT_USER SQL SECURITY DEFINER
AS SELECT
    toStartOfHour(ts) AS hour, node, action, reason, category, policy_id,
    count() AS queries, sum(latency_ms) AS latency_ms_sum
FROM dns_log
GROUP BY hour, node, action, reason, category, policy_id;

-- İstemci/kullanıcı/grup bazlı sayaçlar: en aktif kullanıcılar, kullanıcı ve
-- grup raporları.
CREATE TABLE IF NOT EXISTS dns_clients_hourly
(
    hour      DateTime('UTC'),
    username  LowCardinality(String),
    client_ip IPv6,
    grp       LowCardinality(String),
    action    Enum8('allow' = 1, 'block' = 2),
    category  LowCardinality(String),
    queries   UInt64
)
ENGINE = SummingMergeTree
PARTITION BY toYYYYMM(hour)
ORDER BY (hour, username, client_ip, grp, action, category)
TTL hour + toIntervalDay(365)
SETTINGS non_replicated_deduplication_window = 1000;

CREATE MATERIALIZED VIEW IF NOT EXISTS dns_clients_hourly_mv TO dns_clients_hourly
DEFINER = CURRENT_USER SQL SECURITY DEFINER
AS SELECT
    toStartOfHour(ts) AS hour, username, client_ip, grp, action, category,
    count() AS queries
FROM dns_log
GROUP BY hour, username, client_ip, grp, action, category;

-- Engellenen domainler: en çok engellenenler, kullanıcı bazında engeller.
CREATE TABLE IF NOT EXISTS dns_blocked_hourly
(
    hour      DateTime('UTC'),
    qname     String,
    category  LowCardinality(String),
    username  LowCardinality(String),
    client_ip IPv6,
    queries   UInt64
)
ENGINE = SummingMergeTree
PARTITION BY toYYYYMM(hour)
ORDER BY (hour, category, qname, username, client_ip)
TTL hour + toIntervalDay(365)
SETTINGS non_replicated_deduplication_window = 1000;

CREATE MATERIALIZED VIEW IF NOT EXISTS dns_blocked_hourly_mv TO dns_blocked_hourly
DEFINER = CURRENT_USER SQL SECURITY DEFINER
AS SELECT
    toStartOfHour(ts) AS hour, qname, category, username, client_ip,
    count() AS queries
FROM dns_log
WHERE action = 'block'
GROUP BY hour, qname, category, username, client_ip;
