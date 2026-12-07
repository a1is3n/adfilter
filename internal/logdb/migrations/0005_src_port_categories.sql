-- İstemcinin kaynak portu ve taşıma protokolü (udp/tcp): NAT arkasındaki
-- istemciyi router'ın NAT kaydıyla (IPFIX) eşleştirmek için. Eski düğümlerin
-- satırlarında 0 ve boş.
ALTER TABLE dns_log ADD COLUMN IF NOT EXISTS src_port UInt16 DEFAULT 0 AFTER client_ip;
ALTER TABLE dns_log ADD COLUMN IF NOT EXISTS proto LowCardinality(String) DEFAULT '' AFTER src_port;
-- Adın (veya üst domainlerinin) bulunduğu tüm kategoriler; izinli sorgularda
-- da dolu. category engelleyen kategori olarak kalır.
ALTER TABLE dns_log ADD COLUMN IF NOT EXISTS categories Array(LowCardinality(String)) DEFAULT [] AFTER category;
