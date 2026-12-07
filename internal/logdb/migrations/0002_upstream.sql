-- Koşullu yönlendirmeyle sorulan DNS sunucuları (match_kind = forwarded;
-- "ip:port", virgülle ayrılmış). Eski düğümler bu alanı göndermez.
ALTER TABLE dns_log ADD COLUMN IF NOT EXISTS upstream LowCardinality(String) DEFAULT '' AFTER cname;
