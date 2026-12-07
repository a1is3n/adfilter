-- Kararı veren merkezi beyaz/kara liste girdisi (match_kind whitelist veya
-- blacklist); 0 => liste girdisi yok. Eski düğümler bu alanı göndermez.
ALTER TABLE dns_log ADD COLUMN IF NOT EXISTS list_entry UInt32 DEFAULT 0 AFTER rule_id;
