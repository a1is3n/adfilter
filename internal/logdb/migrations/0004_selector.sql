-- Kuralın eşleşen seçicisi ("group:Destek_Bilgi", "subnet:10.0.5.0/24");
-- varsayılan politikada ve eski düğümlerin satırlarında boş.
ALTER TABLE dns_log ADD COLUMN IF NOT EXISTS selector LowCardinality(String) DEFAULT '' AFTER rule_id;
