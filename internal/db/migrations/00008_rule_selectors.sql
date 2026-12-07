-- +goose Up
-- Bir kurala birden çok seçici: [{"type", "value", "sid"}]. selector_type,
-- selector ve sid temsilci seçicinin (ilk; kilitli kuralda ilk ip/subnet)
-- kopyası olarak kalır: önceki API sürümü bu veritabanında çalışabilsin.
-- Önceki sürümün yazdığı satırda selectors boş veya temsilciyle uyuşmaz;
-- o durumda tek seçici alanları geçerlidir.
ALTER TABLE rules ADD COLUMN selectors jsonb NOT NULL DEFAULT '[]';
UPDATE rules SET selectors = jsonb_build_array(jsonb_build_object('type', selector_type, 'value', selector, 'sid', sid));
-- Kilitli kuralda kullanıcı/grup seçicisi de olabilir (kilit ağ seçicilerine uygulanır).
ALTER TABLE rules DROP CONSTRAINT rules_check;

-- +goose Down
ALTER TABLE rules DROP COLUMN selectors;
ALTER TABLE rules ADD CONSTRAINT rules_check CHECK (NOT locked OR selector_type IN ('ip', 'subnet'));
