-- +goose Up
-- Bir kurala birden çok zaman aralığı: [{"days", "start", "end"}]; herhangi
-- biri tutarsa kural etkin. schedule ilk aralığın kopyası olarak kalır:
-- önceki API sürümü bu veritabanında çalışabilsin. Önceki sürümün yazdığı
-- satırda schedules boş veya ilk aralık schedule ile uyuşmaz; o durumda
-- schedule geçerlidir.
ALTER TABLE rules ADD COLUMN schedules jsonb NOT NULL DEFAULT '[]';
UPDATE rules SET schedules = jsonb_build_array(schedule)
WHERE schedule IS NOT NULL AND schedule <> 'null'::jsonb;

-- +goose Down
ALTER TABLE rules DROP COLUMN schedules;
