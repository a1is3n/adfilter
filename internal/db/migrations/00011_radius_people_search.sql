-- +goose Up
-- Sorgu logunda RADIUS kişisi araması: ad soyadın bir parçası (Türkçe büyük/
-- küçük harf duyarsız) ve kullanıcı adının son 4 hanesi.
--
-- adfilter_fold yerel ayardan (lc_ctype) bağımsızdır: büyük harfleri tabloyla
-- küçültür; I, İ ve ı üçü de "i" olur (noktalı/noktasız ayrımı aramada
-- yapılmaz; "IVAN" da "ivan" ile bulunur). Go tarafındaki store.FoldName
-- aynı tabloyu uygular; ikisi birlikte değişmeli.
CREATE EXTENSION IF NOT EXISTS pg_trgm;

-- +goose StatementBegin
CREATE FUNCTION adfilter_fold(s text) RETURNS text
LANGUAGE sql IMMUTABLE STRICT PARALLEL SAFE
AS $$ SELECT translate(s, 'ABCDEFGHIJKLMNOPQRSTUVWXYZİıÖÜŞÇĞÂÎÛ', 'abcdefghijklmnopqrstuvwxyziiöüşçğâîû') $$;
-- +goose StatementEnd

ALTER TABLE radius_people ADD COLUMN name_fold text NOT NULL
    GENERATED ALWAYS AS (adfilter_fold(display_name)) STORED;
CREATE INDEX radius_people_name_trgm ON radius_people USING gin (name_fold gin_trgm_ops);
CREATE INDEX radius_people_last4 ON radius_people (right(username, 4));

-- +goose Down
DROP INDEX radius_people_last4;
DROP INDEX radius_people_name_trgm;
ALTER TABLE radius_people DROP COLUMN name_fold;
DROP FUNCTION adfilter_fold(text);
