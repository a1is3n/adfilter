-- +goose Up
-- Yalnızca beyaz liste (varsayılan engel): beyaz listede olmayan her ad
-- politikanın engelleme cevabıyla engellenir.
ALTER TABLE policies ADD COLUMN allowlist_only boolean NOT NULL DEFAULT false;

-- +goose Down
ALTER TABLE policies DROP COLUMN allowlist_only;
