-- +goose Up
-- Art arda başarısız güncelleme sayısı (uyarılar için); başarıda sıfırlanır.
ALTER TABLE list_sources ADD COLUMN fail_count integer NOT NULL DEFAULT 0;

-- E-posta bildirim ayarları: SMTP sunucusu, uyarı ve rapor alıcıları,
-- zamanlanmış rapor. DNS düğümlerine gönderilmez (settings tablosundan ayrı;
-- SMTP parolası içerir ve API dışına hiç çıkmaz).
CREATE TABLE notify_settings (
    id               boolean     PRIMARY KEY DEFAULT true CHECK (id),
    data             jsonb       NOT NULL DEFAULT '{}',
    version          integer     NOT NULL DEFAULT 1,
    updated_at       timestamptz NOT NULL DEFAULT now(),
    report_last_sent timestamptz
);
INSERT INTO notify_settings DEFAULT VALUES;

-- Uyarıların durumu: aynı uyarı tekrar tekrar gönderilmesin, düzelince
-- "düzeldi" e-postası gitsin ve API yeniden başlasa da hatırlansın.
-- resolved_at NULL => sürüyor.
CREATE TABLE alerts (
    key                  text        PRIMARY KEY,
    kind                 text        NOT NULL,
    severity             text        NOT NULL DEFAULT 'warning' CHECK (severity IN ('warning', 'critical', 'info')),
    title                text        NOT NULL,
    detail               text        NOT NULL DEFAULT '',
    first_seen           timestamptz NOT NULL,
    last_seen            timestamptz NOT NULL,
    notified_at          timestamptz,
    resolved_at          timestamptz,
    resolved_notified_at timestamptz
);
CREATE INDEX alerts_open_idx ON alerts (resolved_at) WHERE resolved_at IS NULL;

-- +goose Down
DROP TABLE alerts;
DROP TABLE notify_settings;
ALTER TABLE list_sources DROP COLUMN fail_count;
