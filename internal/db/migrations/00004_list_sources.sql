-- +goose Up
-- Kategori bazında engelleme cevabı: boş => politikadaki tip.
ALTER TABLE categories ADD COLUMN block_response text NOT NULL DEFAULT ''
    CHECK (block_response IN ('', 'nxdomain', 'zero_ip', 'block_page'));

-- Blocklist kaynakları: her kaynak bir kategorinin listesini besler.
-- status: new (hiç denenmedi), ok, error (son deneme başarısız, eski liste
-- kullanılıyor), pending (domain sayısı %50'den fazla düştüğü için
-- reddedildi; pending_sha "yine de uygula" ile uygulanabilir).
CREATE TABLE list_sources (
    id               serial      PRIMARY KEY,
    category_id      integer     NOT NULL UNIQUE REFERENCES categories (id) ON DELETE CASCADE,
    kind             text        NOT NULL CHECK (kind IN ('ut1', 'hagezi', 'url')),
    url              text        NOT NULL CHECK (url ~ '^https?://'),
    interval_seconds integer     NOT NULL CHECK (interval_seconds >= 900),
    enabled          boolean     NOT NULL DEFAULT true,
    etag             text        NOT NULL DEFAULT '',
    last_modified    text        NOT NULL DEFAULT '',
    last_attempt_at  timestamptz,
    last_success_at  timestamptz,
    last_error       text        NOT NULL DEFAULT '',
    status           text        NOT NULL DEFAULT 'new' CHECK (status IN ('new', 'ok', 'error', 'pending')),
    pending_sha      text        NOT NULL DEFAULT '',
    pending_count    integer     NOT NULL DEFAULT 0,
    pending_reason   text        NOT NULL DEFAULT '',
    version          integer     NOT NULL DEFAULT 1,
    created_at       timestamptz NOT NULL DEFAULT now(),
    updated_at       timestamptz NOT NULL DEFAULT now()
);

-- Varsayılan kaynaklar (bir kez). Listeler API açıldıktan sonra güncelleyici
-- tarafından indirilir; o zamana kadar kategoriler boştur.
INSERT INTO categories (name, description, block_response) VALUES
    ('adult',           'UT1: yetişkin içerik', ''),
    ('gambling',        'UT1: kumar', ''),
    ('malware',         'UT1: zararlı yazılım', 'zero_ip'),
    ('phishing',        'UT1: oltalama', 'zero_ip'),
    ('cryptojacking',   'UT1: tarayıcıda kripto madenciliği', 'zero_ip'),
    ('hacking',         'UT1: hacking', ''),
    ('warez',           'UT1: korsan yazılım', ''),
    ('drogue',          'UT1: uyuşturucu', ''),
    ('dating',          'UT1: arkadaşlık', ''),
    ('games',           'UT1: oyun', ''),
    ('social_networks', 'UT1: sosyal ağlar', ''),
    ('audio-video',     'UT1: ses ve video', ''),
    ('shopping',        'UT1: alışveriş', ''),
    ('vpn',             'UT1: VPN ve proxy', ''),
    ('redirector',      'UT1: yönlendiriciler (filtre atlatma)', ''),
    ('publicite',       'UT1: reklam', 'zero_ip'),
    ('agressif',        'UT1: saldırgan içerik', ''),
    ('hagezi-pro',      'Hagezi Pro: reklam ve izleme', 'zero_ip'),
    ('hagezi-tif',      'Hagezi Threat Intelligence Feeds: zararlı yazılım ve oltalama', 'zero_ip')
ON CONFLICT (name) DO NOTHING;

INSERT INTO list_sources (category_id, kind, url, interval_seconds)
SELECT c.id, 'ut1', 'https://dsi.ut-capitole.fr/blacklists/download/' || c.name || '.tar.gz', 86400
FROM categories c
WHERE c.name IN ('adult', 'gambling', 'malware', 'phishing', 'cryptojacking', 'hacking', 'warez', 'drogue',
                 'dating', 'games', 'social_networks', 'audio-video', 'shopping', 'vpn', 'redirector',
                 'publicite', 'agressif');

INSERT INTO list_sources (category_id, kind, url, interval_seconds)
SELECT id, 'hagezi', 'https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/pro-onlydomains.txt', 86400
FROM categories WHERE name = 'hagezi-pro';
INSERT INTO list_sources (category_id, kind, url, interval_seconds)
SELECT id, 'hagezi', 'https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/tif-onlydomains.txt', 21600
FROM categories WHERE name = 'hagezi-tif';

-- Yeni kategoriler DNS düğümlerine de gitsin.
SELECT bump_state('category', id::text) FROM categories
WHERE name IN ('adult', 'gambling', 'malware', 'phishing', 'cryptojacking', 'hacking', 'warez', 'drogue',
               'dating', 'games', 'social_networks', 'audio-video', 'shopping', 'vpn', 'redirector',
               'publicite', 'agressif', 'hagezi-pro', 'hagezi-tif');

-- +goose Down
DROP TABLE list_sources;
ALTER TABLE categories DROP COLUMN block_response;
