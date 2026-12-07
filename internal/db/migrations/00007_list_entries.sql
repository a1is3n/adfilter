-- +goose Up
-- Merkezi beyaz/kara liste: politikaların whitelist/blacklist sütunları tek
-- kaynağa taşınır. Kapsam:
--   all                       tüm politikalar (ileride açılacaklar dahil)
--   all_except_allowlist_only tüm politikalar, yalnızca beyaz liste modundakiler hariç
--   policies                  list_entry_policies'teki politikalar
-- Süresi dolan girdi (expires_at) API tarafından expired=true yapılır ve
-- snapshot'tan düşer; kayıt panelde görünmeye devam eder.
CREATE TABLE list_entries (
    id         serial      PRIMARY KEY,
    kind       text        NOT NULL CHECK (kind IN ('allow', 'block')),
    domain     text        NOT NULL CHECK (length(domain) > 0),
    scope      text        NOT NULL CHECK (scope IN ('all', 'all_except_allowlist_only', 'policies')),
    note       text        NOT NULL DEFAULT '',
    created_by text        NOT NULL DEFAULT '',
    expires_at timestamptz,
    expired    boolean     NOT NULL DEFAULT false,
    version    integer     NOT NULL DEFAULT 1,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX list_entries_expires_idx ON list_entries (expires_at) WHERE NOT expired AND expires_at IS NOT NULL;

CREATE TABLE list_entry_policies (
    entry_id  integer NOT NULL REFERENCES list_entries (id) ON DELETE CASCADE,
    policy_id integer NOT NULL REFERENCES policies (id) ON DELETE CASCADE,
    PRIMARY KEY (entry_id, policy_id)
);
CREATE INDEX list_entry_policies_policy_idx ON list_entry_policies (policy_id);

-- Mevcut politika listeleri: her domain, kapsamı o politika olan bir girdi olur.
-- +goose StatementBegin
DO $$
DECLARE
    r   record;
    eid integer;
BEGIN
    FOR r IN
        SELECT p.id AS policy_id, 'allow' AS kind, d.domain, d.ord
        FROM policies p, unnest(p.whitelist) WITH ORDINALITY AS d(domain, ord)
        UNION ALL
        SELECT p.id, 'block', d.domain, d.ord
        FROM policies p, unnest(p.blacklist) WITH ORDINALITY AS d(domain, ord)
        ORDER BY 1, 2, 4
    LOOP
        INSERT INTO list_entries (kind, domain, scope, note, created_by)
        VALUES (r.kind, r.domain, 'policies', 'Politikanın listesinden taşındı', 'migration')
        RETURNING id INTO eid;
        INSERT INTO list_entry_policies (entry_id, policy_id) VALUES (eid, r.policy_id);
    END LOOP;
    -- Düğümler girdi kimliklerini (log, simülasyon) yeni snapshot'la alır.
    PERFORM bump_state('policy', id::text) FROM policies;
END
$$;
-- +goose StatementEnd

ALTER TABLE policies DROP COLUMN whitelist, DROP COLUMN blacklist;

-- +goose Down
ALTER TABLE policies ADD COLUMN whitelist text[] NOT NULL DEFAULT '{}',
    ADD COLUMN blacklist text[] NOT NULL DEFAULT '{}';
-- Yalnızca tek politikaya bağlı, süresi dolmamış girdiler geri taşınabilir;
-- geniş kapsamlı girdiler kaybolur.
UPDATE policies p SET
    whitelist = COALESCE((SELECT array_agg(e.domain ORDER BY e.id) FROM list_entries e
        JOIN list_entry_policies lp ON lp.entry_id = e.id
        WHERE lp.policy_id = p.id AND e.kind = 'allow' AND e.scope = 'policies' AND NOT e.expired), '{}'),
    blacklist = COALESCE((SELECT array_agg(e.domain ORDER BY e.id) FROM list_entries e
        JOIN list_entry_policies lp ON lp.entry_id = e.id
        WHERE lp.policy_id = p.id AND e.kind = 'block' AND e.scope = 'policies' AND NOT e.expired), '{}');
DROP TABLE list_entry_policies, list_entries;
