-- +goose Up
-- Durum sürümü: her yazma işlemi bump_state() ile artırır; DNS düğümleri bu
-- sürümden itibaren delta alır.
CREATE TABLE state (
    id      boolean PRIMARY KEY DEFAULT true CHECK (id),
    version bigint  NOT NULL DEFAULT 1
);
-- Sürüm 1'den başlar; düğümün gönderdiği 0 her zaman "durumum yok" demektir.
INSERT INTO state DEFAULT VALUES;

-- Değişiklik günlüğü: yalnızca varlık referansı tutulur; delta gönderilirken
-- varlığın güncel hâli okunur (yoksa silinmiş sayılır).
CREATE TABLE state_changes (
    version    bigint      PRIMARY KEY,
    entity     text        NOT NULL CHECK (entity IN ('settings', 'policy', 'rule', 'category', 'session')),
    entity_key text        NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE settings (
    id         boolean     PRIMARY KEY DEFAULT true CHECK (id),
    data       jsonb       NOT NULL,
    version    integer     NOT NULL DEFAULT 1,
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE categories (
    id              serial      PRIMARY KEY,
    name            text        NOT NULL UNIQUE CHECK (name ~ '^[a-z0-9][a-z0-9_-]{0,62}$'),
    description     text        NOT NULL DEFAULT '',
    builtin         boolean     NOT NULL DEFAULT false,
    sha256          text        NOT NULL DEFAULT '',
    domain_count    integer     NOT NULL DEFAULT 0,
    list_updated_at timestamptz,
    version         integer     NOT NULL DEFAULT 1,
    created_at      timestamptz NOT NULL DEFAULT now(),
    updated_at      timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE policies (
    id             serial      PRIMARY KEY,
    name           text        NOT NULL UNIQUE CHECK (length(trim(name)) > 0),
    block_response text        NOT NULL DEFAULT 'nxdomain' CHECK (block_response IN ('nxdomain', 'zero_ip', 'block_page')),
    safesearch     boolean     NOT NULL DEFAULT false,
    whitelist      text[]      NOT NULL DEFAULT '{}',
    blacklist      text[]      NOT NULL DEFAULT '{}',
    version        integer     NOT NULL DEFAULT 1,
    created_at     timestamptz NOT NULL DEFAULT now(),
    updated_at     timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE policy_categories (
    policy_id   integer NOT NULL REFERENCES policies (id) ON DELETE CASCADE,
    category_id integer NOT NULL REFERENCES categories (id) ON DELETE RESTRICT,
    PRIMARY KEY (policy_id, category_id)
);

CREATE TABLE rules (
    id            serial      PRIMARY KEY,
    selector_type text        NOT NULL CHECK (selector_type IN ('user', 'group', 'ip', 'subnet')),
    selector      text        NOT NULL,
    sid           text        NOT NULL DEFAULT '',
    policy_id     integer     NOT NULL REFERENCES policies (id) ON DELETE RESTRICT,
    priority      integer     NOT NULL,
    locked        boolean     NOT NULL DEFAULT false,
    enabled       boolean     NOT NULL DEFAULT true,
    schedule      jsonb,
    comment       text        NOT NULL DEFAULT '',
    version       integer     NOT NULL DEFAULT 1,
    created_at    timestamptz NOT NULL DEFAULT now(),
    updated_at    timestamptz NOT NULL DEFAULT now(),
    CHECK (NOT locked OR selector_type IN ('ip', 'subnet'))
);
CREATE INDEX rules_priority_idx ON rules (priority, id);

CREATE TABLE sessions (
    ip         inet        PRIMARY KEY,
    username   text        NOT NULL,
    user_sid   text        NOT NULL DEFAULT '',
    groups     jsonb       NOT NULL DEFAULT '[]',
    source     text        NOT NULL DEFAULT 'heartbeat',
    last_seen  timestamptz NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE audit_log (
    id          bigserial   PRIMARY KEY,
    ts          timestamptz NOT NULL DEFAULT now(),
    actor       text        NOT NULL,
    action      text        NOT NULL,
    entity      text        NOT NULL,
    entity_key  text        NOT NULL DEFAULT '',
    before      jsonb,
    after       jsonb,
    remote_addr text        NOT NULL DEFAULT ''
);
CREATE INDEX audit_log_ts_idx ON audit_log (ts DESC);

-- Düğüm token'ları: yalnızca SHA-256 özeti saklanır.
CREATE TABLE node_tokens (
    id           serial      PRIMARY KEY,
    name         text        NOT NULL UNIQUE CHECK (name ~ '^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$'),
    token_hash   bytea       NOT NULL,
    created_by   text        NOT NULL,
    created_at   timestamptz NOT NULL DEFAULT now(),
    revoked_at   timestamptz,
    last_seen_at timestamptz,
    last_version bigint      NOT NULL DEFAULT 0,
    last_addr    text        NOT NULL DEFAULT ''
);

-- +goose StatementBegin
CREATE FUNCTION bump_state(p_entity text, p_key text) RETURNS bigint AS $$
DECLARE
    v bigint;
BEGIN
    -- Satır kilidi yazıcıları sıraya sokar: sürümler commit sırasıyla artar.
    UPDATE state SET version = version + 1 RETURNING version INTO v;
    INSERT INTO state_changes (version, entity, entity_key) VALUES (v, p_entity, p_key);
    -- NOTIFY commit anında teslim edilir.
    PERFORM pg_notify('adfilter_state', v::text);
    RETURN v;
END
$$ LANGUAGE plpgsql;
-- +goose StatementEnd

-- Başlangıç verisi: varsayılan politika ve ayarlar. Yerleşik kategoriler
-- (doh-bypass) API açılışında senkronize edilir.
INSERT INTO policies (name) VALUES ('Varsayılan');
INSERT INTO settings (data) VALUES ('{
  "default_policy": 1,
  "timezone": "Europe/Istanbul",
  "block_ttl": 60,
  "exempt_domains": ["in-addr.arpa", "ip6.arpa"],
  "log_exempt": false,
  "session_ttl_seconds": 900
}');

-- +goose Down
DROP FUNCTION bump_state(text, text);
DROP TABLE node_tokens, audit_log, sessions, rules, policy_categories, policies,
    categories, settings, state_changes, state;
