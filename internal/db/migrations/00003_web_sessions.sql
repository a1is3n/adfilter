-- +goose Up
-- Web arayüzü oturumları. Çerezdeki rastgele kimliğin yalnızca SHA-256 özeti
-- saklanır. Oturum mutlak süre (expires_at) veya hareketsizlik (last_seen)
-- dolunca geçersizdir; kullanıcının grupları checked_at'ten itibaren grup
-- cache süresi geçince yeniden denetlenir.
CREATE TABLE web_sessions (
    id_hash      bytea       PRIMARY KEY,
    username     text        NOT NULL,
    user_sid     text        NOT NULL,
    display_name text        NOT NULL DEFAULT '',
    permissions  text[]      NOT NULL,
    method       text        NOT NULL CHECK (method IN ('form', 'sso')),
    csrf_token   text        NOT NULL,
    remote_addr  text        NOT NULL,
    user_agent   text        NOT NULL DEFAULT '',
    created_at   timestamptz NOT NULL DEFAULT now(),
    last_seen    timestamptz NOT NULL DEFAULT now(),
    checked_at   timestamptz NOT NULL DEFAULT now(),
    expires_at   timestamptz NOT NULL
);
CREATE INDEX web_sessions_expires_idx ON web_sessions (expires_at);
CREATE INDEX web_sessions_user_idx ON web_sessions (user_sid);

-- +goose Down
DROP TABLE web_sessions;
