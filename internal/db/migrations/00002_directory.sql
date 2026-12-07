-- +goose Up
-- Kullanıcıların LDAP'tan son başarıyla okunan kimlik bilgileri. LDAP'a
-- ulaşılamadığında heartbeat'ler bu "son bilinen" gruplarla (en fazla
-- yapılandırılan süre kadar eski) devam eder; API yeniden başlasa da korunur.
CREATE TABLE directory_users (
    username   text        PRIMARY KEY, -- normalleştirilmiş sAMAccountName
    user_sid   text        NOT NULL DEFAULT '',
    groups     jsonb       NOT NULL DEFAULT '[]',
    fetched_at timestamptz NOT NULL
);

-- +goose Down
DROP TABLE directory_users;
