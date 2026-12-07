-- +goose Up
-- RADIUS (hotspot) oturumlarının kişileri. username RADIUS kullanıcı adıdır
-- (T.C. kimlik no veya yabancı misafirde y12345); sessions ve dns_log'da da
-- tam hâliyle durur (5651). Panel adı ve maskeli kullanıcı adını buradan
-- gösterir; id, tam kullanıcı adını açmak (audit'li) için kullanılır. Kayıt
-- oturum bitince kalır (raporlar için), log saklama süresinden sonra silinir.
CREATE TABLE radius_people (
    id           bigserial PRIMARY KEY,
    username     text NOT NULL UNIQUE,
    display_name text NOT NULL DEFAULT '',
    groups       jsonb NOT NULL DEFAULT '[]',
    last_seen    timestamptz NOT NULL,
    created_at   timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX radius_people_last_seen ON radius_people (last_seen);

-- +goose Down
DROP TABLE radius_people;
