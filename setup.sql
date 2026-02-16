-- setup.sql
-- Run once with:  psql -h localhost -U youruser -d yourdb -f setup.sql

CREATE TABLE IF NOT EXISTS users (
    id              SERIAL          PRIMARY KEY,
    username        VARCHAR(50)     UNIQUE NOT NULL,
    password_hash   VARCHAR(255)    NOT NULL,
    role            VARCHAR(20)     NOT NULL DEFAULT 'user',
    created_at      TIMESTAMPTZ     DEFAULT NOW(),
    last_login      TIMESTAMPTZ,
    
    CONSTRAINT valid_role CHECK (role IN ('user', 'admin', 'readonly'))
);

CREATE INDEX IF NOT EXISTS idx_users_username ON users(username);

COMMENT ON TABLE users IS 'Central authentication table for local auth server';