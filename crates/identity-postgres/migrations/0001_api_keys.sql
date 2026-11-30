CREATE TABLE api_keys (
    key_id TEXT NOT NULL,
    account TEXT NOT NULL,
    hash TEXT NOT NULL,
    prefix TEXT NOT NULL,
    status TEXT NOT NULL,
    created_at BIGINT NOT NULL,
    CONSTRAINT api_keys_pkey PRIMARY KEY (key_id),
    CONSTRAINT api_keys_hash_key UNIQUE (hash),
    CONSTRAINT api_keys_status_check CHECK (status IN ('active', 'revoked', 'disabled')),
    CONSTRAINT api_keys_created_at_check CHECK (created_at >= 0)
);
