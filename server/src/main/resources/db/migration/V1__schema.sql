
-- 1. Organization
CREATE TABLE organization (
    id UUID PRIMARY KEY,
    name VARCHAR(100) NOT NULL,
    budget_paise BIGINT NOT NULL,
    spent_paise BIGINT NOT NULL DEFAULT 0,
    reserved_paise BIGINT NOT NULL DEFAULT 0,
    merchant_policy JSONB NOT NULL DEFAULT '{}',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (
        spent_paise >= 0
        AND reserved_paise >= 0
        AND spent_paise + reserved_paise <= budget_paise
    )
);

-- 2. Application users
CREATE TABLE app_user (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organization,
    email VARCHAR(200) NOT NULL UNIQUE,
    password_hash VARCHAR(100) NOT NULL,
    role VARCHAR(10) NOT NULL CHECK (role IN ('ADMIN','USER')),
    active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 3. AI agents
CREATE TABLE agent (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organization,
    name VARCHAR(100) NOT NULL,
    status VARCHAR(10) NOT NULL CHECK (status IN ('ACTIVE','DISABLED')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (organization_id, name)
);

-- 4. Agent authentication keys
CREATE TABLE agent_key (
    id UUID PRIMARY KEY,
    agent_id UUID NOT NULL REFERENCES agent,
    public_key TEXT NOT NULL,
    status VARCHAR(10) NOT NULL CHECK (status IN ('ACTIVE','REVOKED')),
    expires_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX uq_agent_current_key
ON agent_key (agent_id)
WHERE status = 'ACTIVE' AND expires_at IS NULL;

-- 5. Merchants
CREATE TABLE merchant (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organization,
    code VARCHAR(20) NOT NULL,
    name VARCHAR(100) NOT NULL,
    category VARCHAR(30) NOT NULL,
    active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (organization_id, code)
);


-- 6. Tasks
CREATE TABLE task (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organization,
    owner_id UUID NOT NULL REFERENCES app_user,
    category VARCHAR(30) NOT NULL,
    operation VARCHAR(30) NOT NULL,
    origin VARCHAR(3) NOT NULL,
    destination VARCHAR(3) NOT NULL,
    travel_date DATE NOT NULL,
    budget_paise BIGINT NOT NULL CHECK (budget_paise > 0),
    spent_paise BIGINT NOT NULL DEFAULT 0,
    reserved_paise BIGINT NOT NULL DEFAULT 0,
    status VARCHAR(10) NOT NULL CHECK (status IN ('OPEN','CLOSED')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (origin <> destination),
    CHECK (
        spent_paise >= 0
        AND reserved_paise >= 0
        AND spent_paise + reserved_paise <= budget_paise
    )
);

CREATE INDEX ix_task_owner ON task (owner_id);


-- 7. Spend authorizations
CREATE TABLE spend_authorization (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organization,
    task_id UUID NOT NULL REFERENCES task,
    agent_id UUID NOT NULL REFERENCES agent,
    signed_payload TEXT NOT NULL,
    signature VARCHAR(200) NOT NULL,
    key_id VARCHAR(50) NOT NULL,
    max_paise BIGINT NOT NULL CHECK (max_paise > 0),
    spent_paise BIGINT NOT NULL DEFAULT 0,
    reserved_paise BIGINT NOT NULL DEFAULT 0,
    max_payments INT NOT NULL CHECK (max_payments BETWEEN 1 AND 10),
    slots_used INT NOT NULL DEFAULT 0,
    status VARCHAR(10) NOT NULL CHECK (status IN ('ACTIVE','REVOKED','EXPIRED')),
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (
        spent_paise >= 0
        AND reserved_paise >= 0
        AND spent_paise + reserved_paise <= max_paise
    ),
    CHECK (slots_used BETWEEN 0 AND max_payments)
);

CREATE UNIQUE INDEX uq_task_active_auth
ON spend_authorization (task_id)
WHERE status = 'ACTIVE';

CREATE INDEX ix_auth_agent ON spend_authorization (agent_id);


-- 8. Listings
CREATE TABLE listing (
    id UUID PRIMARY KEY,
    merchant_id UUID NOT NULL REFERENCES merchant,
    category VARCHAR(30) NOT NULL,
    origin VARCHAR(3) NOT NULL,
    destination VARCHAR(3) NOT NULL,
    travel_date DATE NOT NULL,
    price_paise BIGINT NOT NULL CHECK (price_paise > 0),
    note TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX ix_listing_search
ON listing (origin, destination, travel_date);


-- 9. Flight quotes
CREATE TABLE flight_quote (
    id UUID PRIMARY KEY,
    listing_id UUID NOT NULL REFERENCES listing,
    merchant_id UUID NOT NULL REFERENCES merchant,
    category VARCHAR(30) NOT NULL,
    origin VARCHAR(3) NOT NULL,
    destination VARCHAR(3) NOT NULL,
    travel_date DATE NOT NULL,
    price_paise BIGINT NOT NULL CHECK (price_paise > 0),
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);


-- 10. Payment transactions
CREATE TABLE payment_transaction (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organization,
    task_id UUID REFERENCES task,
    authorization_id UUID REFERENCES spend_authorization,
    agent_id UUID NOT NULL REFERENCES agent,
    quote_id UUID REFERENCES flight_quote,
    merchant_id UUID REFERENCES merchant,
    amount_paise BIGINT CHECK (amount_paise > 0),
    idempotency_key VARCHAR(64) NOT NULL,
    request_hash VARCHAR(64) NOT NULL,
    provider_reference VARCHAR(50) NOT NULL UNIQUE,
    decision VARCHAR(10) NOT NULL CHECK (decision IN ('APPROVED','REJECTED')),
    reservation_status VARCHAR(10) NOT NULL
        CHECK (reservation_status IN ('NONE','HELD','COMMITTED','RELEASED')),
    status VARCHAR(20) NOT NULL CHECK (status IN (
        'REJECTED','RESERVED','PROCESSING',
        'SUCCEEDED','DECLINED','CANCELLED','UNKNOWN','MANUAL_REVIEW'
    )),
    rejection_code VARCHAR(50),
    checks JSONB,
    status_check_count INT NOT NULL DEFAULT 0,
    next_check_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT uq_agent_key UNIQUE (agent_id, idempotency_key)
);

CREATE UNIQUE INDEX uq_quote_in_use
ON payment_transaction (quote_id)
WHERE status IN (
    'RESERVED','PROCESSING','UNKNOWN','MANUAL_REVIEW','SUCCEEDED'
);

CREATE INDEX ix_txn_due
ON payment_transaction (status, next_check_at);

CREATE INDEX ix_txn_task
ON payment_transaction (task_id);


-- 11. Payment attempts
CREATE TABLE payment_attempt (
    id UUID PRIMARY KEY,
    transaction_id UUID NOT NULL REFERENCES payment_transaction,
    kind VARCHAR(20) NOT NULL CHECK (kind IN ('SUBMIT','STATUS_CHECK')),
    outcome VARCHAR(10) NOT NULL CHECK (outcome IN ('SUCCESS','DECLINED','TIMEOUT','NOT_FOUND')),
    provider_reference VARCHAR(50) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX ix_attempt_txn ON payment_attempt (transaction_id);


-- 12. Mock provider payments
CREATE TABLE mock_provider_payment (
    reference VARCHAR(50) PRIMARY KEY,
    amount_paise BIGINT NOT NULL,
    merchant_code VARCHAR(20) NOT NULL,
    outcome VARCHAR(10) NOT NULL CHECK (outcome IN ('SUCCESS','DECLINED')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 13. Used nonces
CREATE TABLE used_nonce (
    agent_id UUID NOT NULL REFERENCES agent,
    nonce VARCHAR(32) NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (agent_id, nonce)
);

-- 14. Audit events
CREATE TABLE audit_event (
    seq BIGINT PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organization,
    event_type VARCHAR(50) NOT NULL,
    actor_type VARCHAR(20) NOT NULL,
    actor_id UUID,
    entity_id UUID,
    payload TEXT NOT NULL,
    prev_hash VARCHAR(64) NOT NULL,
    hash VARCHAR(64) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL
);


-- 15. Audit chain head
CREATE TABLE audit_chain_head (
    id SMALLINT PRIMARY KEY CHECK (id = 1),
    last_seq BIGINT NOT NULL,
    last_hash VARCHAR(64) NOT NULL
);

INSERT INTO audit_chain_head
VALUES (1, 0, repeat('0', 64));