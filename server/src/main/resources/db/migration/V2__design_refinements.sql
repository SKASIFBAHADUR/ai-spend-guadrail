-- V2: design refinements required by the approved low-level design.
-- V1__schema.sql is immutable; all schema evolution belongs here.

ALTER TABLE flight_quote
    ADD COLUMN agent_id UUID REFERENCES agent;

ALTER TABLE payment_transaction
    ADD COLUMN signing_key_id UUID REFERENCES agent_key,
    ADD COLUMN status_reason VARCHAR(50),
    ADD COLUMN resolved_by UUID REFERENCES app_user,
    ADD COLUMN resolved_at TIMESTAMPTZ,
    ADD COLUMN resolution_reason VARCHAR(500),
    ADD COLUMN provider_conflict BOOLEAN NOT NULL DEFAULT FALSE;

ALTER TABLE payment_transaction
    ADD CONSTRAINT ck_txn_state CHECK (
        (status = 'REJECTED') = (decision = 'REJECTED')
        AND reservation_status = CASE
            WHEN status = 'REJECTED' THEN 'NONE'
            WHEN status = 'SUCCEEDED' THEN 'COMMITTED'
            WHEN status IN ('DECLINED', 'CANCELLED') THEN 'RELEASED'
            ELSE 'HELD'
        END
    ),
    ADD CONSTRAINT ck_txn_approved_complete CHECK (
        status = 'REJECTED'
        OR (
            task_id IS NOT NULL
            AND authorization_id IS NOT NULL
            AND quote_id IS NOT NULL
            AND merchant_id IS NOT NULL
            AND amount_paise IS NOT NULL
        )
    ),
    ADD CONSTRAINT ck_txn_rejected_reason CHECK (
        status <> 'REJECTED' OR rejection_code IS NOT NULL
    );

CREATE INDEX ix_nonce_expiry ON used_nonce (expires_at);
CREATE INDEX ix_txn_stale ON payment_transaction (status, updated_at);
