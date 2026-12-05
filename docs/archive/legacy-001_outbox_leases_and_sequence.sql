-- HISTORICAL REFERENCE ONLY. Do not run for new upgrades; use `alembic upgrade head`.
\set ON_ERROR_STOP on
BEGIN;

DO $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM voice_events
        GROUP BY tenant_id, conversation_id, sequence_no
        HAVING count(*) > 1
    ) THEN
        RAISE EXCEPTION 'duplicate tenant/conversation/sequence rows exist; resolve them before migration';
    END IF;
END $$;

ALTER TABLE outbox_records
    ADD COLUMN IF NOT EXISTS status VARCHAR(16) NOT NULL DEFAULT 'pending',
    ADD COLUMN IF NOT EXISTS claim_token VARCHAR(36),
    ADD COLUMN IF NOT EXISTS claimed_until TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS attempt_count INTEGER NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS expired_claim_count INTEGER NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS last_error TEXT;

UPDATE outbox_records
SET status = 'published'
WHERE published_at IS NOT NULL AND status = 'pending';

-- Old attempt_count included claims, including temporary outages. Reset undelivered
-- counters during this stopped-worker upgrade; replay can produce duplicates.
UPDATE outbox_records
SET status = 'pending', claim_token = NULL, claimed_until = NULL,
    attempt_count = 0, expired_claim_count = 0
WHERE status = 'claimed';
UPDATE outbox_records SET attempt_count = 0 WHERE status = 'pending';

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'uq_voice_events_conversation_sequence'
          AND conrelid = 'voice_events'::regclass
    ) THEN
        ALTER TABLE voice_events
            ADD CONSTRAINT uq_voice_events_conversation_sequence
            UNIQUE (tenant_id, conversation_id, sequence_no);
    END IF;
END $$;

DROP INDEX IF EXISTS ix_outbox_claimable;
DROP INDEX IF EXISTS ix_outbox_records_status;
CREATE INDEX IF NOT EXISTS ix_outbox_pending_id
    ON outbox_records (id) WHERE status = 'pending';
CREATE INDEX IF NOT EXISTS ix_outbox_claimed_deadline_id
    ON outbox_records (claimed_until, id) WHERE status = 'claimed';
CREATE INDEX IF NOT EXISTS ix_outbox_failed_id
    ON outbox_records (id) WHERE status = 'failed';
CREATE INDEX IF NOT EXISTS ix_outbox_published_at_id
    ON outbox_records (published_at, id) WHERE status = 'published';

COMMIT;
