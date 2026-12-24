-- Additive migration: add terminal 'dead_letter' status to notification_outbox
-- so permanently failing or retry-exhausted deliveries leave the retry queue.

ALTER TABLE notification_outbox
    DROP CONSTRAINT IF EXISTS notification_outbox_status_check;

ALTER TABLE notification_outbox
    ADD CONSTRAINT notification_outbox_status_check
        CHECK (status IN ('pending', 'delivering', 'delivered', 'failed', 'dead_letter'));
