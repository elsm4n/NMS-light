-- Additive lifecycle migration:
-- 1. Replace full unique constraint on devices.ip_address with a partial unique index
--    scoped to active (non-deleted) devices so soft-deleted IPs can be re-added or discovered.
-- 2. Add soft-delete support to alert_rules and webhook_endpoints so audit trails
--    (alerts, alert_events, notification_outbox) remain intact when resources are deleted.
-- 3. Add supporting indexes for paginated listing of active rules, webhooks, and outbox deliveries.

ALTER TABLE devices
    DROP CONSTRAINT IF EXISTS devices_ip_address_key;

CREATE UNIQUE INDEX IF NOT EXISTS devices_ip_address_active_uq
    ON devices (ip_address)
    WHERE deleted_at IS NULL;

ALTER TABLE alert_rules
    ADD COLUMN IF NOT EXISTS deleted_at TIMESTAMPTZ;

ALTER TABLE alert_rules
    ADD CONSTRAINT alert_rules_deleted_disabled_check
        CHECK (deleted_at IS NULL OR is_enabled = FALSE);

CREATE INDEX IF NOT EXISTS alert_rules_active_created_idx
    ON alert_rules (created_at DESC)
    WHERE deleted_at IS NULL;

ALTER TABLE webhook_endpoints
    ADD COLUMN IF NOT EXISTS deleted_at TIMESTAMPTZ;

ALTER TABLE webhook_endpoints
    ADD CONSTRAINT webhook_endpoints_deleted_disabled_check
        CHECK (deleted_at IS NULL OR is_enabled = FALSE);

CREATE INDEX IF NOT EXISTS webhook_endpoints_active_created_idx
    ON webhook_endpoints (created_at DESC)
    WHERE deleted_at IS NULL;

CREATE INDEX IF NOT EXISTS notification_outbox_created_idx
    ON notification_outbox (created_at DESC);
