-- Allow SNMPv3 AES-192 / AES-256 Reeder (Cisco / Net-SNMP) key-extension privacy variants
-- alongside existing Blumenthal variants.
ALTER TABLE devices
    DROP CONSTRAINT IF EXISTS devices_snmp_v3_priv_protocol_check,
    ADD CONSTRAINT devices_snmp_v3_priv_protocol_check CHECK (
        snmp_v3_priv_protocol IS NULL
        OR snmp_v3_priv_protocol IN (
            'des',
            '3des',
            'aes128',
            'aes192',
            'aes192c',
            'aes256',
            'aes256c'
        )
    );
