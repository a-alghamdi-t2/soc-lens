-- depends: 0008.events-page
-- 12/17: each device's hardware from KSC's hardware inventory (SrvView "HWInvStorageSrvViewName").
-- A hardware record has no KSC device ID, so the collector matches it to a device by name; a name that fits
-- two devices is skipped. Kept when the device list is refreshed (the device upsert doesn't touch these).
ALTER TABLE devices
    ADD COLUMN serial_number    text,
    ADD COLUMN manufacturer     text,
    ADD COLUMN cpu              text,
    ADD COLUMN memory_mb        integer,
    ADD COLUMN disk_gb          integer,
    ADD COLUMN hardware_seen_at timestamptz;
COMMENT ON COLUMN devices.serial_number IS 'From KSC hardware inventory, matched by device name';
COMMENT ON COLUMN devices.hardware_seen_at IS 'When KSC last scanned this hardware (LastVisible)';
