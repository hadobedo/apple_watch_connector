package dev.applewatchandroid.bridge;

import java.nio.charset.StandardCharsets;

/**
 * Watch-side alarm change signal. When alarms change on the Watch (toggle, edit, fire, snooze),
 * watchOS pushes an NPSUserDefaultsBackupMsg (preferences sync, protobuf type 2) for the
 * {@code com.apple.mobiletimerd} domain carrying the {@code MTAlarms} key. The helper only needs
 * to know that this happened: it reads the domain and key names, never the values, and tells the
 * app with a payload-free line so the regular alarm sync can run.
 */
final class WatchAlarmChangeHint {
    static final String LINE = "BRIDGE_WATCH_ALARMS_CHANGED_V1";
    static final String DOMAIN = "com.apple.mobiletimerd";
    static final String ALARMS_KEY = "MTAlarms";

    private WatchAlarmChangeHint() {}

    /** True for an inbound alarm backup. Malformed payloads are ignored (false). */
    static boolean isAlarmBackup(String topic, int protobufType, boolean response, byte[] payload) {
        if (response
                || protobufType != PairedSyncCodec.PROTOBUF_TYPE_USER_DEFAULT_BACKUP
                || !PairedSyncCodec.isService(topic)
                || payload == null) return false;
        try {
            return carriesAlarms(payload);
        } catch (IllegalArgumentException malformed) {
            return false;
        }
    }

    /** Backup schema: container=1, domain=2, repeated key=3 (key: name=1, value=2, set=3). */
    static boolean carriesAlarms(byte[] payload) {
        boolean domain = false, alarms = false;
        int[] at = {0};
        while (at[0] < payload.length) {
            long tag = varint(payload, at);
            int field = (int) (tag >>> 3), wire = (int) (tag & 7);
            if (wire != 2) {
                skip(payload, at, wire);
                continue;
            }
            int length = length(payload, at), start = at[0];
            at[0] += length;
            if (field == 2) domain = DOMAIN.equals(new String(payload, start, length, StandardCharsets.UTF_8));
            else if (field == 3 && !alarms) alarms = keyNamed(payload, start, start + length, ALARMS_KEY);
        }
        return domain && alarms;
    }

    private static boolean keyNamed(byte[] payload, int start, int end, String name) {
        int[] at = {start};
        while (at[0] < end) {
            long tag = varint(payload, at);
            int field = (int) (tag >>> 3), wire = (int) (tag & 7);
            if (wire != 2) {
                skip(payload, at, wire);
                continue;
            }
            int length = length(payload, at), from = at[0];
            at[0] += length;
            if (at[0] > end) throw new IllegalArgumentException("Truncated key");
            if (field == 1) return name.equals(new String(payload, from, length, StandardCharsets.UTF_8));
        }
        return false;
    }

    private static int length(byte[] payload, int[] at) {
        long length = varint(payload, at);
        if (length < 0 || length > payload.length - at[0]) throw new IllegalArgumentException("Truncated field");
        return (int) length;
    }

    private static void skip(byte[] payload, int[] at, int wire) {
        switch (wire) {
            case 0 -> varint(payload, at);
            case 1 -> advance(payload, at, 8);
            case 5 -> advance(payload, at, 4);
            default -> throw new IllegalArgumentException("Unsupported wire type");
        }
    }

    private static void advance(byte[] payload, int[] at, int count) {
        if (payload.length - at[0] < count) throw new IllegalArgumentException("Truncated field");
        at[0] += count;
    }

    private static long varint(byte[] payload, int[] at) {
        long value = 0;
        for (int shift = 0; shift < 64; shift += 7) {
            if (at[0] >= payload.length) throw new IllegalArgumentException("Truncated varint");
            int next = payload[at[0]++] & 0xff;
            value |= (long) (next & 0x7f) << shift;
            if ((next & 0x80) == 0) return value;
        }
        throw new IllegalArgumentException("Oversized varint");
    }
}
