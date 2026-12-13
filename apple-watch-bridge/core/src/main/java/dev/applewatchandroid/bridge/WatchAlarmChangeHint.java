package dev.applewatchandroid.bridge;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;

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
    /** Only recent Watch actions are relayed; older snooze/dismiss dates are history. */
    static final long RECENT_MS = 5 * 60_000L;
    private static final long COCOA_EPOCH_MS = 978_307_200_000L;
    private static final int MAX_EVENTS = 16;

    /** A recent Watch alarm action: snooze end and dismissal time (0 when absent), epoch ms. */
    record Event(String id, long snoozeUntil, long dismissedAt, long modifiedAt) {
        Event {
            if (id == null || !id.matches("[0-9A-F]{8}(?:-[0-9A-F]{4}){3}-[0-9A-F]{12}")
                    || snoozeUntil < 0 || dismissedAt < 0 || modifiedAt <= 0)
                throw new IllegalArgumentException("Invalid Watch alarm event");
        }

        /** Same identifier form as the Siri alarm intents ("x-apple-clock:alarm?id=UUID"). */
        boolean matches(String watchIdentifier) {
            return watchIdentifier != null
                    && watchIdentifier.toUpperCase(Locale.ROOT).endsWith("?ID=" + id);
        }
    }

    private WatchAlarmChangeHint() {}

    /** True for an inbound alarm backup. Malformed payloads are ignored (false). */
    static boolean isAlarmBackup(String topic, int protobufType, boolean response, byte[] payload) {
        return events(topic, protobufType, response, payload, Long.MAX_VALUE) != null;
    }

    /**
     * Recent snooze/dismiss actions in an inbound alarm backup, or null when this is not one.
     * Reads only alarm identifiers and dates; labels and times are never decoded into output.
     */
    static List<Event> events(String topic, int protobufType, boolean response, byte[] payload, long now) {
        if (response
                || protobufType != PairedSyncCodec.PROTOBUF_TYPE_USER_DEFAULT_BACKUP
                || !PairedSyncCodec.isService(topic)
                || payload == null) return null;
        try {
            byte[] alarms = alarmsValue(payload);
            if (alarms == null) return null;
            if (now == Long.MAX_VALUE) return List.of();
            return recentEvents(alarms, now);
        } catch (IllegalArgumentException malformed) {
            return null;
        }
    }

    /** Backup schema: container=1, domain=2, repeated key=3 (key: name=1, value=2, set=3). */
    static boolean carriesAlarms(byte[] payload) {
        return alarmsValue(payload) != null;
    }

    private static byte[] alarmsValue(byte[] payload) {
        boolean domain = false;
        byte[] alarms = null;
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
            else if (field == 3 && alarms == null) alarms = keyValue(payload, start, start + length, ALARMS_KEY);
        }
        return domain ? alarms : null;
    }

    private static List<Event> recentEvents(byte[] plist, long now) {
        var events = new ArrayList<Event>();
        if (plist.length == 0) return events;
        Object root = AppleBinaryPropertyList.decode(plist);
        if (!(root instanceof Map<?, ?> top) || !(top.get(ALARMS_KEY) instanceof List<?> alarms)) return events;
        for (Object item : alarms) {
            // watchOS archives each alarm as {"$MTAlarm": {...}}.
            if (item instanceof Map<?, ?> wrapper && wrapper.size() == 1 && wrapper.get("$MTAlarm") != null)
                item = wrapper.get("$MTAlarm");
            if (!(item instanceof Map<?, ?> alarm) || !(alarm.get("MTAlarmID") instanceof String id)) continue;
            long modified = millis(alarm.get("MTAlarmLastModifiedDate"));
            long snooze = millis(alarm.get("MTAlarmSnoozeFireDate"));
            long dismissed = millis(alarm.get("MTAlarmDismissDate"));
            if (modified <= 0 || Math.abs(now - modified) > RECENT_MS || snooze == 0 && dismissed == 0) continue;
            try {
                events.add(new Event(id.toUpperCase(Locale.ROOT), snooze, dismissed, modified));
            } catch (IllegalArgumentException foreign) {
                continue;
            }
            if (events.size() == MAX_EVENTS) break;
        }
        return events;
    }

    private static long millis(Object date) {
        if (!(date instanceof AppleBinaryPropertyList.CocoaDate cocoa)) return 0;
        long value = Math.round(cocoa.secondsSince2001() * 1000) + COCOA_EPOCH_MS;
        return value > 0 ? value : 0;
    }

    /** Helper-to-app line. Carries only identifiers and timestamps. */
    static String line(List<Event> events) {
        if (events == null || events.isEmpty()) return LINE;
        var out = new StringBuilder(LINE).append(':');
        for (int i = 0; i < events.size(); i++) {
            Event e = events.get(i);
            if (i > 0) out.append(';');
            out.append(e.id).append(',').append(e.snoozeUntil).append(',').append(e.dismissedAt)
                    .append(',').append(e.modifiedAt);
        }
        return out.toString();
    }

    /** Parses {@link #line}; null when the line is not a Watch alarm hint. */
    static List<Event> parseLine(String line) {
        if (LINE.equals(line)) return List.of();
        if (line == null || !line.startsWith(LINE + ":") || line.length() > 2048) return null;
        var events = new ArrayList<Event>();
        try {
            for (String row : line.substring(LINE.length() + 1).split(";", -1)) {
                String[] f = row.split(",", -1);
                if (f.length != 4 || events.size() == MAX_EVENTS) return null;
                events.add(new Event(f[0], Long.parseLong(f[1]), Long.parseLong(f[2]), Long.parseLong(f[3])));
            }
        } catch (IllegalArgumentException invalid) {
            return null;
        }
        return events;
    }

    private static byte[] keyValue(byte[] payload, int start, int end, String name) {
        int[] at = {start};
        boolean named = false;
        byte[] value = null;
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
            if (field == 1) named = name.equals(new String(payload, from, length, StandardCharsets.UTF_8));
            else if (field == 2) value = java.util.Arrays.copyOfRange(payload, from, from + length);
        }
        return named ? (value == null ? new byte[0] : value) : null;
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
