package dev.applewatchandroid.bridge;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import org.junit.Test;

public class WatchAlarmChangeHintTest {
    private static final String TOPIC = PairedSyncCodec.PREFERRED_SERVICE;
    private static final int BACKUP = PairedSyncCodec.PROTOBUF_TYPE_USER_DEFAULT_BACKUP;

    @Test public void alarmBackupIsRecognisedWithoutReadingValues() {
        byte[] backup = backup(WatchAlarmChangeHint.DOMAIN, "MTAlarmStorageVersion", "MTAlarmModifiedDate", "MTAlarms");
        assertTrue(WatchAlarmChangeHint.isAlarmBackup(TOPIC, BACKUP, false, backup));
    }

    @Test public void otherDomainsKeysTypesAndResponsesAreIgnored() {
        assertFalse(WatchAlarmChangeHint.isAlarmBackup(TOPIC, BACKUP, false,
                backup("com.apple.mediaexperience", "MTAlarms")));
        assertFalse(WatchAlarmChangeHint.isAlarmBackup(TOPIC, BACKUP, false,
                backup(WatchAlarmChangeHint.DOMAIN, "MTTimers")));
        byte[] alarms = backup(WatchAlarmChangeHint.DOMAIN, "MTAlarms");
        assertFalse(WatchAlarmChangeHint.isAlarmBackup(TOPIC, PairedSyncCodec.PROTOBUF_TYPE_USER_DEFAULTS, false, alarms));
        assertFalse(WatchAlarmChangeHint.isAlarmBackup(TOPIC, BACKUP, true, alarms));
        assertFalse(WatchAlarmChangeHint.isAlarmBackup("com.apple.private.alloy.siri.device", BACKUP, false, alarms));
        assertFalse(WatchAlarmChangeHint.isAlarmBackup(TOPIC, BACKUP, false, null));
    }

    @Test public void malformedPayloadsAreIgnored() {
        byte[] alarms = backup(WatchAlarmChangeHint.DOMAIN, "MTAlarms");
        for (int cut = 1; cut < alarms.length; cut++) {
            byte[] truncated = java.util.Arrays.copyOf(alarms, cut);
            WatchAlarmChangeHint.isAlarmBackup(TOPIC, BACKUP, false, truncated); // must not throw
        }
        assertFalse(WatchAlarmChangeHint.isAlarmBackup(TOPIC, BACKUP, false, new byte[] {(byte) 0x12, (byte) 0x7f}));
        assertFalse(WatchAlarmChangeHint.isAlarmBackup(TOPIC, BACKUP, false, new byte[] {(byte) 0x13}));
    }

    private static final String ID = "581C129D-0000-4000-8000-000000000001";
    private static final long NOW = 1_797_018_259_000L;

    private static AppleBinaryPropertyList.CocoaDate date(long millis) {
        return new AppleBinaryPropertyList.CocoaDate((millis - 978_307_200_000L) / 1000.0);
    }

    private static byte[] alarmsBackup(java.util.List<java.util.Map<String, Object>> alarms) {
        byte[] plist = AppleBinaryPropertyList.encode(java.util.Map.of("MTAlarms", alarms, "MTSleepAlarms", java.util.List.of()));
        var out = new ByteArrayOutputStream();
        field(out, 2, WatchAlarmChangeHint.DOMAIN.getBytes(StandardCharsets.UTF_8));
        var entry = new ByteArrayOutputStream();
        field(entry, 1, "MTAlarms".getBytes(StandardCharsets.UTF_8));
        field(entry, 2, plist);
        field(out, 3, entry.toByteArray());
        return out.toByteArray();
    }

    @Test public void recentWatchSnoozeIsReportedWithoutLabelsOrTimes() {
        var snoozed = new java.util.HashMap<String, Object>();
        snoozed.put("MTAlarmID", ID.toLowerCase(java.util.Locale.ROOT));
        snoozed.put("MTAlarmTitle", "private label");
        snoozed.put("MTAlarmHour", 14);
        snoozed.put("MTAlarmFireDate", date(NOW - 16_000));
        snoozed.put("MTAlarmSnoozeFireDate", date(NOW + 540_000));
        snoozed.put("MTAlarmLastModifiedDate", date(NOW - 100));
        var old = new java.util.HashMap<String, Object>();
        old.put("MTAlarmID", "7A233FFF-0000-4000-8000-000000000002");
        old.put("MTAlarmDismissDate", date(NOW - 3_600_000));
        old.put("MTAlarmLastModifiedDate", date(NOW - 3_600_000));
        var events = WatchAlarmChangeHint.events(TOPIC, BACKUP, false, alarmsBackup(java.util.List.of(
                // watchOS wraps each archived alarm in a single "$MTAlarm" entry.
                java.util.Map.of("$MTAlarm", snoozed), java.util.Map.of("$MTAlarm", old))), NOW);
        assertEquals(1, events.size());
        var event = events.get(0);
        assertEquals(ID, event.id());
        assertEquals(NOW + 540_000, event.snoozeUntil(), 1);
        assertEquals(0, event.dismissedAt());
        assertTrue(event.matches("x-apple-clock:alarm?id=" + ID.toLowerCase(java.util.Locale.ROOT)));
        assertFalse(event.matches("x-apple-clock:alarm?id=7A233FFF-0000-4000-8000-000000000002"));
        String line = WatchAlarmChangeHint.line(events);
        assertFalse(line.contains("private"));
        assertEquals(events, WatchAlarmChangeHint.parseLine(line));
    }

    @Test public void hintLinesAreStrict() {
        assertEquals(java.util.List.of(), WatchAlarmChangeHint.parseLine(WatchAlarmChangeHint.LINE));
        assertEquals(WatchAlarmChangeHint.LINE, WatchAlarmChangeHint.line(java.util.List.of()));
        assertNull(WatchAlarmChangeHint.parseLine(WatchAlarmChangeHint.LINE + ":not,an,event"));
        assertNull(WatchAlarmChangeHint.parseLine(WatchAlarmChangeHint.LINE + ":" + ID + ",1,2"));
        assertNull(WatchAlarmChangeHint.parseLine(WatchAlarmChangeHint.LINE + ":" + ID + ",-1,0,5"));
        assertNull(WatchAlarmChangeHint.parseLine("SOMETHING_ELSE"));
    }

    private static byte[] backup(String domain, String... keys) {
        var out = new ByteArrayOutputStream();
        out.write(0x08); // container=1 varint
        out.write(0x01);
        field(out, 2, domain.getBytes(StandardCharsets.UTF_8));
        for (String key : keys) {
            var entry = new ByteArrayOutputStream();
            field(entry, 1, key.getBytes(StandardCharsets.UTF_8));
            field(entry, 2, new byte[] {1, 2, 3});
            entry.write(0x18); // set=3 varint
            entry.write(0x01);
            field(out, 3, entry.toByteArray());
        }
        return out.toByteArray();
    }

    private static void field(ByteArrayOutputStream out, int number, byte[] value) {
        out.write(number << 3 | 2);
        int length = value.length;
        while (length >= 0x80) {
            out.write(length & 0x7f | 0x80);
            length >>>= 7;
        }
        out.write(length);
        out.writeBytes(value);
    }
}
