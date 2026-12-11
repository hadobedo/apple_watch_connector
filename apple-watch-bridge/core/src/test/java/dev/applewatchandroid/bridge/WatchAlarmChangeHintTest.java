package dev.applewatchandroid.bridge;

import static org.junit.Assert.assertFalse;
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
