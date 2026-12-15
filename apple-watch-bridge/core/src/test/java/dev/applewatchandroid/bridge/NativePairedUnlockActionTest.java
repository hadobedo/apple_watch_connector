package dev.applewatchandroid.bridge;

import org.junit.Test;
import static org.junit.Assert.*;

public final class NativePairedUnlockActionTest {
    @Test public void stateReadAndSetupPromptUseNativeSchema() {
        assertEquals(201, NativePairedUnlockAction.type(NativePairedUnlockAction.STATE_COMMAND));
        assertArrayEquals(new byte[0], NativePairedUnlockAction.payload(NativePairedUnlockAction.STATE_COMMAND));
        String numeric = NativePairedUnlockAction.setupPromptCommand(0);
        assertEquals(100, NativePairedUnlockAction.type(numeric));
        assertArrayEquals(new byte[]{8, 4}, NativePairedUnlockAction.payload(numeric));
        assertArrayEquals(new byte[]{8, 4, 16, 2},
                NativePairedUnlockAction.payload(NativePairedUnlockAction.setupPromptCommand(2)));
    }

    @Test public void rejectsOtherActionsAndMalformedCommands() {
        assertFalse(NativePairedUnlockAction.allows("PAIRED_UNLOCK_SETUP_PROMPT:3"));
        assertFalse(NativePairedUnlockAction.allows("PAIRED_UNLOCK_SETUP_PROMPT:"));
        assertFalse(NativePairedUnlockAction.allows("PAIRED_UNLOCK_SETUP_PROMPT:12"));
        assertFalse(NativePairedUnlockAction.allows(null));
        assertTrue(OperationalCommandPolicy.isAllowed(NativePairedUnlockAction.STATE_COMMAND));
        assertTrue(OperationalCommandPolicy.isAllowed(NativePairedUnlockAction.setupPromptCommand(0)));
    }

    @Test public void summaryShowsShapeWithoutBytes() {
        // 203: messageID 100, success false, errorData 3 bytes, passcodeState {1:1 2:0 4:1}
        byte[] reply = {8, 100, 16, 0, 26, 3, 'a', 'b', 'c', 34, 6, 8, 1, 16, 0, 32, 1};
        String summary = NativePairedUnlockAction.summary(reply);
        assertTrue(summary, summary.startsWith("1=100 2=0 3="));
        assertTrue(summary, summary.endsWith("4={1=1 2=0 4=1}"));
        assertEquals("empty", NativePairedUnlockAction.summary(new byte[0]));
        assertEquals("unparsed bytes=2", NativePairedUnlockAction.summary(new byte[]{(byte) 0xff, (byte) 0xff}));
    }
}
