package dev.applewatchandroid.bridge;

import java.util.List;
import java.util.Map;
import org.junit.Test;
import static org.junit.Assert.*;

public final class NativeFindMyCompanionCodecTest {
    @Test public void answersActualWatchQueryWithNativeResponseSchema() throws Exception {
        byte[] request;
        try (var input = getClass().getResourceAsStream("/findmy/nearby-request-watch10.bplist")) {
            assertNotNull(input); request = input.readAllBytes();
        }
        byte[] original = request.clone();
        Map<?, ?> response = (Map<?, ?>) AppleBinaryPropertyList.decode(NativeFindMyCompanionCodec.reply(request));
        assertEquals(2L, response.get("T"));
        assertEquals(1L, response.get("V"));
        assertEquals(Map.of("connectedBeacons", List.of()),
                AppleBinaryPropertyList.decode((byte[]) response.get("P")));
        assertArrayEquals(original, request);
    }

    @Test public void neverAnswersKeyUpdatesResponsesOrUnknownVersions() {
        for (long type : new long[]{0, 2, 10}) {
            assertNull(NativeFindMyCompanionCodec.reply(envelope(type, 1, List.of(0L))));
        }
        assertNull(NativeFindMyCompanionCodec.reply(envelope(1, 2, List.of(0L))));
        assertNull(NativeFindMyCompanionCodec.reply(envelope(1, 1, List.of(1L))));
    }

    @Test public void rejectsMalformedOrOversizedQueries() {
        for (byte[] message : new byte[][]{new byte[0], new byte[8193],
                AppleBinaryPropertyList.encode(Map.of("T", 1L, "V", 1L)),
                AppleBinaryPropertyList.encode(Map.of("T", "1", "V", 1L, "P", new byte[]{1})),
                AppleBinaryPropertyList.encode(Map.of("T", 1L, "V", 1L, "P", new byte[]{1})),
                AppleBinaryPropertyList.encode(Map.of("T", 1L, "V", 1L, "P", new byte[4097]))}) {
            assertThrows(IllegalArgumentException.class, () -> NativeFindMyCompanionCodec.reply(message));
        }
        assertThrows(IllegalArgumentException.class, () -> NativeFindMyCompanionCodec.reply(null));
    }

    @Test public void repliesOnObservedDefaultClassCLane() {
        try (var message = new IdsExtensionFrame(java.util.UUID.randomUUID(), NativeFindMyCompanionCodec.TOPIC,
                IdsSocketPairCodec.COMMAND_DATA, -1, null, java.util.UUID.randomUUID(), false,
                0, NativeFindMyCompanionCodec.LANE_PRIORITY, new byte[0])) {
            assertEquals(IdsUtunConnectionName.PRIORITY_DEFAULT, message.lanePriority());
            assertEquals(0, message.protection());
        }
    }

    private byte[] envelope(long type, long version, Object payload) {
        return AppleBinaryPropertyList.encode(Map.of("T", type, "V", version,
                "P", AppleBinaryPropertyList.encode(payload)));
    }
}
