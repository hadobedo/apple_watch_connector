package dev.applewatchandroid.bridge;

import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** Watch 21S71 nearby-beacon query; Android currently holds no accessory connections. */
final class NativeFindMyCompanionCodec {
    static final String TOPIC = "com.apple.private.alloy.fmd.local";

    static final int LANE_PRIORITY = 2;

    private NativeFindMyCompanionCodec() { }

    static byte[] reply(byte[] message) {
        Object envelope = null, request = null;
        byte[] body = null;
        try {
            if (message == null || message.length > 8192) throw malformed();
            envelope = AppleBinaryPropertyList.decode(message);
            if (!(envelope instanceof Map<?, ?> fields) || !fields.keySet().equals(Set.of("T", "V", "P"))
                    || !(fields.get("T") instanceof Long type)
                    || !(fields.get("V") instanceof Long version)) throw malformed();
            // Case 0 carries key updates; case 2 is a response. Neither is a query.
            if (type != 1 || version != 1) return null;
            if (!(fields.get("P") instanceof byte[] payload) || payload.length > 4096) throw malformed();
            request = AppleBinaryPropertyList.decode(payload);
            if (!List.of(0L).equals(request)) return null; // Native request observed on this Watch.
            // CompanionBeaconsWithYouResponse.connectedBeacons is [UUID: Date].
            // Swift 5.9 encodes dictionaries with UUID keys as alternating array entries.
            body = AppleBinaryPropertyList.encode(Map.of("connectedBeacons", List.of()));
            return AppleBinaryPropertyList.encode(Map.of("T", 2L, "V", 1L, "P", body));
        } finally {
            IdsMessageProtectionIdentity.wipeValues(envelope);
            IdsMessageProtectionIdentity.wipeValues(request);
            if (body != null) Arrays.fill(body, (byte) 0);
        }
    }

    private static IllegalArgumentException malformed() {
        return new IllegalArgumentException("Malformed native Find My companion message");
    }
}
