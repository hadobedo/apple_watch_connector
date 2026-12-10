package dev.applewatchandroid.bridge;

import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;

/** Private worker frames. The payload is opaque to the host. */
record IdsExtensionFrame(UUID epoch, String topic, int command, int type,
        UUID message, UUID responseTo, boolean expectsReply, int protection, int priority,
        byte[] payload, String systemName, String systemVersion, String buildVersion) implements AutoCloseable {
    static final String SEND = "IDS_EXTENSION_SEND_V1:";
    static final String RX = "IDS_EXTENSION_RX_V1:";
    static final String SUBSCRIBE = "IDS_EXTENSION_SUBSCRIBE_V1:";
    static final int RAW_OPEN = 256, RAW_DATA = 257, RAW_CLOSE = 258, RAW_READY = 259, RAW_ACK = 260;
    static final int MAX_PAYLOAD = 256 * 1024;
    static final int MAX_FRAME = MAX_PAYLOAD + 2048;

    IdsExtensionFrame(UUID epoch, String topic, int command, int type, UUID message, UUID responseTo,
            boolean expectsReply, int protection, int priority, byte[] payload) {
        this(epoch, topic, command, type, message, responseTo, expectsReply, protection, priority,
                payload, null, null, null);
    }

    IdsExtensionFrame {
        if (epoch == null || !validTopic(topic) || !validSelector(command, type)
                || protection < 0 || protection > 1 || priority < 0 || priority > 2
                || payload == null || payload.length > MAX_PAYLOAD) {
            throw new IllegalArgumentException("Invalid IDS extension frame");
        }
        payload = payload.clone();
    }

    int lanePriority() {
        return switch (priority) {
            case 0 -> IdsUtunConnectionName.PRIORITY_URGENT;
            case 1 -> IdsUtunConnectionName.PRIORITY_SYNC;
            case 2 -> IdsUtunConnectionName.PRIORITY_DEFAULT;
            default -> throw new IllegalStateException("Invalid IDS lane priority");
        };
    }

    IdsExtensionFrame withPayload(byte[] replacement) {
        return new IdsExtensionFrame(epoch, topic, command, type, message, responseTo, expectsReply,
                protection, priority, replacement, systemName, systemVersion, buildVersion);
    }

    static boolean validTopic(String value) {
        return value != null && value.length() <= 180
                && value.matches("[a-zA-Z0-9][a-zA-Z0-9._-]*");
    }

    static boolean validSelector(int command, int type) {
        return switch (command) {
            case IdsSocketPairCodec.COMMAND_PROTOBUF -> type >= 0 && type <= 65535;
            case IdsSocketPairCodec.COMMAND_DATA, IdsSocketPairCodec.COMMAND_DICTIONARY, RAW_OPEN, RAW_DATA, RAW_CLOSE, RAW_READY, RAW_ACK -> type == -1;
            default -> false;
        };
    }

    byte[] encode() {
        Map<String, Object> values = new LinkedHashMap<>();
        values.put("epoch", epoch.toString());
        values.put("topic", topic);
        values.put("command", (long) command);
        values.put("type", (long) type);
        if (message != null) values.put("message", message.toString());
        if (responseTo != null) values.put("responseTo", responseTo.toString());
        values.put("expectsReply", expectsReply);
        values.put("protection", (long) protection);
        values.put("priority", (long) priority);
        values.put("payload", payload);
        if (systemName != null) values.put("systemName", systemName);
        if (systemVersion != null) values.put("systemVersion", systemVersion);
        if (buildVersion != null) values.put("buildVersion", buildVersion);
        return AppleBinaryPropertyList.encode(values);
    }

    static IdsExtensionFrame decode(byte[] data) {
        if (data == null || data.length > MAX_FRAME) throw new IllegalArgumentException("Invalid IDS extension size");
        Object values = AppleBinaryPropertyList.decodeBounded(data, MAX_FRAME);
        try {
            if (!(values instanceof Map<?, ?> map)) throw new IllegalArgumentException("Invalid IDS extension frame");
            return new IdsExtensionFrame(uuid(map.get("epoch")), (String) map.get("topic"),
                    integer(map, "command"), integer(map, "type"), uuid(map.get("message")),
                    uuid(map.get("responseTo")), Boolean.TRUE.equals(map.get("expectsReply")),
                    integer(map, "protection"), integer(map, "priority"), (byte[]) map.get("payload"),
                    (String) map.get("systemName"), (String) map.get("systemVersion"), (String) map.get("buildVersion"));
        } catch (ClassCastException | ArithmeticException invalid) {
            throw new IllegalArgumentException("Invalid IDS extension frame", invalid);
        } finally {
            IdsMessageProtectionIdentity.wipeValues(values);
        }
    }

    static UUID uuid(Object value) {
        if (value == null) return null;
        if (!(value instanceof String text) || text.length() != 36)
            throw new IllegalArgumentException("Invalid IDS extension identifier");
        UUID id = UUID.fromString(text);
        if (!id.toString().equalsIgnoreCase(text)) throw new IllegalArgumentException("Invalid IDS extension identifier");
        return id;
    }

    private static int integer(Map<?, ?> map, String name) {
        if (!(map.get(name) instanceof Long value)) throw new IllegalArgumentException("Missing IDS extension number");
        return Math.toIntExact(value);
    }

    @Override public void close() { Arrays.fill(payload, (byte) 0); }
    @Override public String toString() { return "IdsExtensionFrame[redacted]"; }
}
