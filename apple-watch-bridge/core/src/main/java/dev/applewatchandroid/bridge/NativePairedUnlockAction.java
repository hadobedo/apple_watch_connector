package dev.applewatchandroid.bridge;

/**
 * watchOS pairedunlockd requests (PUPeer, com.apple.private.alloy.pairedunlock). Debug probe only:
 * a passcode-state read, and the remote action that asks the Watch to show its own passcode prompt.
 * Nothing here answers a setup request, so the Watch cannot finish enabling Unlock with iPhone.
 */
final class NativePairedUnlockAction {
    static final String TOPIC = "com.apple.private.alloy.pairedunlock";
    static final String STATE_COMMAND = "PAIRED_UNLOCK_GET_STATE";
    static final String SETUP_PROMPT_COMMAND = "PAIRED_UNLOCK_SETUP_PROMPT:";
    static final int START_REMOTE_ACTION = 100, GET_PASSCODE_STATE = 201,
            PASSCODE_STATE = 202, REQUEST_COMPLETED = 203;
    /** PUAlert action 4 ends in pairForUnlockWithPasscode. */
    static final int ACTION_PAIR_FOR_UNLOCK = 4;

    private NativePairedUnlockAction() { }

    static boolean allows(String command) {
        if (STATE_COMMAND.equals(command)) return true;
        try { passcodeType(command); return true; } catch (IllegalArgumentException invalid) { return false; }
    }

    static int type(String command) {
        if (STATE_COMMAND.equals(command)) return GET_PASSCODE_STATE;
        passcodeType(command);
        return START_REMOTE_ACTION;
    }

    static byte[] payload(String command) {
        if (STATE_COMMAND.equals(command)) return new byte[0];
        int passcodeType = passcodeType(command);
        // PUProtoStartRemoteAction: 1 actionID, 2 passcodeType (2 = alphanumeric entry, else numeric pad).
        return passcodeType == 0 ? new byte[]{8, ACTION_PAIR_FOR_UNLOCK}
                : new byte[]{8, ACTION_PAIR_FOR_UNLOCK, 16, (byte) passcodeType};
    }

    static String setupPromptCommand(int passcodeType) {
        String command = SETUP_PROMPT_COMMAND + passcodeType;
        passcodeType(command);
        return command;
    }

    private static int passcodeType(String command) {
        if (command == null || !command.startsWith(SETUP_PROMPT_COMMAND)
                || command.length() != SETUP_PROMPT_COMMAND.length() + 1)
            throw new IllegalArgumentException("Invalid paired-unlock probe command");
        int value = command.charAt(command.length() - 1) - '0';
        if (value < 0 || value > 2) throw new IllegalArgumentException("Invalid paired-unlock probe command");
        return value;
    }

    /** Outer container shape of an opaque payload: plist keys and value sizes, or the first header bytes. */
    static String shape(byte[] payload) {
        if (payload == null) return "absent";
        if (payload.length >= 8 && new String(payload, 0, 6, java.nio.charset.StandardCharsets.US_ASCII).equals("bplist")) {
            try {
                Object decoded = AppleBinaryPropertyList.decodeBounded(payload, 64 * 1024);
                try {
                    if (!(decoded instanceof java.util.Map<?, ?> map)) return "bplist " + (decoded == null ? "null" : decoded.getClass().getSimpleName());
                    StringBuilder out = new StringBuilder("bplist{");
                    for (var entry : map.entrySet()) {
                        Object value = entry.getValue();
                        out.append(entry.getKey()).append(':').append(value instanceof byte[] bytes ? "data(" + bytes.length + ")"
                                : value == null ? "null" : value.getClass().getSimpleName()).append(' ');
                    }
                    return out.append('}').toString();
                } finally { IdsMessageProtectionIdentity.wipeValues(decoded); }
            } catch (RuntimeException unreadable) { return "bplist unreadable"; }
        }
        StringBuilder out = new StringBuilder("head=");
        for (int i = 0; i < Math.min(6, payload.length); i++) out.append(String.format("%02x", payload[i] & 255));
        return out.toString();
    }

    /**
     * Domain and code of every NSError in a 203 reply's archive (field 3), outermost first, including
     * underlying errors. Never description text, which can contain device names.
     */
    static String errorSummary(byte[] payload) {
        try {
            var fields = AppleKeychainWire.fields(payload);
            if (!fields.containsKey(3)) return "none";
            Object root = AppleBinaryPropertyList.decodeBounded(AppleKeychainWire.data(fields, 3), 64 * 1024);
            if (!(root instanceof java.util.Map<?, ?> archive) || !(archive.get("$objects") instanceof java.util.List<?> objects))
                return "unreadable";
            StringBuilder out = new StringBuilder();
            for (Object object : objects) {
                if (!(object instanceof java.util.Map<?, ?> map) || !map.containsKey("NSDomain") || !map.containsKey("NSCode")) continue;
                Object domain = resolve(objects, map.get("NSDomain")), code = resolve(objects, map.get("NSCode"));
                if (out.length() > 0) out.append(" <- ");
                out.append(domain instanceof String text && text.length() <= 80 ? text : "?").append('/').append(code);
            }
            return out.length() == 0 ? "no NSError" : out.toString();
        } catch (RuntimeException unreadable) { return "unreadable"; }
    }

    private static Object resolve(java.util.List<?> objects, Object value) {
        if (value instanceof AppleBinaryPropertyList.Uid uid && uid.value() >= 0 && uid.value() < objects.size())
            return objects.get(uid.value());
        return value;
    }

    /**
     * Field numbers, varint values and nested-message shapes only. Length-delimited fields that are not
     * themselves small protobufs (archived errors, keys) are reported by length, never by content.
     */
    static String summary(byte[] payload) {
        if (payload == null) return "absent";
        StringBuilder out = new StringBuilder();
        try { describe(payload, 0, payload.length, out, 0); }
        catch (IllegalArgumentException malformed) { return "unparsed bytes=" + payload.length; }
        return out.length() == 0 ? "empty" : out.toString();
    }

    private static void describe(byte[] b, int start, int end, StringBuilder out, int depth) {
        int at = start;
        while (at < end) {
            long[] key = varint(b, at, end); at = (int) key[1];
            int field = (int) (key[0] >>> 3), wire = (int) (key[0] & 7);
            if (field == 0) throw new IllegalArgumentException();
            if (out.length() > 0 && out.charAt(out.length() - 1) != '{') out.append(' ');
            out.append(field).append('=');
            if (wire == 0) {
                long[] value = varint(b, at, end); at = (int) value[1];
                out.append(value[0] > 1_000_000 ? "big" : Long.toString(value[0]));
            } else if (wire == 2) {
                long[] length = varint(b, at, end); at = (int) length[1];
                if (length[0] < 0 || length[0] > end - at) throw new IllegalArgumentException();
                int len = (int) length[0];
                StringBuilder nested = new StringBuilder("{");
                // Short status messages only: never parse 32-byte (secret-sized) or larger fields.
                boolean ok = depth < 2 && len > 0 && len < 32;
                if (ok) {
                    try { describe(b, at, at + len, nested, depth + 1); }
                    catch (IllegalArgumentException notMessage) { ok = false; }
                }
                out.append(ok ? nested.append('}') : "bytes(" + len + ")");
                at += len;
            } else if (wire == 5) { at += 4; out.append("fixed32"); }
            else if (wire == 1) { at += 8; out.append("fixed64"); }
            else throw new IllegalArgumentException();
            if (at > end) throw new IllegalArgumentException();
        }
    }

    private static long[] varint(byte[] b, int at, int end) {
        long value = 0;
        for (int shift = 0; shift < 64; shift += 7) {
            if (at >= end) throw new IllegalArgumentException();
            int next = b[at++] & 255;
            value |= (long) (next & 127) << shift;
            if (next < 128) return new long[]{value, at};
        }
        throw new IllegalArgumentException();
    }
}
