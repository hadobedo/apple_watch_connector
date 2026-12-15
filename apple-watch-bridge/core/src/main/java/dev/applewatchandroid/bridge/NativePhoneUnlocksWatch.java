package dev.applewatchandroid.bridge;

import java.security.SecureRandom;
import java.util.Arrays;
import java.util.List;
import java.util.Map;

/**
 * Phone side of watchOS "Unlock with iPhone" (sharingd SDUnlockKeyManager) over
 * com.apple.private.alloy.continuity.auth. Plain one-way protobufs, version 1.
 *
 * Setup:  watch 1002 {sid, watch LTK class 11} -> phone 101 {sid, STS first, phone LTK class 9}
 *         watch 1003 {sid, STS reply}          -> phone 102 {sid, STS final}; reply secret = escrow.
 * Unlock: phone 103 {new sid, usingRecord, STS first} -> watch 1004 {sid, reply, keyFailed}
 *         phone 104 {sid, escrow final}               -> watch 1005 {sid, success}.
 *
 * Not thread-safe; the owner serializes calls. Callers must persist {@link Output#keys()} before
 * sending {@link Output#messages()}. Logs never contain key material or session identifiers.
 */
final class NativePhoneUnlocksWatch implements AutoCloseable {
    static final String TOPIC = NativePairedUnlockStatus.TOPIC;
    static final int RESET = 1, DISABLE = 2;
    static final int SETUP_SESSION_CREATED = 101, SETUP_CREATE_RECORD = 102,
            KEY_EXCHANGE_REQUEST = 103, AUTH_TOKEN = 104, CLASS_A_KEY_RESPONSE = 109, RELOCK = 111;
    static final int WATCH_LOCK_STATE = 1001, SETUP_REQUEST = 1002, CREATE_ESCROW_SECRET = 1003,
            KEY_EXCHANGE_RESPONSE = 1004, SESSION_CONFIRMATION = 1005, CLASS_A_KEY_REQUEST = 1009;
    /** 1009/109 travel on the class-A service; IDS seals only their protobuf body ({ekd, sed}). */
    static final String CLASS_A_TOPIC = NativeAutoUnlockEnvelope.TOPIC;
    static final int PHONE_KEY_CLASS = 9, WATCH_KEY_CLASS = 11;
    static final long SETUP_WINDOW_MS = 120_000, STEP_TIMEOUT_MS = 45_000;

    record Message(int type, byte[] payload) { }

    /** Helper stdin line carrying one phone-to-watch message; only the phone-side types are allowed. */
    static final String COMMAND = "PHONE_UNLOCKS_WATCH:";
    private static final int MAX_PAYLOAD = 1024;

    static String command(Message message) {
        requireOutbound(message.type(), message.payload());
        return COMMAND + message.type() + ":" + java.util.Base64.getEncoder().encodeToString(message.payload());
    }

    static int commandType(String command) {
        if (command == null || !command.startsWith(COMMAND)) throw invalid();
        int colon = command.indexOf(':', COMMAND.length());
        if (colon < 0 || colon - COMMAND.length() > 3) throw invalid();
        int type = Integer.parseInt(command.substring(COMMAND.length(), colon));
        commandPayload(command, type);
        return type;
    }

    static byte[] commandPayload(String command) { return commandPayload(command, commandType(command)); }

    private static byte[] commandPayload(String command, int type) {
        if (command.length() > COMMAND.length() + 4 + (MAX_PAYLOAD + 2) / 3 * 4) throw invalid();
        String prefix = COMMAND + type + ":";
        if (!command.startsWith(prefix)) throw invalid();
        byte[] payload = java.util.Base64.getDecoder().decode(command.substring(prefix.length()));
        requireOutbound(type, payload);
        return payload;
    }

    /** Wire topic for an outbound type. */
    static String topic(int type) { return type == CLASS_A_KEY_RESPONSE ? CLASS_A_TOPIC : TOPIC; }

    private static void requireOutbound(int type, byte[] payload) {
        // Class-A bodies must already be IDS-sealed ({ekd, sed}); never send them in the clear.
        if (type == CLASS_A_KEY_RESPONSE && payload != null) HealthDataEventCodec.requireEncryptedDictionary(payload);
        if (type != DISABLE && type != SETUP_SESSION_CREATED && type != SETUP_CREATE_RECORD
                && type != KEY_EXCHANGE_REQUEST && type != AUTH_TOKEN && type != CLASS_A_KEY_RESPONSE && type != RELOCK || payload == null
                || payload.length == 0 || payload.length > MAX_PAYLOAD) throw invalid();
    }

    /**
     * Everything the phone must keep. The two long-term keys survive a disable (the watch keeps its
     * copy too); {@code escrow} is the secret believed current (absent when not enabled),
     * {@code previous} the one before it, {@code pending} the watch's newest secret awaiting confirmation.
     * Serialized only into the owner's encrypted store.
     */
    static final class Keys implements AutoCloseable {
        private static final int SIZE = 1 + 106 + 73 + 3 * 33;
        private final NativeAutoUnlockLocalKey phone;
        private final byte[] watchRecord, escrow, previous, pending;

        Keys(NativeAutoUnlockLocalKey phone, byte[] watchRecord, byte[] escrow, byte[] previous, byte[] pending) {
            byte[] record = phone.record();
            try {
                if (record[38] != PHONE_KEY_CLASS) throw invalid();
            } finally { Arrays.fill(record, (byte) 0); }
            requireWatchRecord(watchRecord);
            requireSecret(escrow); requireSecret(previous); requireSecret(pending);
            this.phone = phone;
            this.watchRecord = watchRecord.clone();
            this.escrow = escrow == null ? null : escrow.clone();
            this.previous = previous == null ? null : previous.clone();
            this.pending = pending == null ? null : pending.clone();
        }

        byte[] encode() {
            byte[] local = phone.encode();
            try {
                byte[] out = new byte[SIZE];
                out[0] = 3;
                System.arraycopy(local, 0, out, 1, 106);
                System.arraycopy(watchRecord, 0, out, 107, 73);
                put(out, 180, escrow);
                put(out, 213, previous);
                put(out, 246, pending);
                return out;
            } finally { Arrays.fill(local, (byte) 0); }
        }

        static Keys decode(byte[] bytes) {
            if (bytes == null || bytes.length != SIZE || bytes[0] != 3) throw invalid();
            byte[] local = Arrays.copyOfRange(bytes, 1, 107), watch = Arrays.copyOfRange(bytes, 107, 180),
                    escrow = get(bytes, 180), previous = get(bytes, 213), pending = get(bytes, 246);
            NativeAutoUnlockLocalKey phone = null;
            try {
                phone = NativeAutoUnlockLocalKey.decode(local);
                var keys = new Keys(phone, watch, escrow, previous, pending);
                phone = null;
                return keys;
            } finally {
                if (phone != null) phone.close();
                for (byte[] value : new byte[][]{local, watch, escrow, previous, pending}) if (value != null) Arrays.fill(value, (byte) 0);
            }
        }

        /** Same identity with different secrets. Both instances stay independently owned. */
        Keys with(byte[] nextEscrow, byte[] nextPrevious, byte[] nextPending) {
            byte[] local = phone.encode();
            try { return new Keys(NativeAutoUnlockLocalKey.decode(local), watchRecord, nextEscrow, nextPrevious, nextPending); }
            finally { Arrays.fill(local, (byte) 0); }
        }

        /** Distinct secrets to try, most likely first. */
        List<byte[]> candidates() {
            var out = new java.util.ArrayList<byte[]>();
            for (byte[] value : new byte[][]{escrow, previous, pending}) {
                if (value == null) continue;
                boolean seen = false;
                for (byte[] other : out) seen |= java.security.MessageDigest.isEqual(other, value);
                if (!seen) out.add(value.clone());
            }
            return out;
        }

        private static void put(byte[] out, int at, byte[] value) {
            if (value == null) return;
            out[at] = 1; System.arraycopy(value, 0, out, at + 1, 32);
        }
        private static byte[] get(byte[] in, int at) {
            if ((in[at] & 254) != 0) throw invalid();
            return in[at] == 1 ? Arrays.copyOfRange(in, at + 1, at + 33) : null;
        }
        private static void requireSecret(byte[] value) {
            if (value != null && value.length != 32) throw invalid();
        }

        boolean enabled() { return escrow != null; }

        /** Copy of the phone's long-term key, owned by the caller. */
        NativeAutoUnlockLocalKey phoneKey() {
            byte[] local = phone.encode();
            try { return NativeAutoUnlockLocalKey.decode(local); } finally { Arrays.fill(local, (byte) 0); }
        }
        byte[] watchRecord() { return watchRecord.clone(); }

        @Override public void close() {
            phone.close();
            for (byte[] value : new byte[][]{watchRecord, escrow, previous, pending}) if (value != null) Arrays.fill(value, (byte) 0);
        }

        @Override public String toString() { return "PhoneUnlocksWatchKeys[valuesRedacted=true]"; }
    }

    /** One step's result. Persist {@code keys} (or delete when {@code clearKeys}) before sending. */
    record Output(List<Message> messages, Keys keys, boolean clearKeys, String log) {
        static Output none(String log) { return new Output(List.of(), null, false, log); }
    }

    private final SecureRandom random;
    private Keys keys;
    private long setupArmedUntil;
    // Pending setup.
    private long setupSession = -1, setupDeadline;
    private NativeAutoUnlockLocalKey setupPhone;
    private byte[] setupWatch;
    private NativeAutoUnlockStsSession setupSts;
    // Pending unlock.
    private long unlockSession = -1, unlockDeadline;
    private NativeAutoUnlockStsSession unlockSts;
    private byte[] unlockNext, unlockSecret;
    private List<byte[]> unlockCandidates = List.of();
    private int unlockTry;
    private boolean unlockAwaitingConfirmation;

    NativePhoneUnlocksWatch(Keys stored, SecureRandom random) {
        if (random == null) throw invalid();
        this.random = random;
        this.keys = stored;
    }

    boolean enabled() { return keys != null && keys.enabled(); }

    /** Accept one watch-initiated setup in the next window. The user just asked for it. */
    void armSetup(long nowMs) { setupArmedUntil = nowMs + SETUP_WINDOW_MS; }

    /** True while an armed setup can still finish: before it is enabled and inside the window. */
    boolean setupPending(long nowMs) { return !enabled() && nowMs < setupArmedUntil; }

    /** Start one unlock attempt, typically right after the phone itself was unlocked. */
    Output startUnlock(long nowMs) {
        if (!enabled()) return Output.none("not set up");
        if (unlockSession >= 0 && nowMs < unlockDeadline) return Output.none("unlock already in flight");
        clearUnlock();
        wipe(unlockCandidates);
        unlockCandidates = keys.candidates();
        unlockTry = 0;
        return beginUnlock(nowMs);
    }

    private Output beginUnlock(long nowMs) {
        clearUnlock();
        unlockSecret = unlockCandidates.get(unlockTry).clone();
        unlockSession = sessionId();
        unlockDeadline = nowMs + STEP_TIMEOUT_MS;
        try {
            byte[] seed = keys.phone.seed();
            try { unlockSts = new NativeAutoUnlockStsSession(NativeAutoUnlockStsSession.Role.INITIATOR, seed, keys.watchRecord, random); }
            finally { Arrays.fill(seed, (byte) 0); }
            byte[] first = unlockSts.start();
            try {
                byte[] payload = new AppleKeychainWire().number(1, 1).number(2, unlockSession).number(3, 1).data(4, first).bytes();
                return new Output(List.of(new Message(KEY_EXCHANGE_REQUEST, payload)), null, false, "unlock requested");
            } finally { Arrays.fill(first, (byte) 0); }
        } catch (RuntimeException failed) {
            clearUnlock();
            return Output.none("unlock could not start");
        }
    }

    /** Lock the watch again (the "Lock" button after an unlock). Keys are unchanged. */
    Output relock() {
        clearUnlock();
        if (!enabled()) return Output.none("lock ignored; not set up");
        return new Output(List.of(new Message(RELOCK, new byte[]{8, 1})), null, false, "lock sent");
    }

    /** Turn Unlock with iPhone off on the watch. The long-term keys stay, as they do on the watch. */
    Output disable() {
        setupArmedUntil = 0;
        clearSetup(); clearUnlock();
        Keys identity = forgetEscrow();
        return new Output(List.of(new Message(DISABLE, new byte[]{8, 1})), identity, identity == null, "disable sent");
    }

    /** Wipe every escrow secret; returns the remaining identity (also the new {@code keys}), if any. */
    private Keys forgetEscrow() {
        if (keys == null) return null;
        Keys identity = keys.with(null, null, null);
        keys.close();
        keys = identity;
        return identity;
    }

    Output receive(int type, byte[] payload, long nowMs) {
        Map<Integer, List<Object>> fields;
        try { fields = AppleKeychainWire.fields(payload == null ? new byte[0] : payload); }
        catch (RuntimeException malformed) { return Output.none("type " + type + " malformed"); }
        try {
            return switch (type) {
                case CLASS_A_KEY_REQUEST -> classAKeyRequest(fields, nowMs);
                case SETUP_REQUEST -> setupRequest(fields, nowMs);
                case CREATE_ESCROW_SECRET -> createEscrowSecret(fields, nowMs);
                case KEY_EXCHANGE_RESPONSE -> keyExchangeResponse(fields, nowMs);
                case SESSION_CONFIRMATION -> sessionConfirmation(fields, nowMs);
                case WATCH_LOCK_STATE -> Output.none("watch reports unlocked=" + optionalNumber(fields, 2, -1));
                case RESET -> reset(fields);
                case DISABLE -> watchDisabled();
                default -> Output.none("type " + type + " ignored");
            };
        } catch (RuntimeException rejected) {
            return Output.none("type " + type + " rejected");
        } finally { IdsMessageProtectionIdentity.wipeValues(fields); }
    }

    /**
     * Outside initial pairing the watch first trades long-term keys over class A: it sends its fresh
     * class-11 key, we answer with a fresh class-9 key, and only then does it send a keyless 1002.
     */
    private Output classAKeyRequest(Map<Integer, List<Object>> fields, long nowMs) {
        if (nowMs >= setupArmedUntil) return Output.none("key request ignored; not armed");
        if (optionalNumber(fields, 1, 1) != 1) return Output.none("key request ignored; version");
        long session = AppleKeychainWire.number(fields, 2);
        byte[] watch = AppleKeychainWire.data(fields, 3);
        requireWatchRecord(watch);
        clearSetup(); clearUnlock();
        NativeAutoUnlockLocalKey phone = generatePhoneKey();
        Keys identity;
        try { identity = new Keys(phone, watch, null, null, null); }
        catch (RuntimeException invalid) { phone.close(); throw invalid; }
        if (keys != null) keys.close();
        keys = identity;
        byte[] record = keys.phone.record();
        try {
            // Field 4 (errorCode) must be absent: the watch fails on its presence, even with value 0.
            byte[] reply = new AppleKeychainWire().number(1, 1).number(2, session).data(3, record).bytes();
            return new Output(List.of(new Message(CLASS_A_KEY_RESPONSE, reply)), identity, false, "long-term keys exchanged");
        } finally { Arrays.fill(record, (byte) 0); }
    }

    private Output setupRequest(Map<Integer, List<Object>> fields, long nowMs) {
        if (nowMs >= setupArmedUntil) return Output.none("setup request ignored; not armed");
        if (optionalNumber(fields, 1, 1) != 1) return Output.none("setup request ignored; version");
        long session = AppleKeychainWire.number(fields, 2);
        boolean freshKeys = fields.containsKey(3);
        if (!freshKeys && keys == null) return Output.none("setup request ignored; no long-term keys");
        clearSetup(); clearUnlock();
        setupSession = session;
        setupDeadline = nowMs + STEP_TIMEOUT_MS;
        if (freshKeys) {
            byte[] watch = AppleKeychainWire.data(fields, 3);
            requireWatchRecord(watch);
            setupWatch = watch.clone();
            setupPhone = generatePhoneKey();
        } else {
            setupWatch = keys.watchRecord();
            setupPhone = keys.phoneKey();
        }
        byte[] seed = setupPhone.seed(), record = setupPhone.record(), first = null;
        try {
            setupSts = new NativeAutoUnlockStsSession(NativeAutoUnlockStsSession.Role.INITIATOR, seed, setupWatch, random);
            first = setupSts.start();
            var reply = new AppleKeychainWire().number(1, 1).number(2, session).data(3, first);
            // The phone's key travels here only when the watch sent a fresh one in this request.
            if (freshKeys) reply.data(4, record);
            return new Output(List.of(new Message(SETUP_SESSION_CREATED, reply.bytes())), null, false, "setup session created");
        } finally {
            Arrays.fill(seed, (byte) 0); Arrays.fill(record, (byte) 0);
            if (first != null) Arrays.fill(first, (byte) 0);
        }
    }

    private Output createEscrowSecret(Map<Integer, List<Object>> fields, long nowMs) {
        if (setupSts == null || nowMs > setupDeadline) { clearSetup(); return Output.none("escrow secret ignored; no setup"); }
        if (AppleKeychainWire.number(fields, 2) != setupSession) return Output.none("escrow secret ignored; other session");
        long session = setupSession;
        byte[] reply = AppleKeychainWire.data(fields, 3);
        try (var finish = setupSts.finish(reply)) {
            byte[] escrow = finish.peerSecret(), packet = finish.packet();
            try {
                Keys next = new Keys(setupPhone, setupWatch, escrow, null, null);
                setupPhone = null;
                clearSetup();
                setupArmedUntil = 0;
                if (keys != null) keys.close();
                keys = next;
                byte[] payload = new AppleKeychainWire().number(1, 1).number(2, session).data(4, packet).bytes();
                return new Output(List.of(new Message(SETUP_CREATE_RECORD, payload)), next, false, "setup record sent");
            } finally { Arrays.fill(escrow, (byte) 0); Arrays.fill(packet, (byte) 0); }
        } finally { clearSetup(); }
    }

    private Output keyExchangeResponse(Map<Integer, List<Object>> fields, long nowMs) {
        if (unlockSts == null || nowMs > unlockDeadline || unlockAwaitingConfirmation) return Output.none("key exchange ignored; no unlock");
        if (AppleKeychainWire.number(fields, 2) != unlockSession) return Output.none("key exchange ignored; other session");
        if (optionalNumber(fields, 4, 0) != 0) return retryOrFail(nowMs, "watch reported key failure");
        byte[] reply = AppleKeychainWire.data(fields, 3);
        try (var finish = unlockSts.finishEscrow(reply, unlockSecret)) {
            unlockSts = null;
            unlockNext = finish.peerSecret();
            unlockAwaitingConfirmation = true;
            // The secret being proven becomes current and the watch's offered one waits as pending
            // (tried last). Persist before the token leaves, so a lost confirmation changes nothing.
            byte[] older = !java.security.MessageDigest.isEqual(keys.escrow, unlockSecret) ? keys.escrow
                    : keys.previous;
            Keys pending = keys.with(unlockSecret, older, unlockNext);
            keys.close();
            keys = pending;
            byte[] packet = finish.packet();
            try {
                byte[] payload = new AppleKeychainWire().number(1, 1).number(2, unlockSession).data(3, packet).bytes();
                return new Output(List.of(new Message(AUTH_TOKEN, payload)), pending, false, "auth token sent");
            } finally { Arrays.fill(packet, (byte) 0); }
        } catch (RuntimeException rejected) {
            clearUnlock();
            return Output.none("watch reply failed verification");
        }
    }

    private Output sessionConfirmation(Map<Integer, List<Object>> fields, long nowMs) {
        if (!unlockAwaitingConfirmation || AppleKeychainWire.number(fields, 2) != unlockSession)
            return Output.none("confirmation ignored; other session");
        if (optionalNumber(fields, 3, 0) != 1) return retryOrFail(nowMs, "watch refused the token");
        // Hardware keeps accepting the secret that just worked (watchOS doesn't rotate on unlock), so it
        // stays current. The watch's offered secret stays last in line, for a watch that does rotate.
        clearUnlock();
        return new Output(List.of(), keys, false, "watch unlocked");
    }

    /** Try each other known secret once, in case a rotation or confirmation was lost. */
    private Output retryOrFail(long nowMs, String reason) {
        clearUnlock();
        if (++unlockTry >= unlockCandidates.size()) {
            wipe(unlockCandidates); unlockCandidates = List.of();
            return Output.none(reason + "; giving up");
        }
        Output retry = beginUnlock(nowMs);
        return new Output(retry.messages(), null, false, reason + "; retrying with secret " + (unlockTry + 1));
    }

    private static void wipe(List<byte[]> values) { for (byte[] value : values) Arrays.fill(value, (byte) 0); }

    private Output reset(Map<Integer, List<Object>> fields) {
        long session = optionalNumber(fields, 2, -1), reason = optionalNumber(fields, 3, -1);
        if (session == unlockSession) clearUnlock();
        if (session == setupSession) clearSetup();
        return Output.none("watch reset session; reason=" + reason);
    }

    private Output watchDisabled() {
        clearSetup(); clearUnlock();
        if (keys == null || !keys.enabled()) return Output.none("watch reports Unlock with iPhone off");
        Keys identity = forgetEscrow();
        return new Output(List.of(), identity, false, "watch turned Unlock with iPhone off");
    }

    private NativeAutoUnlockLocalKey generatePhoneKey() {
        byte[] seed = new byte[32], opaque = new byte[32], pub = new byte[32], record = null, encoded = new byte[106];
        try {
            random.nextBytes(seed); random.nextBytes(opaque);
            org.bouncycastle.math.ec.rfc8032.Ed25519.generatePublicKey(seed, 0, pub, 0);
            record = NativeAutoUnlockKeyCodec.unsignedRecord(opaque, PHONE_KEY_CLASS, pub);
            encoded[0] = 1;
            System.arraycopy(seed, 0, encoded, 1, 32);
            System.arraycopy(record, 0, encoded, 33, 73);
            return NativeAutoUnlockLocalKey.decode(encoded);
        } finally {
            for (byte[] value : new byte[][]{seed, opaque, pub, record, encoded}) if (value != null) Arrays.fill(value, (byte) 0);
        }
    }

    private long sessionId() {
        long id;
        do { id = random.nextInt(Integer.MAX_VALUE); } while (id == 0);
        return id;
    }

    private static long optionalNumber(Map<Integer, List<Object>> fields, int field, long fallback) {
        return fields.containsKey(field) ? AppleKeychainWire.number(fields, field) : fallback;
    }

    private static void requireWatchRecord(byte[] record) {
        byte[] pub = NativeAutoUnlockKeyCodec.publicKey(record);
        Arrays.fill(pub, (byte) 0);
        if (record[38] != WATCH_KEY_CLASS) throw invalid();
    }

    private void clearSetup() {
        if (setupSts != null) setupSts.close();
        if (setupPhone != null) setupPhone.close();
        if (setupWatch != null) Arrays.fill(setupWatch, (byte) 0);
        setupSts = null; setupPhone = null; setupWatch = null; setupSession = -1;
    }

    private void clearUnlock() {
        if (unlockSts != null) unlockSts.close();
        if (unlockNext != null) Arrays.fill(unlockNext, (byte) 0);
        if (unlockSecret != null) Arrays.fill(unlockSecret, (byte) 0);
        unlockSts = null; unlockNext = null; unlockSecret = null; unlockSession = -1; unlockAwaitingConfirmation = false;
    }

    @Override public void close() {
        clearSetup(); clearUnlock();
        wipe(unlockCandidates); unlockCandidates = List.of();
        if (keys != null) keys.close();
        keys = null;
    }

    @Override public String toString() { return "NativePhoneUnlocksWatch[valuesRedacted=true]"; }

    private static IllegalArgumentException invalid() {
        return new IllegalArgumentException("Invalid Unlock with iPhone state");
    }
}
