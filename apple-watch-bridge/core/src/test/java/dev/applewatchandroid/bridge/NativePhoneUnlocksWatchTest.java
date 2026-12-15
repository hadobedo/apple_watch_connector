package dev.applewatchandroid.bridge;

import static org.junit.Assert.*;

import java.security.SecureRandom;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import org.junit.Test;

public class NativePhoneUnlocksWatchTest {
    private final SecureRandom random = new SecureRandom();

    /** A software stand-in for watch sharingd (SDUnlockLockManager) using the Bridge's responder. */
    private final class FakeWatch implements AutoCloseable {
        final NativeAutoUnlockLocalKey key;
        byte[] phoneRecord, escrow, pendingEscrow;
        NativeAutoUnlockStsSession sts;
        long session;
        boolean rotate; // real watches keep their escrow secret across unlocks
        int keyExchanges;

        FakeWatch() {
            byte[] seed = new byte[32], opaque = new byte[32], pub = new byte[32], enc = new byte[106];
            random.nextBytes(seed); random.nextBytes(opaque);
            org.bouncycastle.math.ec.rfc8032.Ed25519.generatePublicKey(seed, 0, pub, 0);
            byte[] record = NativeAutoUnlockKeyCodec.unsignedRecord(opaque, 11, pub);
            enc[0] = 1; System.arraycopy(seed, 0, enc, 1, 32); System.arraycopy(record, 0, enc, 33, 73);
            key = NativeAutoUnlockLocalKey.decode(enc);
        }
        byte[] setupRequest() {
            session = 1234;
            return new AppleKeychainWire().number(1, 1).number(2, session).data(3, key.record()).bytes();
        }
        byte[] classAKeyRequest() {
            session = 777;
            return new AppleKeychainWire().number(1, 1).number(2, session).data(3, key.record()).bytes();
        }
        byte[] onClassAKeyResponse(byte[] payload) {
            var f = AppleKeychainWire.fields(payload);
            assertEquals(session, AppleKeychainWire.number(f, 2));
            assertFalse("errorCode must be absent", f.containsKey(4));
            phoneRecord = AppleKeychainWire.data(f, 3);
            return new AppleKeychainWire().number(1, 1).number(2, session).bytes(); // keyless 1002
        }
        NativePhoneUnlocksWatch.Message onSessionCreated(byte[] payload) {
            var f = AppleKeychainWire.fields(payload);
            assertEquals(session, AppleKeychainWire.number(f, 2));
            if (f.containsKey(4)) phoneRecord = AppleKeychainWire.data(f, 4);
            assertEquals(9, phoneRecord[38]);
            sts = new NativeAutoUnlockStsSession(NativeAutoUnlockStsSession.Role.RESPONDER, key.seed(), phoneRecord, random);
            escrow = new byte[32]; random.nextBytes(escrow);
            byte[] reply = sts.respond(AppleKeychainWire.data(f, 3), escrow);
            return new NativePhoneUnlocksWatch.Message(1003, new AppleKeychainWire().number(1, 1).number(2, session).data(3, reply).bytes());
        }
        void onCreateRecord(byte[] payload) {
            var f = AppleKeychainWire.fields(payload);
            assertEquals(session, AppleKeychainWire.number(f, 2));
            sts.verifyFinal(AppleKeychainWire.data(f, 4));
        }
        NativePhoneUnlocksWatch.Message onKeyExchange(byte[] payload) {
            var f = AppleKeychainWire.fields(payload);
            session = AppleKeychainWire.number(f, 2);
            keyExchanges++;
            assertEquals(1, AppleKeychainWire.number(f, 3));
            sts = new NativeAutoUnlockStsSession(NativeAutoUnlockStsSession.Role.RESPONDER, key.seed(), phoneRecord, random);
            pendingEscrow = new byte[32]; random.nextBytes(pendingEscrow);
            byte[] reply = sts.respond(AppleKeychainWire.data(f, 4), pendingEscrow);
            return new NativePhoneUnlocksWatch.Message(1004, new AppleKeychainWire().number(1, 1).number(2, session).data(3, reply).bytes());
        }
        NativePhoneUnlocksWatch.Message onAuthToken(byte[] payload) {
            var f = AppleKeychainWire.fields(payload);
            assertEquals(session, AppleKeychainWire.number(f, 2));
            boolean ok;
            try { sts.finishAuthentication(AppleKeychainWire.data(f, 3), escrow); ok = true; }
            catch (IllegalArgumentException wrong) { ok = false; }
            if (ok && rotate) escrow = pendingEscrow;
            return new NativePhoneUnlocksWatch.Message(1005, new AppleKeychainWire().number(1, 1).number(2, session).number(3, ok ? 1 : 0).bytes());
        }
        @Override public void close() { key.close(); }
    }

    private static NativePhoneUnlocksWatch.Message only(NativePhoneUnlocksWatch.Output out, int type) {
        assertEquals(out.log(), 1, out.messages().size());
        assertEquals(type, out.messages().get(0).type());
        return out.messages().get(0);
    }

    private NativePhoneUnlocksWatch.Keys setUp(NativePhoneUnlocksWatch phone, FakeWatch watch) {
        phone.armSetup(0);
        var created = only(phone.receive(1002, watch.setupRequest(), 1), 101);
        var secret = watch.onSessionCreated(created.payload());
        var out = phone.receive(secret.type(), secret.payload(), 2);
        watch.onCreateRecord(only(out, 102).payload());
        assertNotNull(out.keys());
        assertTrue(phone.enabled());
        return out.keys();
    }

    private String unlock(NativePhoneUnlocksWatch phone, FakeWatch watch, long now) {
        var request = only(phone.startUnlock(now), 103);
        var reply = watch.onKeyExchange(request.payload());
        var token = only(phone.receive(reply.type(), reply.payload(), now + 1), 104);
        var confirmation = watch.onAuthToken(token.payload());
        var out = phone.receive(confirmation.type(), confirmation.payload(), now + 2);
        for (int round = 0; round < 3 && !out.messages().isEmpty(); round++) { // retries with other secrets
            var again = watch.onKeyExchange(only(out, 103).payload());
            var token2 = only(phone.receive(again.type(), again.payload(), now + 3), 104);
            var conf2 = watch.onAuthToken(token2.payload());
            out = phone.receive(conf2.type(), conf2.payload(), now + 4);
        }
        return out.log();
    }

    @Test public void repeatedUnlocksSucceedOnTheFirstTry() {
        try (var watch = new FakeWatch(); var phone = new NativePhoneUnlocksWatch(null, random)) {
            setUp(phone, watch);
            for (int i = 0; i < 4; i++) {
                watch.keyExchanges = 0;
                assertEquals("watch unlocked", unlock(phone, watch, 1000L * (i + 1)));
                assertEquals("unlock " + i, 1, watch.keyExchanges);
            }
        }
    }

    @Test public void watchThatRotatesStillUnlocksThroughTheRetry() {
        try (var watch = new FakeWatch(); var phone = new NativePhoneUnlocksWatch(null, random)) {
            setUp(phone, watch);
            watch.rotate = true;
            for (int i = 0; i < 4; i++) assertEquals("watch unlocked", unlock(phone, watch, 1000L * (i + 1)));
        }
    }

    @Test public void staleRotatedSecretHealsAfterOneRetry() {
        try (var watch = new FakeWatch(); var phone = new NativePhoneUnlocksWatch(null, random)) {
            var keys = setUp(phone, watch);
            // Keys saved by the old build: current = an offered secret the watch never took.
            byte[] bogus = new byte[32]; random.nextBytes(bogus);
            var stale = NativePhoneUnlocksWatch.Keys.decode(keys.with(bogus, watch.escrow, null).encode());
            try (var healed = new NativePhoneUnlocksWatch(stale, random)) {
                watch.keyExchanges = 0;
                assertEquals("watch unlocked", unlock(healed, watch, 1000));
                assertEquals(2, watch.keyExchanges);
                watch.keyExchanges = 0;
                assertEquals("watch unlocked", unlock(healed, watch, 2000));
                assertEquals(1, watch.keyExchanges);
            }
        }
    }

    @Test public void lostConfirmationRecoversOnTheNextAttempt() {
        try (var watch = new FakeWatch(); var phone = new NativePhoneUnlocksWatch(null, random)) {
            setUp(phone, watch);
            var request = only(phone.startUnlock(1000), 103);
            var reply = watch.onKeyExchange(request.payload());
            watch.onAuthToken(only(phone.receive(reply.type(), reply.payload(), 1001), 104).payload()); // 1005 lost
            assertEquals("watch unlocked", unlock(phone, watch, 100_000));
        }
    }

    @Test public void storedKeysSurviveARestart() {
        try (var watch = new FakeWatch()) {
            byte[] stored;
            try (var phone = new NativePhoneUnlocksWatch(null, random)) {
                var keys = setUp(phone, watch);
                stored = keys.encode();
            }
            try (var phone = new NativePhoneUnlocksWatch(NativePhoneUnlocksWatch.Keys.decode(stored), random)) {
                assertEquals("watch unlocked", unlock(phone, watch, 5000));
            }
        }
    }

    @Test public void classAKeyExchangeThenKeylessSetupThenUnlock() {
        try (var watch = new FakeWatch(); var phone = new NativePhoneUnlocksWatch(null, random)) {
            phone.armSetup(0);
            var keyOut = phone.receive(1009, watch.classAKeyRequest(), 1);
            assertNotNull(keyOut.keys());
            assertFalse(phone.enabled());
            byte[] setup = watch.onClassAKeyResponse(only(keyOut, 109).payload());
            var created = only(phone.receive(1002, setup, 2), 101);
            assertFalse(AppleKeychainWire.fields(created.payload()).containsKey(4));
            var secret = watch.onSessionCreated(created.payload());
            var out = phone.receive(secret.type(), secret.payload(), 3);
            watch.onCreateRecord(only(out, 102).payload());
            assertTrue(phone.enabled());
            assertEquals("watch unlocked", unlock(phone, watch, 1000));
            // Turning it off keeps the long-term keys, so re-enabling skips the class-A exchange.
            var off = phone.disable();
            assertFalse(off.clearKeys());
            assertFalse(phone.enabled());
            phone.armSetup(5000);
            byte[] again = new AppleKeychainWire().number(1, 1).number(2, 999).bytes();
            watch.session = 999;
            var created2 = only(phone.receive(1002, again, 5001), 101);
            var secret2 = watch.onSessionCreated(created2.payload());
            watch.onCreateRecord(only(phone.receive(secret2.type(), secret2.payload(), 5002), 102).payload());
            assertEquals("watch unlocked", unlock(phone, watch, 9000));
        }
    }

    @Test public void keylessSetupWithoutStoredKeysIsIgnored() {
        try (var phone = new NativePhoneUnlocksWatch(null, random)) {
            phone.armSetup(0);
            byte[] keyless = new AppleKeychainWire().number(1, 1).number(2, 5).bytes();
            assertTrue(phone.receive(1002, keyless, 1).messages().isEmpty());
        }
    }

    @Test public void unarmedOrMalformedSetupIsIgnored() {
        try (var watch = new FakeWatch(); var phone = new NativePhoneUnlocksWatch(null, random)) {
            assertTrue(phone.receive(1002, watch.setupRequest(), 0).messages().isEmpty());
            phone.armSetup(0);
            assertTrue(phone.receive(1002, watch.setupRequest(), NativePhoneUnlocksWatch.SETUP_WINDOW_MS + 1).messages().isEmpty());
            phone.armSetup(0);
            byte[] noKey = new AppleKeychainWire().number(1, 1).number(2, 5).bytes();
            assertTrue(phone.receive(1002, noKey, 1).messages().isEmpty());
            byte[] wrongClass = watch.key.record(); wrongClass[38] = 10;
            byte[] bad = new AppleKeychainWire().number(1, 1).number(2, 5).data(3, wrongClass).bytes();
            assertTrue(phone.receive(1002, bad, 1).messages().isEmpty());
            assertTrue(phone.receive(1002, new byte[]{(byte) 0xff}, 1).messages().isEmpty());
            assertFalse(phone.enabled());
            assertEquals("not set up", phone.startUnlock(1).log());
        }
    }

    @Test public void forgedWatchReplyDoesNotProduceAToken() {
        try (var watch = new FakeWatch(); var phone = new NativePhoneUnlocksWatch(null, random)) {
            setUp(phone, watch);
            var request = only(phone.startUnlock(1000), 103);
            var reply = watch.onKeyExchange(request.payload());
            var f = AppleKeychainWire.fields(reply.payload());
            byte[] packet = AppleKeychainWire.data(f, 3); packet[40] ^= 1;
            byte[] forged = new AppleKeychainWire().number(1, 1).number(2, AppleKeychainWire.number(f, 2)).data(3, packet).bytes();
            assertTrue(phone.receive(1004, forged, 1001).messages().isEmpty());
        }
    }

    @Test public void setupPendingEndsOnSuccessTimeoutOrDisable() {
        try (var watch = new FakeWatch(); var phone = new NativePhoneUnlocksWatch(null, random)) {
            assertFalse(phone.setupPending(0));
            setUp(phone, watch);
            assertFalse(phone.setupPending(3));
        }
        try (var phone = new NativePhoneUnlocksWatch(null, random)) {
            phone.armSetup(0);
            assertTrue(phone.setupPending(NativePhoneUnlocksWatch.SETUP_WINDOW_MS - 1));
            assertFalse(phone.setupPending(NativePhoneUnlocksWatch.SETUP_WINDOW_MS));
            phone.armSetup(0);
            phone.disable();
            assertFalse(phone.setupPending(1));
        }
    }

    @Test public void disableSendsTheNativeOffSwitchAndForgetsKeys() {
        try (var watch = new FakeWatch(); var phone = new NativePhoneUnlocksWatch(null, random)) {
            setUp(phone, watch);
            var out = phone.disable();
            assertFalse(out.clearKeys());
            assertFalse(out.keys().enabled());
            assertArrayEquals(new byte[]{8, 1}, only(out, 2).payload());
            assertFalse(phone.enabled());
            assertEquals("not set up", phone.startUnlock(100).log());
        }
        try (var watch = new FakeWatch(); var phone = new NativePhoneUnlocksWatch(null, random)) {
            setUp(phone, watch);
            var out = phone.receive(2, new byte[]{8, 1}, 10);
            assertFalse(out.keys().enabled());
            assertFalse(phone.enabled());
        }
        try (var phone = new NativePhoneUnlocksWatch(null, random)) {
            assertTrue(phone.disable().clearKeys());
        }
    }

    @Test public void lockSendsTheRelockRequestAndKeepsTheKeys() {
        try (var watch = new FakeWatch(); var phone = new NativePhoneUnlocksWatch(null, random)) {
            assertEquals("lock ignored; not set up", phone.relock().log());
            setUp(phone, watch);
            assertEquals("watch unlocked", unlock(phone, watch, 1000));
            var out = phone.relock();
            assertArrayEquals(new byte[]{8, 1}, only(out, 111).payload());
            assertNull(out.keys());
            assertFalse(out.clearKeys());
            assertTrue(phone.enabled());
            assertTrue(OperationalCommandPolicy.isAllowed(NativePhoneUnlocksWatch.command(out.messages().get(0))));
            assertEquals(NativePairedUnlockStatus.TOPIC, NativePhoneUnlocksWatch.topic(111));
            assertEquals("watch unlocked", unlock(phone, watch, 2000));
        }
    }

    @Test public void commandsCarryOnlyPhoneSideMessages() {
        var message = new NativePhoneUnlocksWatch.Message(103, new byte[]{8, 1, 16, 5});
        String command = NativePhoneUnlocksWatch.command(message);
        assertEquals(103, NativePhoneUnlocksWatch.commandType(command));
        assertArrayEquals(message.payload(), NativePhoneUnlocksWatch.commandPayload(command));
        assertTrue(OperationalCommandPolicy.isAllowed(command));
        for (String bad : new String[]{"PHONE_UNLOCKS_WATCH:1002:CAE=", "PHONE_UNLOCKS_WATCH:103:", "PHONE_UNLOCKS_WATCH:103:!!",
                "PHONE_UNLOCKS_WATCH:3:CAE=", "PHONE_UNLOCKS_WATCH:x:CAE=", "PHONE_UNLOCKS_WATCH:" + "1".repeat(9) + ":CAE="}) {
            assertFalse(bad, OperationalCommandPolicy.isAllowed(bad));
        }
        assertThrows(IllegalArgumentException.class, () -> NativePhoneUnlocksWatch.command(new NativePhoneUnlocksWatch.Message(1005, new byte[]{8, 1})));
        // The class-A key reply is never sent unsealed.
        assertThrows(IllegalArgumentException.class, () -> NativePhoneUnlocksWatch.command(new NativePhoneUnlocksWatch.Message(109, new byte[]{8, 1})));
        assertFalse(OperationalCommandPolicy.isAllowed("PHONE_UNLOCKS_WATCH:109:CAE="));
        assertEquals(NativeAutoUnlockEnvelope.TOPIC, NativePhoneUnlocksWatch.topic(109));
        assertEquals(NativePairedUnlockStatus.TOPIC, NativePhoneUnlocksWatch.topic(103));
    }
}
