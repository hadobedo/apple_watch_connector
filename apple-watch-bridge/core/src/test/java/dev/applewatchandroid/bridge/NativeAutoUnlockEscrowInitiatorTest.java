package dev.applewatchandroid.bridge;

import static org.junit.Assert.*;

import java.security.SecureRandom;
import org.junit.Test;

/** Phone-as-initiator escrow proof (Unlock with iPhone), checked against the existing responder. */
public class NativeAutoUnlockEscrowInitiatorTest {
    @Test public void responderAcceptsTheEscrowedSecretFromAFreshInitiator() {
        var random = new SecureRandom();
        try (var phone = NativeAutoUnlockLocalKey.generate(random); var watch = NativeAutoUnlockLocalKey.generate(random)) {
            byte[] escrow = new byte[32]; random.nextBytes(escrow);
            // Setup: the phone learns the watch's escrow secret from the responder packet.
            try (var initiator = new NativeAutoUnlockStsSession(NativeAutoUnlockStsSession.Role.INITIATOR, phone.seed(), watch.record(), random);
                 var responder = new NativeAutoUnlockStsSession(NativeAutoUnlockStsSession.Role.RESPONDER, watch.seed(), phone.record(), random)) {
                byte[] reply = responder.respond(initiator.start(), escrow);
                try (var finish = initiator.finish(reply)) {
                    assertEquals(68, finish.packet().length);
                    assertArrayEquals(escrow, finish.peerSecret());
                    responder.verifyFinal(finish.packet());
                }
            }
            // Unlock: the phone proves the escrowed secret in a 102-byte final.
            byte[] fresh = new byte[32]; random.nextBytes(fresh);
            try (var initiator = new NativeAutoUnlockStsSession(NativeAutoUnlockStsSession.Role.INITIATOR, phone.seed(), watch.record(), random);
                 var responder = new NativeAutoUnlockStsSession(NativeAutoUnlockStsSession.Role.RESPONDER, watch.seed(), phone.record(), random)) {
                byte[] reply = responder.respond(initiator.start(), fresh);
                try (var finish = initiator.finishEscrow(reply, escrow)) {
                    byte[] packet = finish.packet();
                    assertEquals(102, packet.length);
                    assertEquals(0x64, packet[1]);
                    byte[] token = responder.finishAuthentication(packet, escrow);
                    assertEquals(64, token.length);
                }
            }
        }
    }

    @Test public void wrongEscrowSecretIsRejectedByTheResponder() {
        var random = new SecureRandom();
        try (var phone = NativeAutoUnlockLocalKey.generate(random); var watch = NativeAutoUnlockLocalKey.generate(random)) {
            byte[] escrow = new byte[32], other = new byte[32], fresh = new byte[32];
            random.nextBytes(escrow); random.nextBytes(other); random.nextBytes(fresh);
            try (var initiator = new NativeAutoUnlockStsSession(NativeAutoUnlockStsSession.Role.INITIATOR, phone.seed(), watch.record(), random);
                 var responder = new NativeAutoUnlockStsSession(NativeAutoUnlockStsSession.Role.RESPONDER, watch.seed(), phone.record(), random)) {
                byte[] reply = responder.respond(initiator.start(), fresh);
                try (var finish = initiator.finishEscrow(reply, other)) {
                    assertThrows(IllegalArgumentException.class, () -> responder.finishAuthentication(finish.packet(), escrow));
                }
            }
        }
    }

    @Test public void escrowSecretMustBe32Bytes() {
        var random = new SecureRandom();
        try (var phone = NativeAutoUnlockLocalKey.generate(random); var watch = NativeAutoUnlockLocalKey.generate(random);
             var initiator = new NativeAutoUnlockStsSession(NativeAutoUnlockStsSession.Role.INITIATOR, phone.seed(), watch.record(), random)) {
            initiator.start();
            assertThrows(IllegalArgumentException.class, () -> initiator.finishEscrow(new byte[137], new byte[31]));
            assertThrows(IllegalArgumentException.class, () -> initiator.finishEscrow(new byte[137], new byte[32]));
        }
    }
}
