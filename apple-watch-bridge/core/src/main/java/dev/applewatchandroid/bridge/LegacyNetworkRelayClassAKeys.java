package dev.applewatchandroid.bridge;

import org.bouncycastle.math.ec.rfc8032.Ed25519;

import java.util.Arrays;

/**
 * NetworkRelay Class-A key material of a Strategy 3 pair whose OOB key exchange carried
 * {@code 0xC4ED} (Ed25519[32] || X25519[32]) in both directions.
 *
 * <p>watchOS 10 Strategy 3 Watches send and expect Class-D ({@code 0xC4EB}), Class-C
 * ({@code 0xC4EC}) and Class-A ({@code 0xC4ED}) keys in the pairing SA. The local Class-A
 * private keys and the Watch's Class-A public keys are part of that pair. No Class-A SA is
 * opened on reconnect today (the reference {@code Watch5,10} / {@code 21S71} opens Class-D and
 * Class-C only), but the material cannot be re-derived, so it is kept rather than dropped.</p>
 *
 * <p>Wire layout (field {@link PairingSessionRecord#FIELD_LEGACY_CLASS_A_KEYS}):
 * {@code version(1)=1 | flags(1) | localPrivateSnapshot(128) | remotePublic(64)}, where flags
 * bit 0 records that the Watch acknowledged the exchanged keys.</p>
 */
final class LegacyNetworkRelayClassAKeys {
    static final int VERSION = 1;
    static final int FLAG_KEYS_ACKNOWLEDGED = 1;
    static final int REMOTE_PUBLIC_LENGTH = AppleNetworkRelayPairingMaterial.RAW_KEY_LENGTH * 2;
    static final int ENCODED_LENGTH = 2
            + AppleNetworkRelayPairingMaterial.DATA_CLASS_PRIVATE_SNAPSHOT_LENGTH
            + REMOTE_PUBLIC_LENGTH;

    private LegacyNetworkRelayClassAKeys() {
    }

    static byte[] encode(byte[] localPrivateSnapshot, byte[] remotePublic, boolean keysAcknowledged) {
        byte[] encoded = new byte[ENCODED_LENGTH];
        encoded[0] = (byte) VERSION;
        encoded[1] = (byte) (keysAcknowledged ? FLAG_KEYS_ACKNOWLEDGED : 0);
        if (localPrivateSnapshot == null
                || localPrivateSnapshot.length != AppleNetworkRelayPairingMaterial.DATA_CLASS_PRIVATE_SNAPSHOT_LENGTH
                || remotePublic == null
                || remotePublic.length != REMOTE_PUBLIC_LENGTH) {
            throw new IllegalArgumentException("Legacy Class-A key material has an invalid length");
        }
        System.arraycopy(localPrivateSnapshot, 0, encoded, 2, localPrivateSnapshot.length);
        System.arraycopy(remotePublic, 0, encoded, 2 + localPrivateSnapshot.length, remotePublic.length);
        try {
            validate(encoded);
            return encoded;
        } catch (RuntimeException invalid) {
            Arrays.fill(encoded, (byte) 0);
            throw invalid;
        }
    }

    static void validate(byte[] encoded) {
        if (encoded == null || encoded.length != ENCODED_LENGTH
                || (encoded[0] & 0xff) != VERSION
                || (encoded[1] & ~FLAG_KEYS_ACKNOWLEDGED) != 0) {
            throw new IllegalArgumentException("Legacy Class-A key material is invalid");
        }
        byte[] local = localPrivateSnapshot(encoded);
        byte[] remote = remotePublic(encoded);
        try {
            AppleNetworkRelayPairingMaterial.validateDataClassPrivateSnapshot(local);
            int any = 0;
            for (int index = AppleNetworkRelayPairingMaterial.RAW_KEY_LENGTH; index < remote.length; index++) {
                any |= remote[index];
            }
            if (!Ed25519.validatePublicKeyFull(remote, 0) || any == 0) {
                throw new IllegalArgumentException("Legacy Class-A peer keys are invalid");
            }
        } finally {
            Arrays.fill(local, (byte) 0);
            Arrays.fill(remote, (byte) 0);
        }
    }

    static boolean keysAcknowledged(byte[] encoded) {
        validate(encoded);
        return (encoded[1] & FLAG_KEYS_ACKNOWLEDGED) != 0;
    }

    static byte[] localPrivateSnapshot(byte[] encoded) {
        return Arrays.copyOfRange(encoded, 2, 2 + AppleNetworkRelayPairingMaterial.DATA_CLASS_PRIVATE_SNAPSHOT_LENGTH);
    }

    static byte[] remotePublic(byte[] encoded) {
        int offset = 2 + AppleNetworkRelayPairingMaterial.DATA_CLASS_PRIVATE_SNAPSHOT_LENGTH;
        return Arrays.copyOfRange(encoded, offset, offset + REMOTE_PUBLIC_LENGTH);
    }
}
