package dev.applewatchandroid.bridge;

import dev.applewatchandroid.bridge.spi.IdsLinkKind;
import dev.applewatchandroid.bridge.spi.PairingStrategyId;

import java.util.Arrays;
import java.util.Map;

/**
 * Reads AWP2 version-2 records written by the watchOS 10 fork (Bridge 0.2.4xx..0.2.76x)
 * for Strategy 3 ("AARS") pairs, and maps them onto the upstream Strategy 3 layout in memory.
 *
 * <p>That fork predates TLV 43..50 upstream and used two encodings upstream later assigned
 * differently:</p>
 * <ul>
 *   <li>TLV 43 held the Watch's NetworkRelay Class-A public keys (64 bytes,
 *       Ed25519 || X25519). Upstream TLV 43 is the 2-byte observed peer maximum.</li>
 *   <li>Header flag bit 6 meant "legacy keys acknowledged". Upstream has no bit 6.</li>
 *   <li>TLV 10 was the upstream NetworkRelay private snapshot followed by a 128-byte local
 *       Class-A data-class snapshot.</li>
 *   <li>No TLV 45/46: those records are Strategy 3 over {@code terminusLink} with
 *       Watch-initiated Class-D/Class-C SAs, identical to upstream
 *       {@link PairingStrategyId#DIRECT_IPSEC_S3} / {@link IdsLinkKind#DIRECT_IPSEC_OOBK}.</li>
 * </ul>
 *
 * <p>A record is treated as fork layout only when all fork-only markers agree: no TLV 44..50,
 * TLV 43 of exactly 64 bytes, and a TLV 10 of exactly the extended snapshot length. Partial
 * matches are rejected rather than guessed. The mapping is lossless: the Class-A keys and the
 * acknowledgement flag move to TLV 50, the pair is pinned to
 * {@link CompanionProtocolProfile#IOS_17_1_1} (TLV 49), which is the identity the Watch was set
 * up against. Everything else is byte-identical. The next persist writes the upstream layout.</p>
 */
final class WatchOs10ForkRecordMigration {
    static final int FORK_FLAG_LEGACY_KEYS_ACKNOWLEDGED = 1 << 6;
    static final int FORK_LOCAL_SNAPSHOT_LENGTH = AppleNetworkRelayPairingMaterial.PRIVATE_SNAPSHOT_LENGTH
            + AppleNetworkRelayPairingMaterial.DATA_CLASS_PRIVATE_SNAPSHOT_LENGTH;

    private WatchOs10ForkRecordMigration() {
    }

    /**
     * Returns {@code true} when {@code fields}/{@code flags} use the fork layout. Throws when they
     * carry only some of the fork markers.
     */
    static boolean isForkLegacyLayout(Map<Integer, byte[]> fields, int flags) {
        byte[] field43 = fields.get(PairingSessionRecord.FIELD_OBSERVED_PEER_MAXIMUM);
        byte[] local = fields.get(PairingSessionRecord.FIELD_LOCAL_NETWORK_MATERIAL);
        boolean forkClassA = field43 != null
                && field43.length == LegacyNetworkRelayClassAKeys.REMOTE_PUBLIC_LENGTH;
        boolean forkSnapshot = local != null && local.length == FORK_LOCAL_SNAPSHOT_LENGTH;
        boolean forkFlag = (flags & FORK_FLAG_LEGACY_KEYS_ACKNOWLEDGED) != 0;
        if (!forkClassA && !forkSnapshot && !forkFlag) {
            return false;
        }
        boolean upstreamOnlyFields = false;
        for (int type = PairingSessionRecord.FIELD_OBSERVED_PEER_BUILD;
                type <= PairingSessionRecord.FIELD_LEGACY_CLASS_A_KEYS; type++) {
            upstreamOnlyFields |= fields.containsKey(type);
        }
        if (!forkClassA || !forkSnapshot || upstreamOnlyFields
                || (flags & PairingSessionRecord.FLAG_MODERN_PAIRING) != 0) {
            throw new IllegalArgumentException("Pairing session record mixes legacy fork and current layouts");
        }
        return true;
    }

    /**
     * Rewrites fork-layout {@code fields} in place into the upstream Strategy 3 layout and returns
     * the upstream header flags. Replaced values are wiped.
     */
    static int migrate(Map<Integer, byte[]> fields, int flags) {
        byte[] remoteClassA = fields.remove(PairingSessionRecord.FIELD_OBSERVED_PEER_MAXIMUM);
        byte[] extendedSnapshot = fields.get(PairingSessionRecord.FIELD_LOCAL_NETWORK_MATERIAL);
        byte[] localClassA = null;
        try {
            int split = AppleNetworkRelayPairingMaterial.PRIVATE_SNAPSHOT_LENGTH;
            localClassA = Arrays.copyOfRange(extendedSnapshot, split, extendedSnapshot.length);
            fields.put(PairingSessionRecord.FIELD_LOCAL_NETWORK_MATERIAL,
                    Arrays.copyOfRange(extendedSnapshot, 0, split));
            fields.put(PairingSessionRecord.FIELD_LEGACY_CLASS_A_KEYS,
                    LegacyNetworkRelayClassAKeys.encode(localClassA, remoteClassA,
                            (flags & FORK_FLAG_LEGACY_KEYS_ACKNOWLEDGED) != 0));
            fields.put(PairingSessionRecord.FIELD_PAIRING_STRATEGY,
                    new byte[]{(byte) PairingStrategyId.DIRECT_IPSEC_S3.wireId()});
            fields.put(PairingSessionRecord.FIELD_IDS_LINK_KIND,
                    new byte[]{(byte) IdsLinkKind.DIRECT_IPSEC_OOBK.wireValue()});
            fields.put(PairingSessionRecord.FIELD_COMPANION_PROFILE,
                    new byte[]{(byte) CompanionProtocolProfile.IOS_17_1_1.wireId});
            return flags & ~FORK_FLAG_LEGACY_KEYS_ACKNOWLEDGED;
        } finally {
            wipe(remoteClassA);
            wipe(extendedSnapshot);
            wipe(localClassA);
        }
    }

    private static void wipe(byte[] value) {
        if (value != null) Arrays.fill(value, (byte) 0);
    }
}
