package dev.applewatchandroid.bridge;

import dev.applewatchandroid.bridge.spi.IdsLinkKind;
import dev.applewatchandroid.bridge.spi.PairingStrategyId;
import org.junit.Assume;
import org.junit.Test;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.Map;

import static org.junit.Assert.*;

/**
 * Loads AWP2 records written by the watchOS 10 fork (Strategy 3 / AARS pairs) and checks that
 * they become ordinary upstream Strategy 3 records without losing key material.
 *
 * <p>{@link #FORK_RECORD} was serialized by the fork's own {@code PairingSessionRecord} (Bridge
 * 0.2.762) from synthetic values: random keys, placeholder UUIDs and addresses. It contains no
 * data from a real pair.</p>
 */
public final class WatchOs10ForkRecordMigrationTest {
    /** Fork 0.2.762 serialization: ACTIVATION_CONFIRMED, RESPONDER, keys acknowledged, SPS metadata. */
    static final String FORK_RECORD = (""
            + "415750320002001a000d027600000000000000250016000005260001000000105787716a723c2bc721ace50bdc0a989d"
            + "00020000004b4157423101010100000000c0010200000000c0010300000000c05dd6d180af5294b26f0100eaf647150f"
            + "990a96a2302d03d02454722ff0aebc40af4c7a33b2c771c84a627f18bf4a1f4810000a000001d015bd23c733be4adeb8"
            + "b0e6d7adbb4af1c8b27d75f7a3e59b69d26f864b97e992dd86df0a1d0a1fb1c6442583ca08906bac9fbfa75735ebda4e"
            + "5d6dcaffb25c36cc2d647a4e3f06ef46d7f3323b41f8382640939601dc679ee04e979f157c59215f85c4f71a9664c177"
            + "ed92c04bebb3b51824facd35bb069cead2a14c637e6da452e2333f2181b1a18919ebfd9c5dcdd9b0066d41ba9f370076"
            + "ff3a23890d3bc501d4c71b0a9a52263be924bebc0e6e63c5399c2007d3bd7df9310d054e7021770739a0dee3ddc3f429"
            + "88d4b8c1d72c118c58e7b257b95339b13dd535ccd656a2f0397c522b396b1004fbb720adfae985c3b46eca28ee2f5dee"
            + "86bc6238368f79c9dfdc8f01acfa2bece88156d33fa1f4f87c76ed5f020fb435cf4c54444fcd783a4a2fe173dd39e140"
            + "5c9307888cb344bf2d2e533e51ac981b61526e2b165de13d727132f5cc22b765f99ae9d14d42345ad1c6cf61af9f1ba9"
            + "3c50f0e7eeca3c26452ae08418a775b9c09025d8f03ac100229c3af39a3315d29481f6275833f6accc05297a7c947824"
            + "44b7980e215ea6e854d4f87b56d67983375143d984ac24d32fcb500d35f64f872976e7e19988661695bfcea443f5eeb0"
            + "4ac06cc4e9a75276a03ce21a649bffbbec0d878128aa25000b000000308b18ea53b5224316963f1fbf8da0a3102b4b1e"
            + "78514bdb1913ac961cc066a2131a5dc483cd5c63d8b0565f15d5fe1f18000c00000046010020141d6051dc3987b92504"
            + "37cb7bbfdf06a9123ee70e0e1a1ce71e4a33b8953562020020e3ad2e72ae025666e5087a7c2a2b900275849b9be87b15"
            + "2010c5df8e1189e634000d00000046010020572671b8a9e10ba129df80595913ba03ae172a2ab25a16e82c16a50a214f"
            + "7358020020ebd7a7a76a1bff5ff9aa3aff009d0507d76d66b7c05256a147c012a4257b7c7c001400000010fd7465726d"
            + "6e7573000d1db6fea1e6ba001500000010fd7465726d6e7573000d9d05b62037e0001600000010fd7465726d6e757300"
            + "0c1db6fea1e6ba001700000010fd7465726d6e7573000c9d05b62037e0001e000000020014001f000000010000200000"
            + "00010100210000000b4170706c65205761746368002200000005323153373100230000002430303030303030302d3030"
            + "30302d343030302d383030302d3030303030303030303061310024000000095761746368352c31300026000000243030"
            + "3030303030302d303030302d343030302d383030302d3030303030303030303062310027000000243030303030303030"
            + "2d303030302d343030302d383030302d30303030303030303030623200290000002430303030303030302d303030302d"
            + "343030302d383030302d303030303030303030306233002a0000008e62706c6973743030d301020304050657636f6d6d"
            + "616e645f100f7370732d6465766963652d756469645f10117370732d70686f6e652d6e756d6265727310055f10243030"
            + "3030303030302d303030302d343030302d383030302d303030303030303030306331a0080f17293d3f66000000000000"
            + "0101000000000000000700000000000000000000000000000067002b000000401053f0b10acdf8af82ae75f41978d8da"
            + "6676586f0bda2c8308d3fcb91a404f904d8f29a2b7c1874c27dae3625dc252a1340f7b325e4b1deb11c402efb03ad038"
            + "abf34440372f4070a1c675a3cde49258441c383a69346fc5bd845d185d82c9c9");
    static final String FORK_REMOTE_CLASS_A = "1053f0b10acdf8af82ae75f41978d8da6676586f0bda2c8308d3fcb91a404f904d8f29a2b7c1874c27dae3625dc252a1340f7b325e4b1deb11c402efb03ad038";
    static final String FORK_LOCAL_CLASS_A = "5ad1c6cf61af9f1ba93c50f0e7eeca3c26452ae08418a775b9c09025d8f03ac100229c3af39a3315d29481f6275833f6accc05297a7c94782444b7980e215ea6e854d4f87b56d67983375143d984ac24d32fcb500d35f64f872976e7e19988661695bfcea443f5eeb04ac06cc4e9a75276a03ce21a649bffbbec0d878128aa25";

    @Test
    public void forkRecordLoadsAsStrategy3PinnedToIos17Profile() {
        byte[] serialized = HexFormat.of().parseHex(FORK_RECORD);
        PairingSessionRecord record = PairingSessionRecord.parse(serialized);
        try {
            assertTrue(record.migratedFromForkLegacyLayout());
            assertEquals(PairingStrategyId.DIRECT_IPSEC_S3, record.pairingStrategy());
            assertEquals(IdsLinkKind.DIRECT_IPSEC_OOBK, record.idsLinkKind());
            assertEquals(CompanionProtocolProfile.IOS_17_1_1, record.pinnedCompanionProfile());
            assertEquals(PairingSessionRecord.DurableState.ACTIVATION_CONFIRMED, record.state());
            assertEquals(37L, record.transitionCounter());
            assertEquals(NrLinkBluetoothPrelude.LocalRole.RESPONDER, record.localRole());
            assertTrue(record.addressesConfirmed());
            assertTrue(record.idsAuthenticationAccepted());
            assertTrue(record.hasObservedSetupEvidence());
            assertTrue(record.hasExchangedIdsDeviceInfo());
            assertTrue(record.isLegacyStrategy());
            assertTrue(record.smpSecureConnections());
            assertNull("fork TLV 43 is not an observed peer maximum", record.observedPeerMaximum());
            assertEquals("Watch5,10", record.peerProductType());
            assertEquals("21S71", record.peerBuildVersion());
            assertNotNull(record.peerSpsMetadata());
            assertNotNull(record.bluetoothBond());

            byte[] classA = record.legacyClassAKeys();
            assertTrue(LegacyNetworkRelayClassAKeys.keysAcknowledged(classA));
            assertArrayEquals(HexFormat.of().parseHex(FORK_REMOTE_CLASS_A), LegacyNetworkRelayClassAKeys.remotePublic(classA));
            assertArrayEquals(HexFormat.of().parseHex(FORK_LOCAL_CLASS_A), LegacyNetworkRelayClassAKeys.localPrivateSnapshot(classA));

            // The Class-D/Class-C reconnect path restores exactly what the fork used.
            AppleNetworkRelayPairingMaterial local = record.restoreLocalMaterial();
            local.destroy();
            record.restoreRemotePeerMaterial().destroy();
            record.innerAddresses().destroy();
            assertArrayEquals("generation UUID (operational pairing id) is unchanged",
                    fields(serialized).get(PairingSessionRecord.FIELD_GENERATION_UUID), record.generationUuid());
        } finally {
            record.destroy();
        }
    }

    @Test
    public void migratedRecordPersistsInCurrentLayoutAndIsStable() {
        byte[] fork = HexFormat.of().parseHex(FORK_RECORD);
        PairingSessionRecord first = PairingSessionRecord.parse(fork);
        byte[] upgraded = first.serialize();
        PairingSessionRecord second = PairingSessionRecord.parse(upgraded);
        try {
            assertFalse(second.migratedFromForkLegacyLayout());
            Map<Integer, byte[]> fields = fields(upgraded);
            assertFalse(fields.containsKey(PairingSessionRecord.FIELD_OBSERVED_PEER_MAXIMUM));
            assertArrayEquals(new byte[]{3}, fields.get(PairingSessionRecord.FIELD_PAIRING_STRATEGY));
            assertArrayEquals(new byte[]{2}, fields.get(PairingSessionRecord.FIELD_IDS_LINK_KIND));
            assertArrayEquals(new byte[]{4}, fields.get(PairingSessionRecord.FIELD_COMPANION_PROFILE));
            assertEquals(AppleNetworkRelayPairingMaterial.PRIVATE_SNAPSHOT_LENGTH,
                    fields.get(PairingSessionRecord.FIELD_LOCAL_NETWORK_MATERIAL).length);
            assertEquals(0, upgraded[11] & WatchOs10ForkRecordMigration.FORK_FLAG_LEGACY_KEYS_ACKNOWLEDGED);
            assertArrayEquals(first.legacyClassAKeys(), second.legacyClassAKeys());
            assertEquals(CompanionProtocolProfile.IOS_17_1_1, second.pinnedCompanionProfile());

            // Every fork field other than the remapped ones is byte-identical.
            Map<Integer, byte[]> original = fields(fork);
            for (Map.Entry<Integer, byte[]> entry : original.entrySet()) {
                int type = entry.getKey();
                if (type == PairingSessionRecord.FIELD_OBSERVED_PEER_MAXIMUM) continue;
                byte[] expected = entry.getValue();
                if (type == PairingSessionRecord.FIELD_LOCAL_NETWORK_MATERIAL) {
                    expected = Arrays.copyOf(expected, AppleNetworkRelayPairingMaterial.PRIVATE_SNAPSHOT_LENGTH);
                }
                assertArrayEquals("TLV " + type, expected, fields.get(type));
            }
            assertArrayEquals(upgraded, second.serialize());

            // Later transitions keep the pin and the Class-A keys.
            PairingSessionRecord negotiated = second.withPreludeNegotiated(NrLinkBluetoothPrelude.LocalRole.RESPONDER);
            try {
                assertEquals(CompanionProtocolProfile.IOS_17_1_1, negotiated.pinnedCompanionProfile());
                assertArrayEquals(first.legacyClassAKeys(), negotiated.legacyClassAKeys());
            } finally {
                negotiated.destroy();
            }
        } finally {
            first.destroy();
            second.destroy();
        }
    }

    @Test
    public void partialForkMarkersAreRejectedRatherThanGuessed() {
        Map<Integer, byte[]> fields = fields(HexFormat.of().parseHex(FORK_RECORD));
        int flags = flags(HexFormat.of().parseHex(FORK_RECORD));

        Map<Integer, byte[]> shortSnapshot = new LinkedHashMap<>(fields);
        shortSnapshot.put(PairingSessionRecord.FIELD_LOCAL_NETWORK_MATERIAL, Arrays.copyOf(
                fields.get(PairingSessionRecord.FIELD_LOCAL_NETWORK_MATERIAL),
                AppleNetworkRelayPairingMaterial.PRIVATE_SNAPSHOT_LENGTH));
        assertRejected(rebuild(HexFormat.of().parseHex(FORK_RECORD), shortSnapshot, flags));

        Map<Integer, byte[]> noClassA = new LinkedHashMap<>(fields);
        noClassA.remove(PairingSessionRecord.FIELD_OBSERVED_PEER_MAXIMUM);
        assertRejected(rebuild(HexFormat.of().parseHex(FORK_RECORD), noClassA, flags));

        Map<Integer, byte[]> badClassA = new LinkedHashMap<>(fields);
        badClassA.put(PairingSessionRecord.FIELD_OBSERVED_PEER_MAXIMUM, new byte[64]);
        assertRejected(rebuild(HexFormat.of().parseHex(FORK_RECORD), badClassA, flags));

        Map<Integer, byte[]> mixed = new LinkedHashMap<>(fields);
        mixed.put(PairingSessionRecord.FIELD_PAIRING_STRATEGY, new byte[]{3});
        assertRejected(rebuild(HexFormat.of().parseHex(FORK_RECORD), mixed, flags));
    }

    @Test
    public void upstreamRecordsDoNotAcceptTheForkFlag() {
        PairingSessionRecord migrated = PairingSessionRecord.parse(HexFormat.of().parseHex(FORK_RECORD));
        byte[] upgraded = migrated.serialize();
        migrated.destroy();
        assertRejected(rebuild(upgraded, fields(upgraded),
                flags(upgraded) | WatchOs10ForkRecordMigration.FORK_FLAG_LEGACY_KEYS_ACKNOWLEDGED));
    }

    /**
     * Optional local check against a decrypted copy of a real fork record. Set
     * {@code AWC_FORK_RECORD_PLAINTEXT} to the plaintext AWP2 file; never commit that file.
     */
    @Test
    public void realForkRecordWhenProvidedLocally() throws Exception {
        String path = System.getenv("AWC_FORK_RECORD_PLAINTEXT");
        Assume.assumeTrue("AWC_FORK_RECORD_PLAINTEXT not set", path != null && !path.isBlank());
        byte[] serialized = Files.readAllBytes(Path.of(path));
        PairingSessionRecord record = PairingSessionRecord.parse(serialized);
        try {
            assertTrue(record.migratedFromForkLegacyLayout());
            assertEquals(PairingStrategyId.DIRECT_IPSEC_S3, record.pairingStrategy());
            assertEquals(CompanionProtocolProfile.IOS_17_1_1, record.pinnedCompanionProfile());
            assertTrue(record.hasLegacyClassAKeys());
            record.restoreLocalMaterial().destroy();
            record.restoreRemotePeerMaterial().destroy();
            byte[] upgraded = record.serialize();
            PairingSessionRecord again = PairingSessionRecord.parse(upgraded);
            try {
                assertArrayEquals(upgraded, again.serialize());
                assertArrayEquals(record.legacyClassAKeys(), again.legacyClassAKeys());
            } finally {
                again.destroy();
                Arrays.fill(upgraded, (byte) 0);
            }
        } finally {
            record.destroy();
            Arrays.fill(serialized, (byte) 0);
        }
    }

    private static void assertRejected(byte[] serialized) {
        assertThrows(IllegalArgumentException.class, () -> PairingSessionRecord.parse(serialized).destroy());
    }

    private static int flags(byte[] serialized) {
        return serialized[11] & 0xff;
    }

    /** AWP2 TLVs in wire order. Header: magic4 ver2 hdrLen2 state2 role1 flags1 counter8 count2 len4. */
    private static Map<Integer, byte[]> fields(byte[] serialized) {
        ByteBuffer buffer = ByteBuffer.wrap(serialized, 0, serialized.length - PairingSessionRecord.DIGEST_LENGTH);
        buffer.position(20);
        int count = buffer.getShort() & 0xffff;
        buffer.getInt();
        Map<Integer, byte[]> fields = new LinkedHashMap<>();
        for (int index = 0; index < count; index++) {
            int type = buffer.getShort() & 0xffff;
            byte[] value = new byte[buffer.getInt()];
            buffer.get(value);
            fields.put(type, value);
        }
        return fields;
    }

    private static byte[] rebuild(byte[] template, Map<Integer, byte[]> fields, int flags) {
        try {
            ByteArrayOutputStream body = new ByteArrayOutputStream();
            fields.entrySet().stream().sorted(Map.Entry.comparingByKey()).forEach(entry -> {
                body.writeBytes(ByteBuffer.allocate(6).putShort((short) (int) entry.getKey())
                        .putInt(entry.getValue().length).array());
                body.writeBytes(entry.getValue());
            });
            byte[] payload = body.toByteArray();
            ByteBuffer header = ByteBuffer.allocate(PairingSessionRecord.HEADER_LENGTH);
            header.put(template, 0, 11).put((byte) flags).put(template, 12, 8)
                    .putShort((short) fields.size()).putInt(payload.length);
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            out.writeBytes(header.array());
            out.writeBytes(payload);
            out.writeBytes(MessageDigest.getInstance("SHA-256").digest(out.toByteArray()));
            return out.toByteArray();
        } catch (Exception impossible) {
            throw new AssertionError(impossible);
        }
    }
}
