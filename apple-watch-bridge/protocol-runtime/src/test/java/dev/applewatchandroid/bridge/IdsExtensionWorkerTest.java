package dev.applewatchandroid.bridge;

import org.junit.Test;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.LinkedBlockingQueue;
import static org.junit.Assert.*;

public final class IdsExtensionWorkerTest {
    @Test public void registryReadOnlyForwardsRequiredDeviceIdentityFields() {
        var snapshot = new NanoRegistryPropertyCodec.PropertiesChanged(true, List.of(
                new NanoRegistryPropertyCodec.Property("UDID", NanoRegistryPropertyCodec.PropertyValue.string("synthetic-device")),
                new NanoRegistryPropertyCodec.Property("productType", NanoRegistryPropertyCodec.PropertyValue.string("Watch1,1")),
                new NanoRegistryPropertyCodec.Property("serialNumber", NanoRegistryPropertyCodec.PropertyValue.string("synthetic-serial"))), 1.0);
        byte[] filtered = IdsExtensionWorker.registryIdentity(snapshot.protobufType(),
                NanoRegistryPropertyCodec.encodePropertiesChanged(snapshot));
        var received = NanoRegistryPropertyCodec.decodePropertiesChanged(filtered);
        assertEquals(List.of("UDID", "productType"), received.properties.stream().map(value -> value.name).toList());
        assertFalse(received.thisIsAllOfThem);
        assertNull(received.bornOn);
    }

    @Test public void extensionBurstLeavesUpstreamHeadroomAndSubscriptionsCoalesce() {
        var queue = new LinkedBlockingQueue<ProtocolHost.OutboundAppMessage>(32);
        UUID epoch = UUID.randomUUID();
        try (var frame = new IdsExtensionFrame(epoch, "com.apple.private.alloy.accountssync",
                IdsSocketPairCodec.COMMAND_DATA, -1, null, null, false, 0, 2, new byte[] {1})) {
            String line = IdsExtensionFrame.SEND + BridgeBase64.encodeToString(frame.encode(), BridgeBase64.NO_WRAP);
            for (int i = 0; i < 40; i++) IdsExtensionWorker.readInput(line, queue);
        }
        assertEquals(IdsExtensionWorker.MAX_QUEUED_FRAMES, queue.size());
        assertEquals(IdsExtensionWorker.MAX_QUEUED_FRAMES, IdsExtensionWorker.queuedFrames(queue));
        for (int i = 0; i < 10; i++) {
            byte[] subscribe = AppleBinaryPropertyList.encode(Map.of("epoch", epoch.toString(),
                    "topics", List.of("com.apple.private.alloy.accountssync")));
            IdsExtensionWorker.readInput(IdsExtensionFrame.SUBSCRIBE
                    + BridgeBase64.encodeToString(subscribe, BridgeBase64.NO_WRAP), queue);
        }
        assertEquals(IdsExtensionWorker.MAX_QUEUED_FRAMES + 1, queue.size());
        assertEquals(1, queue.stream().filter(message -> message.subscription != null).count());
    }

    @Test public void discardedExtensionFrameIsZeroed() {
        var frame = new IdsExtensionFrame(UUID.randomUUID(), "com.apple.private.alloy.accountssync",
                IdsSocketPairCodec.COMMAND_DATA, -1, null, null, false, 0, 2, new byte[] {7, 7});
        IdsExtensionWorker.discard(new ProtocolHost.OutboundAppMessage(frame, null));
        assertArrayEquals(new byte[2], frame.payload());
    }
}
