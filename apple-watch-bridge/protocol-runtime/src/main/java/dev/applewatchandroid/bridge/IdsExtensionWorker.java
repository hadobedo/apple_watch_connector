package dev.applewatchandroid.bridge;

import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.BlockingQueue;

final class IdsExtensionWorker {
    private static final Set<String> REGISTRY_FIELDS =
            Set.of("udid", "producttype", "systemname", "systemversion", "buildversion", "systembuildversion");
    record Subscription(UUID epoch, Set<String> topics) {}
    private Subscription subscription;
    private record Stream(UUID epoch, IdsServiceConnectorName connector, long deadline) {}
    private final Map<UUID, Stream> streams = new java.util.LinkedHashMap<>();
    private final Map<UUID, byte[]> pendingChunks = new java.util.LinkedHashMap<>();

    /** Extension frames share the bounded outbound queue with upstream commands; cap their share. */
    static final int MAX_QUEUED_FRAMES = 4;

    static int queuedFrames(BlockingQueue<ProtocolHost.OutboundAppMessage> queue) {
        int count = 0;
        for (ProtocolHost.OutboundAppMessage queued : queue) if (queued.extension != null) count++;
        return count;
    }

    /** Releases a queued extension message on paths that cannot deliver it (legacy link, teardown). */
    static void discard(ProtocolHost.OutboundAppMessage message) {
        if (message.extension != null) message.extension.close();
    }

    static void readInput(String line, BlockingQueue<ProtocolHost.OutboundAppMessage> queue) {
        byte[] bytes = null;
        IdsExtensionFrame frame = null;
        try {
            boolean subscribing = line.startsWith(IdsExtensionFrame.SUBSCRIBE);
            String prefix = subscribing ? IdsExtensionFrame.SUBSCRIBE : IdsExtensionFrame.SEND;
            String encoded = line.substring(prefix.length());
            int max = subscribing ? 8192 : IdsExtensionFrame.MAX_FRAME;
            if (encoded.length() > (max + 2) / 3 * 4) return;
            bytes = BridgeBase64.decode(encoded, BridgeBase64.NO_WRAP);
            if (subscribing) {
                Object decoded = AppleBinaryPropertyList.decodeBounded(bytes, max);
                if (!(decoded instanceof Map<?, ?> map) || !(map.get("topics") instanceof List<?> names)
                        || names.size() > 48) return;
                var topics = new LinkedHashSet<String>();
                for (Object name : names) {
                    if (!(name instanceof String topic) || !IdsExtensionFrame.validTopic(topic)) return;
                    topics.add(topic);
                }
                var subscription = new Subscription(IdsExtensionFrame.uuid(map.get("epoch")), Set.copyOf(topics));
                // Only the latest subscription matters; never let a burst occupy upstream queue slots.
                queue.removeIf(queued -> queued.subscription != null);
                if (!queue.offer(new ProtocolHost.OutboundAppMessage(null, subscription)))
                    ProtocolHost.log("IDS extension subscription rejected: outbound queue is full.");
            } else {
                frame = IdsExtensionFrame.decode(bytes);
                if (queuedFrames(queue) >= MAX_QUEUED_FRAMES) {
                    ProtocolHost.log("IDS extension frame rejected: extension backlog is full.");
                } else if (queue.offer(new ProtocolHost.OutboundAppMessage(frame, null))) {
                    frame = null;
                }
            }
        } catch (IllegalArgumentException invalid) {
            ProtocolHost.log("IDS extension input rejected.");
        } finally {
            if (bytes != null) Arrays.fill(bytes, (byte) 0);
            if (frame != null) frame.close();
        }
    }

    void handle(ModernIdsSessionRunner runner, ProtocolHost.OutboundAppMessage message, int remoteCid) {
        if (message.subscription != null) {
            if (runner.operationalSnapshotPublished && runner.clockFaceObservationEpoch.equals(message.subscription.epoch()))
                subscription = message.subscription;
            expireStreams(runner);
            return;
        }
        try (var frame = message.extension) {
            if (!isEnabled(runner, frame.topic()) || !frame.epoch().equals(runner.clockFaceObservationEpoch)) return;
            expireStreams(runner);
            if (frame.command() >= IdsExtensionFrame.RAW_OPEN) {
                sendStream(runner, frame, remoteCid);
            } else {
                runner.outputProcessor.processModernIdsOutput(runner.activeIdsBridge.sendExtension(frame), remoteCid, "IDS extension");
            }
            runner.flushPendingIdsFrames(remoteCid);
        } catch (Exception unavailable) {
            ProtocolHost.log("IDS extension delivery unavailable.");
        }
    }

    void pump(ModernIdsSessionRunner runner, int remoteCid) {
        if (streams.isEmpty() || runner.activeIdsBridge == null) return;
        expireStreams(runner);
        for (var entry : new java.util.ArrayList<>(pendingChunks.entrySet())) {
            UUID id = entry.getKey();
            Stream stream = streams.get(id);
            if (stream == null || !runner.activeIdsBridge.ids().extensionStreamWritable(stream.connector())) continue;
            byte[] chunk = pendingChunks.remove(id);
            try {
                var out = runner.activeIdsBridge.sendRawStreamBytes(stream.connector().encode(), chunk);
                runner.outputProcessor.processModernIdsOutput(out, remoteCid, "IDS extension stream data");
                runner.flushPendingIdsFrames(remoteCid);
                publishStream(runner, id, stream, IdsExtensionFrame.RAW_ACK, new byte[0]);
            } catch (Exception unavailable) {
                streams.remove(id);
                runner.activeIdsBridge.ids().closeExtensionStream(stream.connector());
                publishStream(runner, id, stream, IdsExtensionFrame.RAW_CLOSE, new byte[0]);
            } finally { Arrays.fill(chunk, (byte) 0); }
        }
    }

    private void removePending(UUID id) {
        byte[] pending = pendingChunks.remove(id);
        if (pending != null) Arrays.fill(pending, (byte) 0);
    }

    private void expireStreams(ModernIdsSessionRunner runner) {
        for (var entry : new java.util.ArrayList<>(streams.entrySet())) {
            Stream stream = entry.getValue();
            if (!stream.epoch().equals(runner.clockFaceObservationEpoch)) {
                streams.remove(entry.getKey());
                removePending(entry.getKey());
            } else if (!isEnabled(runner, stream.connector().service) || BridgeClock.elapsedRealtime() >= stream.deadline()) {
                streams.remove(entry.getKey());
                removePending(entry.getKey());
                runner.activeIdsBridge.ids().closeExtensionStream(stream.connector());
                publishStream(runner, entry.getKey(), stream, IdsExtensionFrame.RAW_CLOSE, new byte[0]);
            }
        }
    }

    private void sendStream(ModernIdsSessionRunner runner, IdsExtensionFrame frame, int remoteCid) throws Exception {
        UUID id = frame.message();
        if (id == null || id.version() != 4 || id.variant() != 2) return;
        var ids = runner.activeIdsBridge.ids();
        Stream stream = streams.get(id);
        if (frame.command() == IdsExtensionFrame.RAW_OPEN) {
            if (stream != null || frame.payload().length > 4096 || streams.size() >= 4) return;
            var connector = IdsServiceConnectorName.of("account", frame.topic(),
                    "_" + id.toString().toUpperCase(java.util.Locale.ROOT));
            ids.allowExtensionStream(connector);
            stream = new Stream(frame.epoch(), connector, BridgeClock.elapsedRealtime() + 600_000);
            streams.put(id, stream);
            try (var bootstrap = new IdsExtensionFrame(frame.epoch(), frame.topic(),
                    IdsSocketPairCodec.COMMAND_DATA, -1, null, null, false, 1, 0, frame.payload())) {
                runner.outputProcessor.processModernIdsOutput(runner.activeIdsBridge.sendExtension(bootstrap),
                        remoteCid, "IDS extension stream open");
            } catch (Exception unavailable) {
                streams.remove(id);
                ids.closeExtensionStream(connector);
                throw unavailable;
            }
        } else if (stream != null && frame.topic().equals(stream.connector().service)
                && stream.epoch().equals(frame.epoch())) {
            if (frame.command() == IdsExtensionFrame.RAW_CLOSE) {
                streams.remove(id);
                removePending(id);
                ids.closeExtensionStream(stream.connector());
            } else if (frame.command() == IdsExtensionFrame.RAW_DATA && frame.payload().length > 0
                    && frame.payload().length <= 16 * 1024) {
                if (pendingChunks.containsKey(id)) return;
                pendingChunks.put(id, frame.payload().clone());
                pump(runner, remoteCid);
            }
        }
    }

    private void publishStream(ModernIdsSessionRunner runner, UUID id, Stream stream, int command, byte[] payload) {
        try (var frame = new IdsExtensionFrame(stream.epoch(), stream.connector().service, command, -1,
                id, null, false, 0, 0, payload)) {
            write(frame);
        }
    }

    private boolean isEnabled(ModernIdsSessionRunner runner, String topic) {
        return subscription != null && runner.operationalSnapshotPublished
                && subscription.epoch().equals(runner.clockFaceObservationEpoch) && subscription.topics().contains(topic);
    }

    boolean publish(ModernIdsSessionRunner runner, IdsModernSessionCoordinator.SessionEvent event) {
        if (event.topic == null || !isEnabled(runner, event.topic)) return false;
        if (event.type == IdsModernSessionCoordinator.EventType.RAW_STREAM_JOINED
                || event.type == IdsModernSessionCoordinator.EventType.RAW_STREAM_RECEIVED
                || event.type == IdsModernSessionCoordinator.EventType.RAW_STREAM_SUPERSEDED) {
            for (var entry : streams.entrySet()) {
                Stream stream = entry.getValue();
                if (stream.epoch().equals(subscription.epoch()) && stream.connector().encode().equals(event.service)) {
                    int command = switch (event.type) {
                        case RAW_STREAM_JOINED -> IdsExtensionFrame.RAW_READY;
                        case RAW_STREAM_RECEIVED -> IdsExtensionFrame.RAW_DATA;
                        default -> IdsExtensionFrame.RAW_CLOSE;
                    };
                    byte[] payload = event.payload();
                    try { publishStream(runner, entry.getKey(), stream, command, payload); }
                    finally { Arrays.fill(payload, (byte) 0); }
                    break;
                }
            }
            return true;
        }
        boolean protobuf = event.type == IdsModernSessionCoordinator.EventType.PROTOBUF_RECEIVED;
        if (!protobuf && event.type != IdsModernSessionCoordinator.EventType.DATA_RECEIVED) return true;
        int command = protobuf ? IdsSocketPairCodec.COMMAND_PROTOBUF : event.command;
        int type = protobuf ? event.protobufType : -1;
        if (!IdsExtensionFrame.validSelector(command, type)) return true;
        byte[] payload = event.payload(), filtered = null;
        try {
            if (payload.length > IdsExtensionFrame.MAX_PAYLOAD) return true;
            boolean registry = NanoRegistryPropertyCodec.CLASS_C_SERVICE.equals(event.topic);
            var ids = runner.activeIdsBridge.ids();
            if (registry) {
                filtered = registryIdentity(type, payload);
                if (filtered == null) return true;
            }
            try (var frame = new IdsExtensionFrame(subscription.epoch(), event.topic, command, type,
                    IdsExtensionFrame.uuid(event.messageUuid), IdsExtensionFrame.uuid(event.peerResponseIdentifier),
                    (event.flags & IdsSocketPairCodec.FLAG_EXPECTS_PEER_RESPONSE) != 0, 0, 0,
                    registry ? filtered : payload,
                    registry ? ids.observedPeerSystemName() : null,
                    registry ? ids.observedPeerProductVersion() : null,
                    registry ? ids.observedPeerBuildVersion() : null)) {
                write(frame);
            }
        } catch (IllegalArgumentException invalid) {
            ProtocolHost.log("IDS extension event rejected.");
        } finally {
            Arrays.fill(payload, (byte) 0);
            if (filtered != null) Arrays.fill(filtered, (byte) 0);
        }
        return true;
    }

    static byte[] registryIdentity(int type, byte[] payload) {
        NanoRegistryPropertyCodec.ApplicationMessage registry = switch (type) {
            case NanoRegistryPropertyCodec.TYPE_PROPERTIES_CHANGED -> NanoRegistryPropertyCodec.decodePropertiesChanged(payload);
            case NanoRegistryPropertyCodec.TYPE_PROPERTY_REQUEST -> NanoRegistryPropertyCodec.decodePropertyResponse(payload);
            default -> null;
        };
        if (registry == null) return null;
        try {
            var properties = registry instanceof NanoRegistryPropertyCodec.PropertiesChanged snapshot
                    ? snapshot.properties : ((NanoRegistryPropertyCodec.PropertyResponse) registry).properties;
            var selected = properties.stream()
                    .filter(property -> REGISTRY_FIELDS.contains(property.name.toLowerCase(java.util.Locale.ROOT)))
                    .collect(java.util.stream.Collectors.toUnmodifiableList()); // Stream.toList() is API 34
            if (selected.isEmpty()) return null;
            return registry instanceof NanoRegistryPropertyCodec.PropertiesChanged
                    ? NanoRegistryPropertyCodec.encodePropertiesChanged(
                            new NanoRegistryPropertyCodec.PropertiesChanged(false, selected, null))
                    : NanoRegistryPropertyCodec.encodePropertyResponse(new NanoRegistryPropertyCodec.PropertyResponse(selected));
        } finally { registry.destroy(); }
    }

    private static void write(IdsExtensionFrame frame) {
        byte[] encoded = frame.encode();
        try {
            System.out.println(IdsExtensionFrame.RX + BridgeBase64.encodeToString(encoded, BridgeBase64.NO_WRAP));
            System.out.flush();
        } finally { Arrays.fill(encoded, (byte) 0); }
    }
}
