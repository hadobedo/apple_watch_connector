package dev.applewatchandroid.bridge;

import android.app.Application;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.ServiceConnection;
import android.os.Bundle;
import android.os.Handler;
import android.os.IBinder;
import android.os.Looper;
import android.os.RemoteException;

import dev.applewatchandroid.bridge.plugin.IIdsExtension;
import dev.applewatchandroid.bridge.plugin.IIdsHandler;
import dev.applewatchandroid.bridge.plugin.IdsExtension;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;
import java.util.function.Consumer;

/** Plugin-side Binder client. All feature callbacks run on the plugin main looper. */
public final class PluginWatchLink extends Application {
    private static PluginWatchLink instance;
    private volatile IIdsExtension bridge;
    private final Handler main = new Handler(Looper.getMainLooper());
    private final ArrayList<Consumer<Bundle>> listeners = new ArrayList<>();
    private final java.util.concurrent.ConcurrentHashMap<UUID, WatchDeveloperService> streams =
            new java.util.concurrent.ConcurrentHashMap<>();
    private UUID registryRequest;
    private UUID registryEpoch;
    private long registryDeadline;
    private final IIdsHandler handler = new IIdsHandler.Stub() {
        @Override public void onMessage(Bundle message) {
            main.post(() -> receive(message));
        }
    };

    @Override public void onCreate() {
        super.onCreate();
        instance = this;
        if (getPackageName().equals(Application.getProcessName())) bind();
    }

    private void bind() {
        try {
            if (getPackageManager().checkSignatures(getPackageName(), IdsExtension.BRIDGE)
                    != android.content.pm.PackageManager.SIGNATURE_MATCH) return;
            bindService(new Intent().setComponent(new ComponentName(IdsExtension.BRIDGE, IdsExtension.SERVICE)),
                    new ServiceConnection() {
                        @Override public void onServiceConnected(ComponentName name, IBinder service) {
                            IIdsExtension connected = IIdsExtension.Stub.asInterface(service);
                            try {
                                if (connected.version() != IdsExtension.VERSION) return;
                                for (String topic : new String[] {NativeAnisetteRead.TOPIC, NativeOctagonPacket.TOPIC,
                                        })
                                    connected.register(topic, IdsExtension.DICTIONARY, -1, handler);
                                connected.register(NativeFindMyCompanionCodec.TOPIC, IdsExtension.DATA, -1, handler);
                                connected.register(WatchAccountQuery.TOPIC, IdsExtension.DATA, -1, handler);
                                connected.register(NanoRegistryPropertyCodec.CLASS_C_SERVICE, IdsExtension.PROTOBUF,
                                        NanoRegistryPropertyCodec.TYPE_PROPERTIES_CHANGED, handler);
                                connected.register(NanoRegistryPropertyCodec.CLASS_C_SERVICE, IdsExtension.PROTOBUF,
                                        NanoRegistryPropertyCodec.TYPE_PROPERTY_REQUEST, handler);
                                registerStreams(connected);
                                bridge = connected;
                            } catch (RemoteException | SecurityException unavailable) { bridge = null; }
                        }
                        @Override public void onServiceDisconnected(ComponentName name) { bridge = null; }
                        @Override public void onBindingDied(ComponentName name) {
                            bridge = null;
                            unbindService(this);
                            bind();
                        }
                    }, Context.BIND_AUTO_CREATE);
        } catch (SecurityException unavailable) { bridge = null; }
    }

    static Bundle context() {
        IIdsExtension link = instance == null ? null : instance.bridge;
        if (link != null) try { return link.pairingContext(); }
        catch (RemoteException | SecurityException unavailable) { }
        return Bundle.EMPTY;
    }

    static Bundle watchAccountStatus(String epoch, boolean refresh) {
        IIdsExtension link = instance == null ? null : instance.bridge;
        if (link != null && epoch != null) try {
            Bundle result = link.watchAccountStatus(epoch, refresh);
            if (result != null) return result;
        } catch (RemoteException | SecurityException unavailable) { }
        return Bundle.EMPTY;
    }

    static UUID readyEpoch() {
        return IdsExtensionFrame.uuid(context().getString("epoch"));
    }

    static String currentPairing() { return context().getString("pair"); }

    static boolean send(UUID epoch, String topic, int command, int type, UUID message,
            UUID responseTo, boolean expectsReply, int protection, int priority, byte[] payload) {
        IIdsExtension link = instance == null ? null : instance.bridge;
        if (link == null || epoch == null) return false;
        Bundle frame = new Bundle();
        frame.putString("topic", topic);
        frame.putInt("command", command);
        frame.putInt("type", type);
        if (message != null) frame.putString("message", message.toString());
        if (responseTo != null) frame.putString("responseTo", responseTo.toString());
        frame.putBoolean("expectsReply", expectsReply);
        frame.putInt("protection", protection);
        frame.putInt("priority", priority);
        frame.putByteArray("payload", payload);
        try { return link.send(epoch.toString(), frame); }
        catch (RemoteException | SecurityException unavailable) { return false; }
    }

    static boolean sendCommand(String command, UUID request, UUID epoch) {
        if (!"REQUEST_REGISTRY".equals(command)) throw new IllegalArgumentException("Unsupported registry operation");
        IIdsExtension link = instance == null ? null : instance.bridge;
        if (link == null || request == null || epoch == null) return false;
        var owner = instance;
        owner.registryRequest = request;
        owner.registryEpoch = epoch;
        owner.registryDeadline = android.os.SystemClock.elapsedRealtime() + 60_000;
        try { return link.requestWatchRegistry(epoch.toString(), request.toString()); }
        catch (RemoteException | SecurityException unavailable) { return false; }
    }

    static void addListener(Consumer<Bundle> listener) { instance.listeners.add(listener); }
    static void removeListener(Consumer<Bundle> listener) { instance.listeners.remove(listener); }

    private void receive(Bundle event) {
        byte[] bytes = event.getByteArray("payload");
        if (bytes == null) return;
        try {
            UUID epoch = IdsExtensionFrame.uuid(event.getString("epoch"));
            if (epoch == null || !epoch.equals(readyEpoch())) return;
            String incoming = event.getString("topic");
            if (NanoRegistryPropertyCodec.CLASS_C_SERVICE.equals(incoming)) observeRegistry(event, bytes, epoch);
            if (NativeFindMyCompanionCodec.TOPIC.equals(incoming)
                    && event.getInt("command") == IdsExtension.DATA && event.getBoolean("expectsReply")
                    && event.getString("responseTo") == null) {
                byte[] reply = NativeFindMyCompanionCodec.reply(bytes);
                if (reply != null) try {
                    send(epoch, incoming, IdsExtension.DATA, -1, null,
                            IdsExtensionFrame.uuid(event.getString("message")), false, 0, NativeFindMyCompanionCodec.LANE_PRIORITY, reply);
                } finally { Arrays.fill(reply, (byte) 0); }
            }
            if (NativeOctagonPacket.TOPIC.equals(incoming)) observeTrust(event, bytes, epoch);
            receiveStream(event, bytes, epoch);
            for (var listener : new ArrayList<>(listeners)) listener.accept(event);
        } catch (IllegalArgumentException invalid) {
            // IPC payload originates from a paired peer. Ignore malformed application data.
        } finally { Arrays.fill(bytes, (byte) 0); event.clear(); }
    }

    private void observeRegistry(Bundle event, byte[] payload, UUID epoch) {
        if (!epoch.equals(registryEpoch) || registryRequest == null || android.os.SystemClock.elapsedRealtime() >= registryDeadline) return;
        NanoRegistryPropertyCodec.ApplicationMessage registry = event.getInt("type") == NanoRegistryPropertyCodec.TYPE_PROPERTIES_CHANGED
                ? NanoRegistryPropertyCodec.decodePropertiesChanged(payload)
                : NanoRegistryPropertyCodec.decodePropertyResponse(payload);
        try {
            var properties = registry instanceof NanoRegistryPropertyCodec.PropertiesChanged changed
                    ? changed.properties : ((NanoRegistryPropertyCodec.PropertyResponse) registry).properties;
            var watch = NativeWatchAuthTarget.observe(properties);
            if (!watch.fields().containsKey("UDID")) return;
            var software = new LinkedHashMap<String, String>();
            for (String field : new String[] {"systemName", "systemVersion", "buildVersion"}) {
                String value = event.getString(field, watch.fields().get(field));
                if (value != null) software.put(field, value);
            }
            byte[] scoped = AppleBinaryPropertyList.encode(Map.of(
                    "version", 1L, "pair", event.getString("pair"), "epoch", epoch.toString(),
                    "request", registryRequest.toString(), "expiresAt", System.currentTimeMillis() + 120_000L,
                    "fields", watch.fields(), "propertyNames", watch.propertyNames(), "software", software));
            try {
                writePrivate("apple-watch-auth-target.bplist", scoped);
                event.putString("registryRequest", registryRequest.toString());
                registryRequest = null;
            } finally { Arrays.fill(scoped, (byte) 0); }
        } catch (java.io.IOException unavailable) {
            // Caller reports a registry read timeout.
        } finally { registry.destroy(); }
    }

    static void writePrivate(String name, byte[] bytes) throws java.io.IOException {
        Path directory = instance.getFilesDir().toPath();
        Path temporary = Files.createTempFile(directory, "watch-context-", ".bplist",
                java.nio.file.attribute.PosixFilePermissions.asFileAttribute(
                        java.nio.file.attribute.PosixFilePermissions.fromString("rw-------")));
        try {
            Files.write(temporary, bytes);
            Files.move(temporary, directory.resolve(name), java.nio.file.StandardCopyOption.ATOMIC_MOVE,
                    java.nio.file.StandardCopyOption.REPLACE_EXISTING);
        } finally { Files.deleteIfExists(temporary); }
    }

    private static void observeTrust(Bundle event, byte[] bytes, UUID epoch) {
        try (var frame = new NativeOctagonWire.Frame(UUID.fromString(event.getString("pair")), epoch,
                IdsExtensionFrame.uuid(event.getString("message")), IdsExtensionFrame.uuid(event.getString("responseTo")),
                event.getBoolean("expectsReply"), bytes)) {
            byte[] wire = NativeOctagonWire.encode(frame);
            try { WatchOctagonSetup.receive(wire); }
            finally { Arrays.fill(wire, (byte) 0); }
        }
    }

    private static void registerStreams(IIdsExtension connected) throws RemoteException {
        for (int command : new int[] {IdsExtensionFrame.RAW_READY, IdsExtensionFrame.RAW_DATA,
                IdsExtensionFrame.RAW_CLOSE, IdsExtensionFrame.RAW_ACK})
            connected.register(WatchDeveloperService.TOPIC, command, -1, instance.handler);
    }

    private void receiveStream(Bundle event, byte[] bytes, UUID epoch) {
        if (!WatchDeveloperService.TOPIC.equals(event.getString("topic"))) return;
        UUID id = IdsExtensionFrame.uuid(event.getString("message"));
        WatchDeveloperService relay = id == null ? null : streams.get(id);
        if (relay == null || !relay.epoch().equals(epoch)) return;
        switch (event.getInt("command")) {
            case IdsExtensionFrame.RAW_READY -> relay.ready();
            case IdsExtensionFrame.RAW_DATA -> relay.receive(bytes);
            case IdsExtensionFrame.RAW_ACK -> relay.acknowledge();
            case IdsExtensionFrame.RAW_CLOSE -> relay.close();
        }
    }

    static boolean openStream(WatchDeveloperService relay) {
        if (instance.streams.size() >= 4 || instance.streams.putIfAbsent(relay.id(), relay) != null) return false;
        if (sendStream(relay, IdsExtensionFrame.RAW_OPEN, relay.bootstrap())) return true;
        instance.streams.remove(relay.id(), relay);
        return false;
    }

    static boolean sendStream(WatchDeveloperService relay, int command, byte[] bytes) {
        try {
            return send(relay.epoch(), WatchDeveloperService.TOPIC, command, -1, relay.id(),
                    null, false, 0, 0, bytes);
        } finally { Arrays.fill(bytes, (byte) 0); }
    }

    static void closeStream(WatchDeveloperService relay) {
        PluginWatchLink owner = instance;
        if (owner != null && owner.streams.remove(relay.id(), relay))
            sendStream(relay, IdsExtensionFrame.RAW_CLOSE, new byte[0]);
    }
}
