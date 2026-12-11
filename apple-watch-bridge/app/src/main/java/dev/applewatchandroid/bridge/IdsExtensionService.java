package dev.applewatchandroid.bridge;

import android.app.Service;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.os.Binder;
import android.os.Bundle;
import android.os.IBinder;
import android.os.RemoteException;

import dev.applewatchandroid.bridge.plugin.IIdsExtension;
import dev.applewatchandroid.bridge.plugin.IIdsHandler;
import dev.applewatchandroid.bridge.plugin.IdsExtension;

import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

/** Authenticated application-level access to the currently activated IDS session. */
public final class IdsExtensionService extends Service {
    private static volatile IdsExtensionService active;
    private static final String REGISTRY = NanoRegistryPropertyCodec.CLASS_C_SERVICE;
    private static final String SECURE_DICTIONARY = "com.apple.private.alloy.octagon";
    private static final String STREAM = "com.apple.private.alloy.companionproxy";
    private static final Set<String> DICTIONARIES = Set.of(
            "com.apple.private.alloy.anisette", "com.apple.private.alloy.fmd.local", SECURE_DICTIONARY);
    private static final Set<String> DATA = Set.of(
            "com.apple.private.alloy.accountssync", "com.apple.private.alloy.fmd.local");
    private static final String OPT_IN_PREFS = "ids_extension";
    /** The opted-in plugin install, identified by its first-install time so a reinstall must opt in again. */
    private static final String OPT_IN_INSTALL = "enabledInstall";
    private WatchAccountMonitor accounts;
    private final Map<IBinder, Registration> registrations = new HashMap<>();

    static boolean requiresMessageProtection(String topic) { return SECURE_DICTIONARY.equals(topic); }

    static boolean allows(String topic, int command, int type, boolean sending) {
        if (!IdsExtensionFrame.validTopic(topic) || !IdsExtensionFrame.validSelector(command, type)) return false;
        return switch (command) {
            case IdsSocketPairCodec.COMMAND_DATA -> DATA.contains(topic);
            case IdsSocketPairCodec.COMMAND_DICTIONARY -> DICTIONARIES.contains(topic);
            case IdsSocketPairCodec.COMMAND_PROTOBUF -> !sending && REGISTRY.equals(topic)
                    && (type == NanoRegistryPropertyCodec.TYPE_PROPERTIES_CHANGED
                            || type == NanoRegistryPropertyCodec.TYPE_PROPERTY_REQUEST);
            case IdsExtensionFrame.RAW_OPEN -> sending && STREAM.equals(topic);
            case IdsExtensionFrame.RAW_READY, IdsExtensionFrame.RAW_ACK -> !sending && STREAM.equals(topic);
            case IdsExtensionFrame.RAW_DATA, IdsExtensionFrame.RAW_CLOSE -> STREAM.equals(topic);
            default -> false;
        };
    }
    private record Selector(String topic, int command, int type) {}
    private record Registration(IIdsHandler handler, IBinder.DeathRecipient death, Set<Selector> selectors) {}

    private final IIdsExtension.Stub binder = new IIdsExtension.Stub() {
        @Override public int version() {
            authorize();
            return IdsExtension.VERSION;
        }

        @Override public Bundle pairingContext() {
            authorize();
            var context = OperationalWatchService.extensionContext();
            accounts.addCached(context);
            return context;
        }

        @Override public boolean register(String topic, int command, int type, IIdsHandler handler) {
            authorize();
            if (!allows(topic, command, type, false) || handler == null)
                return false;
            if (!add(new Selector(topic, command, type), handler)) return false;
            optIn();
            return true;
        }

        @Override public void unregister(IIdsHandler handler) {
            authorize();
            if (handler != null) remove(handler.asBinder());
        }

        @Override public boolean send(String epoch, Bundle message) {
            authorize();
            if (message == null) return false;
            try (var frame = new IdsExtensionFrame(IdsExtensionFrame.uuid(epoch), message.getString("topic"),
                    message.getInt("command", -1), message.getInt("type", -1),
                    IdsExtensionFrame.uuid(message.getString("message")),
                    IdsExtensionFrame.uuid(message.getString("responseTo")), message.getBoolean("expectsReply"),
                    message.getInt("protection"), message.getInt("priority"), message.getByteArray("payload"))) {
                // Require a claimed topic even when a request and response use different types.
                synchronized (IdsExtensionService.this) {
                    if (!allows(frame.topic(), frame.command(), frame.type(), true) || !topics().contains(frame.topic())) return false;
                }
                if (WatchAccountQuery.TOPIC.equals(frame.topic())) accounts.trackPlugin(frame);
                return OperationalWatchService.sendExtension(IdsExtensionFrame.SEND, frame);
            } catch (IllegalArgumentException | android.os.BadParcelableException invalid) {
                return false;
            }
        }

        @Override public Bundle watchAccountStatus(String epoch, boolean refresh) {
            authorize();
            return accounts.read(epoch, refresh);
        }

        @Override public void disable() {
            authorize();
            synchronized (IdsExtensionService.this) {
                registrations.forEach((key, registration) -> key.unlinkToDeath(registration.death(), 0));
                registrations.clear();
                syncTopics();
            }
            setOptIn(getOptInPrefs(IdsExtensionService.this), 0);
            OperationalWatchService.extensionOptInChanged();
        }

        @Override public boolean requestWatchRegistry(String epoch, String requestId) {
            authorize();
            try {
                return OperationalWatchService.sendCommand("REQUEST_REGISTRY", IdsExtensionFrame.uuid(requestId),
                        IdsExtensionFrame.uuid(epoch));
            } catch (IllegalArgumentException invalid) {
                return false;
            }
        }
    };

    @Override public void onCreate() {
        super.onCreate();
        accounts = new WatchAccountMonitor(getSharedPreferences("watch_account_observation", MODE_PRIVATE),
                android.provider.Settings.Global.getInt(getContentResolver(), android.provider.Settings.Global.BOOT_COUNT, -1));
        active = this;
    }

    @Override public IBinder onBind(Intent intent) { return binder; }

    private void authorize() {
        enforceCallingPermission(IdsExtension.PERMISSION, "IDS extension permission required");
        int uid = Binder.getCallingUid();
        if (!authorizedPlugin(getPackageManager(), getPackageName(), uid))
            throw new SecurityException("IDS extension caller rejected");
    }

    static boolean authorizedPlugin(PackageManager packages, String bridge, int uid) {
        try {
            return packages.getPackageUid(IdsExtension.PACKAGE, 0) == uid
                    && packages.checkSignatures(bridge, IdsExtension.PACKAGE) == PackageManager.SIGNATURE_MATCH;
        } catch (PackageManager.NameNotFoundException absent) {
            return false;
        }
    }

    private void optIn() {
        long install = pluginInstall(getPackageManager(), getPackageName());
        SharedPreferences prefs = getOptInPrefs(this);
        if (install == 0 || prefs.getLong(OPT_IN_INSTALL, 0) == install) return;
        setOptIn(prefs, install);
        OperationalWatchService.extensionOptInChanged();
    }

    private static SharedPreferences getOptInPrefs(Context context) {
        return context.getSharedPreferences(OPT_IN_PREFS, MODE_PRIVATE);
    }

    private static void setOptIn(SharedPreferences prefs, long install) {
        if (install == 0) prefs.edit().remove(OPT_IN_INSTALL).apply();
        else prefs.edit().putLong(OPT_IN_INSTALL, install).apply();
    }

    /** First-install time of the signature-matched plugin, or 0 when absent or not signed like the Bridge. */
    static long pluginInstall(PackageManager packages, String bridge) {
        try {
            if (packages.checkSignatures(bridge, IdsExtension.PACKAGE) != PackageManager.SIGNATURE_MATCH)
                return 0;
            return packages.getPackageInfo(IdsExtension.PACKAGE, PackageManager.PackageInfoFlags.of(0)).firstInstallTime;
        } catch (PackageManager.NameNotFoundException absent) {
            return 0;
        }
    }

    /**
     * True only after the installed, signature-matched plugin registered at least once and has not
     * disabled itself since. A stale opt-in (uninstalled, reinstalled or re-signed plugin) is cleared.
     */
    static boolean extensionEnabled(Context context) {
        SharedPreferences prefs = getOptInPrefs(context);
        return optInValid(prefs, context.getPackageManager(), context.getPackageName());
    }

    static boolean optInValid(SharedPreferences prefs, PackageManager packages, String bridge) {
        long stored = prefs.getLong(OPT_IN_INSTALL, 0);
        if (stored == 0) return false;
        if (pluginInstall(packages, bridge) == stored) return true;
        setOptIn(prefs, 0);
        return false;
    }

    private synchronized boolean add(Selector selector, IIdsHandler handler) {
        IBinder key = handler.asBinder();
        Registration registration = registrations.get(key);
        if (registration == null) {
            if (registrations.size() >= 2) return false;
            IBinder.DeathRecipient death = () -> remove(key);
            try { key.linkToDeath(death, 0); }
            catch (RemoteException dead) { return false; }
            registration = new Registration(handler, death, new LinkedHashSet<>());
            registrations.put(key, registration);
        }
        if (registration.selectors().size() >= 24 && !registration.selectors().contains(selector)) return false;
        registration.selectors().add(selector);
        syncTopics();
        return true;
    }

    private synchronized void remove(IBinder key) {
        Registration registration = registrations.remove(key);
        if (registration != null) {
            key.unlinkToDeath(registration.death(), 0);
            syncTopics();
        }
    }

    private Set<String> topics() {
        Set<String> topics = new LinkedHashSet<>();
        for (Registration registration : registrations.values())
            for (Selector selector : registration.selectors()) topics.add(selector.topic());
        return topics;
    }

    private synchronized void syncTopics() {
        OperationalWatchService.subscribeExtension(topics());
    }

    static void transportReady() {
        IdsExtensionService service = active;
        if (service != null) service.syncTopics();
    }

    static void receive(IdsExtensionFrame frame) {
        IdsExtensionService service = active;
        if (service != null) service.dispatch(frame);
    }

    private synchronized void dispatch(IdsExtensionFrame frame) {
        Bundle context = OperationalWatchService.extensionContext();
        if (!frame.epoch().toString().equals(context.getString("epoch"))) return;
        if (WatchAccountQuery.TOPIC.equals(frame.topic()) && !accounts.receive(frame, context.getString("pair"))) return;
        Selector selector = new Selector(frame.topic(), frame.command(), frame.type());
        for (Registration registration : registrations.values()) {
            if (!registration.selectors().contains(selector)) continue;
            Bundle event = new Bundle(context);
            event.putString("topic", frame.topic());
            event.putInt("command", frame.command());
            event.putInt("type", frame.type());
            if (frame.message() != null) event.putString("message", frame.message().toString());
            if (frame.responseTo() != null) event.putString("responseTo", frame.responseTo().toString());
            event.putBoolean("expectsReply", frame.expectsReply());
            event.putByteArray("payload", frame.payload());
            event.putString("systemName", frame.systemName());
            event.putString("systemVersion", frame.systemVersion());
            event.putString("buildVersion", frame.buildVersion());
            try { registration.handler().onMessage(event); }
            catch (RemoteException dead) { /* Binder death removes the registration. */ }
        }
    }

    @Override public synchronized void onDestroy() {
        registrations.forEach((key, registration) -> key.unlinkToDeath(registration.death(), 0));
        registrations.clear();
        syncTopics();
        active = null;
        super.onDestroy();
    }
}
