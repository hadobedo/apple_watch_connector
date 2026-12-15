package dev.applewatchandroid.bridge;

import android.app.KeyguardManager;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.os.SystemClock;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.AtomicFile;
import java.io.File;
import java.io.FileNotFoundException;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.UUID;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/**
 * Unlock with iPhone, phone side: unlocking this phone unlocks a worn, enrolled Apple Watch.
 * Runs only on the service's main handler. Setup must be started by the user (see {@link #startSetup}).
 */
final class PhoneUnlocksWatchController {
    private static final long MIN_RETRIGGER_MS = 5_000, UNLOCK_RECHECK_MS = 250;
    private static final int UNLOCK_RECHECKS = 8;
    private final android.os.Handler main = new android.os.Handler(android.os.Looper.getMainLooper());
    private static final String PREFS = "phone-unlocks-watch", WHEN_WATCH_LOCKS = "unlockWhenWatchLocks";
    private final OperationalSessionAccess host;
    private final Store store;
    private NativePhoneUnlocksWatch engine;
    private UUID epoch;
    private long lastTrigger;
    private boolean receiverRegistered;

    private final BroadcastReceiver phoneUnlocked = new BroadcastReceiver() {
        @Override public void onReceive(Context context, Intent intent) {
            if (intent != null && Intent.ACTION_USER_PRESENT.equals(intent.getAction())) trigger("phone unlocked");
        }
    };

    PhoneUnlocksWatchController(OperationalSessionAccess host, UUID pair) {
        this.host = host;
        this.store = new Store(host.context(), pair);
    }

    /** Called on (re)connect with the live transport epoch, and with null on disconnect. */
    void transport(UUID liveEpoch) {
        epoch = liveEpoch;
        if (liveEpoch == null) {
            if (engine != null) { engine.close(); engine = null; }
            UnlockedNotice.cancel(host.context());
            unregister();
            return;
        }
        if (engine == null) engine = new NativePhoneUnlocksWatch(store.load(), new SecureRandom());
        if (engine.enabled()) register();
    }

    boolean enabled() { return engine != null && engine.enabled(); }

    boolean live() { return engine != null && epoch != null; }

    boolean setupPending() { return engine != null && engine.setupPending(SystemClock.elapsedRealtime()); }

    /**
     * Off (default) works like an iPhone: only unlocking this phone unlocks the Watch. On also unlocks
     * the Watch when it locks (put back on a wrist) while this phone is already unlocked.
     */
    static boolean unlockWhenWatchLocks(Context context) {
        return context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getBoolean(WHEN_WATCH_LOCKS, false);
    }

    static void unlockWhenWatchLocks(Context context, boolean value) {
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().putBoolean(WHEN_WATCH_LOCKS, value).apply();
    }

    /** The user asked to turn it on: accept the watch's setup and ask it to show its passcode prompt. */
    boolean startSetup(int passcodeType) {
        if (engine == null || epoch == null) return false;
        engine.armSetup(SystemClock.elapsedRealtime());
        log("setup armed; asking the watch for its passcode");
        return OperationalWatchService.sendCommand(NativePairedUnlockAction.setupPromptCommand(passcodeType), UUID.randomUUID(), epoch);
    }

    void disable() {
        if (engine == null) { store.clear(); log("disabled while disconnected; local keys removed"); return; }
        apply(engine.disable());
    }

    void unlockNow() { trigger("manual"); }

    /** The notification's "Lock" button: lock the watch again right away. */
    void lockNow() {
        UnlockedNotice.cancel(host.context());
        if (engine == null || epoch == null) { log("lock skipped: watch not connected"); return; }
        apply(engine.relock());
    }

    void receive(BridgeApplicationEventCodec.Event event) {
        if (engine == null || event.response) return;
        int type = event.protobufType;
        if (NativePhoneUnlocksWatch.CLASS_A_TOPIC.equals(event.topic)) {
            // Already unsealed by the service; only the long-term key request is ours here.
            if (type != NativePhoneUnlocksWatch.CLASS_A_KEY_REQUEST) return;
        } else if (!NativePhoneUnlocksWatch.TOPIC.equals(event.topic)
                || type != NativePhoneUnlocksWatch.RESET && type != NativePhoneUnlocksWatch.DISABLE
                && (type < NativePhoneUnlocksWatch.WATCH_LOCK_STATE || type > NativePhoneUnlocksWatch.SESSION_CONFIRMATION)) return;
        byte[] payload = event.payload();
        try {
            var out = engine.receive(type, payload, SystemClock.elapsedRealtime());
            apply(out);
            if (type == NativePhoneUnlocksWatch.SESSION_CONFIRMATION && "watch unlocked".equals(out.log()))
                UnlockedNotice.show(host.context());
            else if (type == NativePhoneUnlocksWatch.WATCH_LOCK_STATE && out.log().endsWith("unlocked=0"))
                UnlockedNotice.cancel(host.context());
            // The watch locks when it goes back on a wrist. Optionally unlock it then if this phone is in use.
            if (type == NativePhoneUnlocksWatch.WATCH_LOCK_STATE && out.log().endsWith("unlocked=0")
                    && unlockWhenWatchLocks(host.context()) && phoneInUse()) trigger("watch locked while phone in use");
        } finally { if (payload != null) Arrays.fill(payload, (byte) 0); }
    }

    /**
     * Screen on and unlocked behind a real lock screen. "Not locked" alone is also true during the
     * lock-after-timeout grace period, under Smart Lock, or with no lock screen at all.
     */
    private boolean phoneInUse() {
        var power = host.context().getSystemService(android.os.PowerManager.class);
        var keyguard = host.context().getSystemService(KeyguardManager.class);
        return power != null && power.isInteractive() && keyguard != null && keyguard.isDeviceSecure()
                && !keyguard.isDeviceLocked();
    }

    private void trigger(String why) { trigger(why, 0); }

    private void trigger(String why, int attempt) {
        if (engine == null || epoch == null || !engine.enabled()) return;
        var keyguard = host.context().getSystemService(KeyguardManager.class);
        if (keyguard != null && keyguard.isDeviceLocked()) {
            // USER_PRESENT can arrive just before Android marks the device unlocked; look again shortly.
            if (attempt < UNLOCK_RECHECKS) main.postDelayed(() -> trigger(why, attempt + 1), UNLOCK_RECHECK_MS);
            else log("unlock skipped (" + why + "): phone still locked");
            return;
        }
        long now = SystemClock.elapsedRealtime();
        if (now - lastTrigger < MIN_RETRIGGER_MS) { log("unlock skipped (" + why + "): just tried"); return; }
        lastTrigger = now;
        log("unlock attempt: " + why);
        apply(engine.startUnlock(now));
    }

    private void apply(NativePhoneUnlocksWatch.Output out) {
        try {
            if (out.clearKeys()) store.clear();
            else if (out.keys() != null) store.save(out.keys());
        } catch (Exception failed) {
            log("could not save keys (" + failed.getClass().getSimpleName() + "); step not sent");
            return;
        }
        for (var message : out.messages()) {
            byte[] sealed = null;
            try {
                var wire = message;
                if (NativePhoneUnlocksWatch.topic(message.type()).equals(NativePhoneUnlocksWatch.CLASS_A_TOPIC)) {
                    sealed = OperationalWatchService.sealUnlockClassA(message.payload());
                    wire = new NativePhoneUnlocksWatch.Message(message.type(), sealed);
                }
                boolean queued = epoch != null && OperationalWatchService.sendCommand(
                        NativePhoneUnlocksWatch.command(wire), UUID.randomUUID(), epoch);
                if (!queued) log("type " + message.type() + " not queued");
            } catch (Exception failed) {
                log("type " + message.type() + " not sent (" + failed.getClass().getSimpleName() + ")");
            } finally {
                if (sealed != null) Arrays.fill(sealed, (byte) 0);
                Arrays.fill(message.payload(), (byte) 0);
            }
        }
        log(out.log());
        if (enabled()) register(); else unregister();
    }

    private void register() {
        if (receiverRegistered) return;
        var filter = new IntentFilter(Intent.ACTION_USER_PRESENT);
        // USER_PRESENT is protected but sent by System UI, which never reaches NOT_EXPORTED receivers.
        if (android.os.Build.VERSION.SDK_INT >= 33) host.context().registerReceiver(phoneUnlocked, filter, Context.RECEIVER_EXPORTED);
        else host.context().registerReceiver(phoneUnlocked, filter);
        receiverRegistered = true;
    }

    private void unregister() {
        if (!receiverRegistered) return;
        try { host.context().unregisterReceiver(phoneUnlocked); } catch (IllegalArgumentException ignored) { }
        receiverRegistered = false;
    }

    private void log(String line) { host.log("UNLOCK WATCH: " + line + "; key material logged=false."); }

    /** "Watch unlocked with this phone" banner with a Lock button, like the iPhone's. */
    private static final class UnlockedNotice {
        private static final String CHANNEL = "watch_unlocked", TAG = "watch-unlocked";
        private static final long SHOW_MS = 10_000;

        static void show(Context context) {
            var manager = context.getSystemService(android.app.NotificationManager.class);
            if (manager == null) return;
            var channel = new android.app.NotificationChannel(CHANNEL,
                    context.getString(R.string.unlocked_notice_channel), android.app.NotificationManager.IMPORTANCE_HIGH);
            channel.setSound(null, null);
            channel.enableVibration(false);
            channel.setShowBadge(false);
            manager.createNotificationChannel(channel);
            var lock = android.app.PendingIntent.getService(context, 111,
                    new Intent(context, OperationalWatchService.class).setAction(OperationalWatchService.ACTION_LOCK_WATCH),
                    android.app.PendingIntent.FLAG_UPDATE_CURRENT | android.app.PendingIntent.FLAG_IMMUTABLE);
            var view = new android.widget.RemoteViews(context.getPackageName(), R.layout.unlocked_notice);
            view.setOnClickPendingIntent(R.id.unlocked_notice_lock, lock);
            var notice = new android.app.Notification.Builder(context, CHANNEL)
                    .setSmallIcon(R.drawable.ic_watch_status)
                    .setContentTitle(context.getString(R.string.unlocked_notice_title))
                    .setColor(0xffff9f0a)
                    .setCategory(android.app.Notification.CATEGORY_STATUS)
                    .setVisibility(android.app.Notification.VISIBILITY_PUBLIC)
                    .setAutoCancel(true)
                    .setTimeoutAfter(SHOW_MS)
                    // Text on the left, a red Lock pill on the right, like the iPhone banner.
                    .setStyle(new android.app.Notification.DecoratedCustomViewStyle())
                    .setCustomContentView(view)
                    .setCustomHeadsUpContentView(view)
                    .build();
            try { manager.notify(TAG, 1, notice); } catch (SecurityException noPermission) { }
        }

        static void cancel(Context context) {
            var manager = context.getSystemService(android.app.NotificationManager.class);
            if (manager != null) manager.cancel(TAG, 1);
        }
    }

    /** Backup-excluded, pair-bound, Android Keystore sealed. */
    private static final class Store {
        private final AtomicFile file;
        private final String alias;
        private final byte[] scope;

        Store(Context context, UUID pair) {
            file = new AtomicFile(new File(context.getNoBackupFilesDir(), "phone-unlocks-watch/" + pair + ".v1.aesgcm"));
            alias = "apple-watch-bridge.phone-unlocks-watch.v1." + pair;
            scope = ("AppleWatchBridge/PhoneUnlocksWatch/v1/" + pair).getBytes(StandardCharsets.US_ASCII);
        }

        NativePhoneUnlocksWatch.Keys load() {
            byte[] sealed = null, plain = null;
            try {
                try (var input = file.openRead()) { sealed = input.readNBytes(4097); }
                if (sealed.length < 29 || sealed.length > 4096) throw new GeneralSecurityException("Invalid container");
                var cipher = Cipher.getInstance("AES/GCM/NoPadding");
                cipher.init(Cipher.DECRYPT_MODE, key(false), new GCMParameterSpec(128, sealed, 0, 12));
                cipher.updateAAD(scope);
                plain = cipher.doFinal(sealed, 12, sealed.length - 12);
                return NativePhoneUnlocksWatch.Keys.decode(plain);
            } catch (FileNotFoundException absent) {
                return null;
            } catch (Exception unreadable) {
                // Never silently replace: a fresh setup overwrites it explicitly.
                return null;
            } finally {
                if (sealed != null) Arrays.fill(sealed, (byte) 0);
                if (plain != null) Arrays.fill(plain, (byte) 0);
            }
        }

        void save(NativePhoneUnlocksWatch.Keys keys) throws Exception {
            byte[] plain = keys.encode(), sealed = null;
            FileOutputStream output = null;
            try {
                var cipher = Cipher.getInstance("AES/GCM/NoPadding");
                cipher.init(Cipher.ENCRYPT_MODE, key(true));
                cipher.updateAAD(scope);
                if (cipher.getIV().length != 12) throw new GeneralSecurityException("Invalid nonce");
                sealed = cipher.doFinal(plain);
                File parent = file.getBaseFile().getParentFile();
                if (!parent.isDirectory() && !parent.mkdirs()) throw new IOException("Directory unavailable");
                output = file.startWrite();
                android.system.Os.fchmod(output.getFD(), 0600);
                output.write(cipher.getIV());
                output.write(sealed);
                file.finishWrite(output);
                output = null;
            } finally {
                if (output != null) file.failWrite(output);
                Arrays.fill(plain, (byte) 0);
                if (sealed != null) Arrays.fill(sealed, (byte) 0);
            }
        }

        void clear() {
            file.delete();
            try {
                var keystore = KeyStore.getInstance("AndroidKeyStore");
                keystore.load(null);
                keystore.deleteEntry(alias);
            } catch (Exception ignored) { }
        }

        private SecretKey key(boolean create) throws Exception {
            var keystore = KeyStore.getInstance("AndroidKeyStore");
            keystore.load(null);
            if (keystore.getKey(alias, null) instanceof SecretKey existing) return existing;
            if (!create) throw new GeneralSecurityException("Key unavailable");
            var generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
            generator.init(new KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    .setKeySize(256)
                    .build());
            return generator.generateKey();
        }
    }
}
