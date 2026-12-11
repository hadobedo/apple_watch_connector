package dev.applewatchandroid.bridge;

import android.app.Service;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.os.Bundle;
import android.os.Handler;
import android.os.IBinder;
import android.os.Looper;
import android.os.Message;
import android.os.Messenger;
import android.os.RemoteException;
import dev.applewatchandroid.bridge.appleauth.AppleMusicInventory;

import java.nio.file.Files;
import java.util.Arrays;
import java.util.Set;
import java.util.UUID;
import java.util.function.Consumer;

/** User-initiated Companion UI requests. Pairing credentials and Apple tokens stay inside the plugin. */
public final class ApplePluginService extends Service {
    private static final String COMPANION = "dev.applewatchandroid.companion.apple_watch_companion";
    private static final Set<String> ENROLLMENT = Set.of("appleAuthWatchEnrollStart", "appleAuthWatchEnrollVerifyCode",
            "appleAuthWatchEnrollRequestCode", "appleAuthWatchEnrollClose", "appleAuthWatchEnrollStatus");
    private static final Set<String> WATCH_BUDDY = Set.of("appleAuthWatchBuddyStart", "appleAuthWatchBuddyVerifyCode",
            "appleAuthWatchBuddyRequestCode");
    private final Handler main = new Handler(Looper.getMainLooper());
    private final Messenger endpoint = new Messenger(new Handler(Looper.getMainLooper(), this::receive));
    private final java.util.concurrent.ExecutorService accountReads = java.util.concurrent.Executors.newSingleThreadExecutor();
    private AppleAuthenticationBroker auth;
    private NativeWatchAccountSignIn signIn;
    private final WatchBuddyContextRead buddy = new WatchBuddyContextRead();
    private final NativeKeychainSync keychain = new NativeKeychainSync();
    private final Consumer<Bundle> keychainListener = this::keychainReply;
    private final Runnable keychainTimeout = () -> finishKeychain("KEYCHAIN_SYNC_TIMEOUT");
    private String keychainPair;
    private UUID keychainEpoch;
    private Consumer<Bundle> keychainCompletion;
    private boolean checking;
    private int generation;

    @Override public void onCreate() {
        super.onCreate();
        auth = new AppleAuthenticationBroker(this);
        signIn = new NativeWatchAccountSignIn(auth);
        WatchAppJobCleanup.sweepAsync(this, null);
    }

    @Override public IBinder onBind(Intent intent) { return endpoint.getBinder(); }

    private boolean authorized(int uid) {
        try {
            return getPackageManager().getPackageUid(COMPANION, 0) == uid
                    && getPackageManager().checkSignatures(getPackageName(), COMPANION) == PackageManager.SIGNATURE_MATCH;
        } catch (PackageManager.NameNotFoundException absent) { return false; }
    }

    private boolean receive(Message message) {
        if (message.what != 1 || message.replyTo == null || !authorized(message.sendingUid)) return true;
        Bundle args = message.getData();
        String method = args.getString("method");
        String id = args.getString("requestId");
        if (method == null || id == null || id.length() != 36) { args.clear(); return true; }
        Messenger recipient = message.replyTo;
        Consumer<Bundle> reply = data -> reply(recipient, id, data);
        try {
            if (WATCH_BUDDY.contains(method) || "appleAuthWatchSignIn".equals(method)) {
                startWatchSignIn(method, args, reply);
            } else if (ENROLLMENT.contains(method)) {
                enrollment(method, args, reply);
            } else switch (method) {
                case "appleAuthWatchStatus" -> readAccountStatus(args.getBoolean("refresh"), reply);
                case "appleAuthWatchEnableKeychain" -> startKeychain(reply);
                case "appleAuthLibraryStatus" -> accountReads.execute(() ->
                        reply.accept(AppleMusicInventory.read(this)));
                case "getWatchAppInstallStatus" -> reply.accept(installationStatus());
                case "installWatchApp", "cancelWatchAppInstall" -> reply.accept(install(method, args));
                default -> {
                    if (AppleAuthenticationBroker.handles(method) && !Set.of("watchAppImport", "watchAppSign").contains(method)) {
                        if ("appleAuthCancel".equals(method) || "appleAuthSignOut".equals(method)) cancelWatchFlows();
                        auth.request(id, method, args, result -> {
                            // watch_apple_account belongs to this process; the account worker only reports the sign-out.
                            if (result.getBoolean("watchAccountForgotten")) forgetSavedWatchAccount();
                            reply.accept(result);
                        });
                    } else reply.accept(status("UNAVAILABLE"));
                }
            }
        } catch (IllegalArgumentException | IllegalStateException invalid) { reply.accept(status("UNAVAILABLE")); }
        finally { args.clear(); }
        return true;
    }

    private void forgetSavedWatchAccount() {
        getSharedPreferences("watch_apple_account", MODE_PRIVATE).edit()
                .remove("savedPair").remove("savedEpoch").remove("savedAt").apply();
    }

    private boolean savedOnWatch() {
        return savedOnWatch(PluginWatchLink.currentPairing());
    }

    private boolean savedOnWatch(String pair) {
        return pair != null && pair.equals(getSharedPreferences("watch_apple_account", MODE_PRIVATE).getString("savedPair", null));
    }

    private void readAccountStatus(boolean refresh, Consumer<Bundle> reply) {
        Bundle scope = PluginWatchLink.context();
        if (scope.getString("epoch") == null) { reply.accept(status("WATCH_NOT_CONNECTED")); return; }
        String epoch = scope.getString("epoch");
        accountReads.execute(() -> {
            Bundle observed = PluginWatchLink.watchAccountStatus(epoch, refresh);
            main.post(() -> {
                if (!epoch.equals(PluginWatchLink.context().getString("epoch"))) {
                    reply.accept(status("WATCH_NOT_CONNECTED"));
                    return;
                }
                reply.accept(status(accountStatus(observed)));
            });
        });
    }

    private String accountStatus(Bundle link) {
        boolean saved = savedOnWatch(link.getString("pair"));
        if (saved) {
            var preferences = getSharedPreferences("watch_apple_account", MODE_PRIVATE);
            // Successful installation can follow the account-list preflight in the same epoch.
            String epoch = link.getString("epoch");
            if (epoch != null && epoch.equals(preferences.getString("savedEpoch", null))
                    && preferences.getLong("savedAt", 0) > link.getLong("watchAccountSeen", 0)) return "WATCH_ACCOUNT_SAVED";
        }
        if ("SIGNED_IN".equals(link.getString("watchAccountState")))
            return saved ? "WATCH_ACCOUNT_SAVED" : "WATCH_ACCOUNT_SIGNED_IN";
        if (signIn.isBusy()) return "WATCH_SIGN_IN_IN_PROGRESS";
        return "SIGNED_OUT".equals(link.getString("watchAccountState")) ? "WATCH_ACCOUNT_SIGNED_OUT" : "WATCH_ACCOUNT_UNKNOWN";
    }

    private static boolean signedIn(String status) {
        return "WATCH_ACCOUNT_SIGNED_IN".equals(status) || "WATCH_ACCOUNT_SAVED".equals(status);
    }

    private void startWatchSignIn(String method, Bundle supplied, Consumer<Bundle> reply) {
        if (checking || signIn.isBusy() || keychainCompletion != null) { reply.accept(status("BUSY")); return; }
        Bundle context = PluginWatchLink.context();
        String pair = context.getString("pair");
        UUID epoch = IdsExtensionFrame.uuid(context.getString("epoch"));
        if (pair == null || epoch == null) { reply.accept(status("WATCH_NOT_CONNECTED")); return; }
        String cached = accountStatus(context);
        if (signedIn(cached)) { reply.accept(status(cached)); return; }
        int attempt = ++generation;
        checking = true;
        Bundle arguments = new Bundle(supplied);
        readAccountStatus(true, result -> {
            try {
                String state = result.getString("status");
                if (attempt != generation) { reply.accept(status("CANCELLED")); return; }
                if (signedIn(state) || !epoch.equals(PluginWatchLink.readyEpoch())) {
                    checking = false;
                    reply.accept(signedIn(state) ? result : status("WATCH_NOT_CONNECTED"));
                    return;
                }
                continueWatchSignIn(method, arguments, reply, attempt, pair, epoch);
            } finally { arguments.clear(); }
        });
    }

    private void continueWatchSignIn(String method, Bundle supplied, Consumer<Bundle> reply, int attempt,
            String pair, UUID epoch) {
        String suppliedPassword = supplied.getString("password");
        if (WATCH_BUDDY.contains(method)) {
            Bundle arguments = new Bundle();
            arguments.putString("password", suppliedPassword);
            arguments.putString("verificationCode", supplied.getString("verificationCode"));
            buddy.start(scope -> {
                if (attempt != generation) { arguments.clear(); reply.accept(status("CANCELLED")); return; }
                if (!"WATCH_CONTEXT_READY".equals(scope.getString("status"))) {
                    checking = false;
                    arguments.clear();
                    reply.accept(status(scope.getString("status", "WATCH_CONTEXT_UNAVAILABLE")));
                    return;
                }
                String state = accountStatus(PluginWatchLink.context());
                if (signedIn(state) || !epoch.equals(PluginWatchLink.readyEpoch())) {
                    checking = false;
                    arguments.clear();
                    reply.accept(status(signedIn(state) ? state : "WATCH_NOT_CONNECTED"));
                    return;
                }
                arguments.putAll(scope);
                auth.request(UUID.randomUUID().toString(), method, arguments,
                        result -> prepared(attempt, pair, epoch, null, result, reply));
                arguments.clear();
            });
        } else {
            char[] password = suppliedPassword == null ? null : suppliedPassword.toCharArray();
            auth.request(UUID.randomUUID().toString(), password == null ? "appleAuthPrepareWatchSetup" : "appleAuthPrepareWatchPassword",
                    new Bundle(), result -> {
                        try { prepared(attempt, pair, epoch, password, result, reply); }
                        finally { if (password != null) Arrays.fill(password, '\0'); }
                    });
        }
    }

    private void prepared(int attempt, String pair, UUID epoch, char[] password, Bundle result, Consumer<Bundle> reply) {
        if (attempt != generation) { reply.accept(status("CANCELLED")); return; }
        checking = false;
        String outcome = result.getString("status", "WATCH_SETUP_TOKEN_UNAVAILABLE");
        String state = accountStatus(PluginWatchLink.context());
        if (signedIn(state)) { reply.accept(status(state)); return; }
        boolean passwordMode = "WATCH_PASSWORD_READY".equals(outcome);
        if (!passwordMode && !"WATCH_SETUP_READY".equals(outcome)) { reply.accept(status(outcome)); return; }
        if (!epoch.equals(PluginWatchLink.readyEpoch()) || !pair.equals(PluginWatchLink.currentPairing())) {
            reply.accept(status("WATCH_NOT_CONNECTED"));
            return;
        }
        try {
            var companion = new NativeAccountInstallCodec.Companion(result.getString("watchCompanionClientInfo"),
                    result.getString("watchCompanionDeviceId"));
            char[] credential = passwordMode
                    ? (password == null ? result.getCharArray("watchVerifiedPassword") : password)
                    : result.getCharArray("watchPasswordlessToken");
            signIn.start(result.getString("watchAccountName"), result.getString("watchAltDsid"), credential,
                    result.getCharArray("watchIdentityToken"), companion, !passwordMode, saved -> {
                        if ("WATCH_ACCOUNT_SAVED".equals(saved))
                            getSharedPreferences("watch_apple_account", MODE_PRIVATE).edit().putString("savedPair", pair)
                                    .putString("savedEpoch", epoch.toString()).putLong("savedAt", System.currentTimeMillis()).apply();
                        reply.accept(status(saved));
                    });
        } catch (IllegalArgumentException invalid) { reply.accept(status("WATCH_SIGN_IN_FIELDS_UNAVAILABLE")); }
    }

    private void enrollment(String method, Bundle args, Consumer<Bundle> reply) {
        if ("appleAuthWatchEnrollClose".equals(method)) WatchOctagonSetup.cancelEnrollment();
        if ("appleAuthWatchEnrollStart".equals(method)) {
            Bundle context = PluginWatchLink.context();
            if (!savedOnWatch() || context.getString("epoch") == null) {
                reply.accept(status("WATCH_NOT_CONNECTED"));
                return;
            }
            args.putString("watchContextPair", context.getString("pair"));
            args.putString("watchContextEpoch", context.getString("epoch"));
        }
        auth.request(UUID.randomUUID().toString(), method, args, result -> {
            if ("WATCH_ENROLL_AUTHORIZED".equals(result.getString("status"))) {
                WatchOctagonSetup.startEnrollment(this, value -> reply.accept(status(value)));
            } else reply.accept(result);
        });
    }

    private void startKeychain(Consumer<Bundle> reply) {
        if (checking || signIn.isBusy() || keychainCompletion != null) { reply.accept(status("BUSY")); return; }
        Bundle context = PluginWatchLink.context();
        keychainPair = context.getString("pair");
        keychainEpoch = IdsExtensionFrame.uuid(context.getString("epoch"));
        if (keychainEpoch == null || !savedOnWatch()) { reply.accept(status("WATCH_NOT_CONNECTED")); return; }
        keychainCompletion = reply;
        PluginWatchLink.addListener(keychainListener);
        long now = android.os.SystemClock.elapsedRealtime();
        sendKeychain(keychain.begin(UUID.randomUUID(), now + 60_000, now));
        if (keychainCompletion != null) main.postDelayed(keychainTimeout, 60_000);
    }

    private void keychainReply(Bundle event) {
        if (!WatchAccountQuery.TOPIC.equals(event.getString("topic"))) return;
        if (!keychainEpoch.toString().equals(event.getString("epoch")) || !keychainPair.equals(event.getString("pair"))) {
            finishKeychain("WATCH_NOT_CONNECTED");
            return;
        }
        try {
            var result = keychain.receive(event.getByteArray("payload"), android.os.SystemClock.elapsedRealtime());
            if (result == null) return;
            if (result.terminal()) finishKeychain(result.success() ? "KEYCHAIN_SYNC_ENABLED" : "KEYCHAIN_SYNC_UNAVAILABLE");
            else sendKeychain(result.outbound());
        } catch (IllegalArgumentException invalid) { finishKeychain("KEYCHAIN_SYNC_UNAVAILABLE"); }
    }

    private void sendKeychain(byte[] payload) {
        try {
            if (!PluginWatchLink.send(keychainEpoch, WatchAccountQuery.TOPIC, IdsSocketPairCodec.COMMAND_DATA,
                    -1, null, null, false, 0, NativeKeychainSync.isEnable(payload) ? 1 : 2, payload))
                finishKeychain("WATCH_NOT_CONNECTED");
        } finally { Arrays.fill(payload, (byte) 0); }
    }

    private void finishKeychain(String outcome) {
        var completion = keychainCompletion;
        if (completion == null) return;
        keychainCompletion = null;
        // Only the keychain timeout: pending account-status replies share this handler.
        main.removeCallbacks(keychainTimeout);
        PluginWatchLink.removeListener(keychainListener);
        keychain.reset();
        completion.accept(status(outcome));
    }

    private Bundle installationStatus() {
        String pair = PluginWatchLink.currentPairing();
        Bundle result = status("NO_INSTALLATION");
        if (pair == null) return result;
        var progress = WatchAppInstallProgress.read(getFilesDir().toPath(), pair,
                WatchDeveloperInstallService.active(), System.currentTimeMillis());
        for (var entry : progress.entrySet()) {
            if (entry.getValue() instanceof String text) result.putString(entry.getKey(), text);
            else if (entry.getValue() instanceof Long number) result.putLong(entry.getKey(), number);
        }
        return result;
    }

    private Bundle install(String method, Bundle args) {
        String pair = PluginWatchLink.currentPairing();
        if (pair == null) return status("WATCH_NOT_CONNECTED");
        UUID job = IdsExtensionFrame.uuid(args.getString("installJob"));
        if (job == null) return status("UNAVAILABLE");
        if ("cancelWatchAppInstall".equals(method)) {
            if (!job.equals(WatchAppInstallProgress.currentJob(getFilesDir().toPath(), pair))) return status("UNAVAILABLE");
            try { Files.write(getFilesDir().toPath().resolve("watch-app-install").resolve(job.toString()).resolve("cancel"), new byte[0]); }
            catch (java.io.IOException unavailable) { return status("UNAVAILABLE"); }
            return status("CANCEL_REQUESTED");
        }
        String team = args.getString("teamId");
        if (team == null || !team.matches("[A-Za-z0-9]{1,64}")) return status("UNAVAILABLE");
        if (!args.getBoolean("developerModeAcknowledged")) return status("DEVELOPER_MODE_REQUIRED");
        return status(WatchDeveloperInstallService.queueSigning(this, job, team) ? "QUEUED" : "BUSY");
    }

    private void cancelWatchFlows() {
        generation++;
        checking = false;
        buddy.close();
        signIn.close();
        WatchOctagonSetup.cancelEnrollment();
        finishKeychain("CANCELLED");
    }

    private static Bundle status(String status) {
        Bundle data = new Bundle();
        data.putString("status", status);
        return data;
    }

    private static void reply(Messenger client, String id, Bundle data) {
        Message message = Message.obtain(null, 101);
        data.putString("requestId", id);
        message.setData(data);
        try { client.send(message); }
        catch (RemoteException gone) { }
    }

    @Override public void onDestroy() {
        cancelWatchFlows();
        accountReads.shutdownNow();
        auth.close();
        super.onDestroy();
    }
}
