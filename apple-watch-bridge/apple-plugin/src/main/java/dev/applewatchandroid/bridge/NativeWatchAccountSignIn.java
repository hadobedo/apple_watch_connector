package dev.applewatchandroid.bridge;

import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;

import java.util.Arrays;
import java.util.Objects;
import java.util.UUID;
import java.util.function.Consumer;

/** A pair-scoped Watch account installation with preflight and a verified native reply. */
final class NativeWatchAccountSignIn implements AutoCloseable {
    private enum Phase { PREFLIGHT, IDENTITY, VERIFICATION_PREFLIGHT, VERIFICATION }
    private final Handler main = new Handler(Looper.getMainLooper());
    private final NativeAccountSyncSession status = new NativeAccountSyncSession();
    private final NativeAccountInstallation installation = new NativeAccountInstallation();
    private final NativeCompanionAnisette anisette = new NativeCompanionAnisette();
    private final AppleAuthenticationBroker auth;
    private final Consumer<Bundle> listener = this::receive;
    private UUID epoch;
    private String pair, username, altDsid;
    private char[] token, identity;
    private NativeAccountInstallCodec.Companion companion;
    private boolean passwordless;
    private Consumer<String> completion;
    private Phase phase;

    NativeWatchAccountSignIn(AppleAuthenticationBroker auth) { this.auth = auth; }

    boolean isBusy() { return completion != null; }

    void start(String username, String altDsid, char[] token, char[] identity,
            NativeAccountInstallCodec.Companion companion, boolean passwordless, Consumer<String> completion) {
        try {
            if (isBusy()) { completion.accept("BUSY"); return; }
            Bundle scope = PluginWatchLink.context();
            UUID current = IdsExtensionFrame.uuid(scope.getString("epoch"));
            if (current == null) { completion.accept("WATCH_NOT_CONNECTED"); return; }
            if (username == null || username.isBlank() || username.length() > 320
                    || altDsid == null || altDsid.isBlank() || altDsid.length() > 1024
                    || token == null || token.length == 0 || token.length > (passwordless ? 32768 : 16384)
                    || identity == null || identity.length == 0 || identity.length > 60_000) {
                completion.accept("WATCH_SIGN_IN_FIELDS_UNAVAILABLE");
                return;
            }
            this.companion = Objects.requireNonNull(companion);
            this.epoch = current;
            this.pair = scope.getString("pair");
            this.username = username;
            this.altDsid = altDsid;
            this.token = token.clone();
            this.identity = identity.clone();
            this.passwordless = passwordless;
            this.completion = completion;
            this.phase = Phase.PREFLIGHT;
            PluginWatchLink.addListener(listener);
            read();
            if (isBusy()) main.postDelayed(() -> finish("WATCH_SIGN_IN_TIMEOUT"), 60_000);
        } finally {
            if (token != null) Arrays.fill(token, '\0');
            if (identity != null) Arrays.fill(identity, '\0');
        }
    }

    private void read() {
        long now = android.os.SystemClock.elapsedRealtime();
        send(status.begin(UUID.randomUUID(), now + 60_000, now), 2);
    }

    private void receive(Bundle event) {
        if (!isBusy()) return;
        if (!epoch.toString().equals(event.getString("epoch")) || !pair.equals(event.getString("pair"))) {
            finish("WATCH_NOT_CONNECTED");
            return;
        }
        String topic = event.getString("topic");
        byte[] payload = event.getByteArray("payload");
        if (NativeAnisetteRead.TOPIC.equals(topic)) {
            answerAnisette(payload);
            return;
        }
        if (!NativeAccountSyncCodec.TOPIC.equals(topic)) return;
        long now = android.os.SystemClock.elapsedRealtime();
        try {
            switch (phase) {
                case PREFLIGHT, VERIFICATION_PREFLIGHT -> {
                    var current = status.receive(payload, now);
                    if (current == null) return;
                    if (phase == Phase.PREFLIGHT && current.success() && current.appleAccounts() > 0) {
                        boolean sameAccount = current.appleAccounts() == 1 && current.authenticatedAppleAccounts() == 1
                                && current.idmsAccounts() == 1 && current.identityScopes().size() == 1
                                && current.identityScopes().contains(NativeIdmsIdentity.scope(username, altDsid))
                                && NativeAccountSyncCodec.hasAuthenticatedAccount(payload, username);
                        finish(sameAccount ? "WATCH_ACCOUNT_SAVED" : "WATCH_ACCOUNT_ALREADY_PRESENT");
                        return;
                    }
                    installation.observe(current, now);
                    UUID request = UUID.randomUUID();
                    String command;
                    if (phase == Phase.PREFLIGHT) {
                        command = NativeAccountInstallCodec.identity(request, username, altDsid, identity);
                        identity = null;
                        phase = Phase.IDENTITY;
                    } else {
                        command = passwordless
                                ? NativeAccountInstallCodec.setup(request, username, altDsid, token, companion)
                                : NativeAccountInstallCodec.command(request, username, token, companion);
                        phase = Phase.VERIFICATION;
                        anisette.begin(epoch, now + 60_000);
                        wipe();
                    }
                    byte[] prepared = NativeAccountInstallCodec.payload(command, request);
                    try {
                        byte[] install = installation.begin(request, now + 60_000, now, command, prepared);
                        send(install, NativeAccountInstallCodec.isIdentityRefresh(install) ? 1 : 2);
                    } finally { Arrays.fill(prepared, (byte) 0); }
                }
                case IDENTITY, VERIFICATION -> {
                    var installed = installation.receive(payload, now);
                    if (installed == null) return;
                    if (!installed.success()) finish("WATCH_SIGN_IN_FAILED");
                    else if (phase == Phase.VERIFICATION) finish("WATCH_ACCOUNT_SAVED");
                    else {
                        phase = Phase.VERIFICATION_PREFLIGHT;
                        read();
                    }
                }
            }
        } catch (IllegalArgumentException | IllegalStateException invalid) {
            finish("WATCH_SIGN_IN_FAILED");
        }
    }

    private void answerAnisette(byte[] payload) {
        NativeCompanionAnisette.Request request;
        try { request = anisette.receiveRequest(payload.clone(), android.os.SystemClock.elapsedRealtime()); }
        catch (IllegalArgumentException invalid) { return; }
        if (request == null) return;
        auth.request(UUID.randomUUID().toString(), "appleAuthWatchDeviceData", new Bundle(), result -> {
            byte[] archive = result.getByteArray("watchAnisetteProof");
            if (archive == null || !request.epoch().equals(epoch) || !isBusy() || !NativeAnisetteRead.proof(archive)) return;
            try (var proof = new NativeCompanionAnisette.Proof(request.id(), request.epoch(), archive.clone())) {
                byte[] reply = anisette.reply(proof, android.os.SystemClock.elapsedRealtime());
                try {
                    PluginWatchLink.send(epoch, NativeAnisetteRead.TOPIC, IdsSocketPairCodec.COMMAND_DICTIONARY,
                            -1, null, null, false, 0, 0, reply);
                } finally { Arrays.fill(reply, (byte) 0); }
            } catch (IllegalArgumentException expired) {
                // A stale Watch proof request cannot be replayed after disconnect or retry.
            }
        });
    }

    private void send(byte[] payload, int priority) {
        try {
            if (!PluginWatchLink.send(epoch, NativeAccountSyncCodec.TOPIC, IdsSocketPairCodec.COMMAND_DATA,
                    -1, null, null, false, 0, priority, payload)) finish("WATCH_NOT_CONNECTED");
        } finally { Arrays.fill(payload, (byte) 0); }
    }

    private void wipe() {
        if (token != null) Arrays.fill(token, '\0');
        if (identity != null) Arrays.fill(identity, '\0');
        token = identity = null;
        username = altDsid = null;
        companion = null;
    }

    private void finish(String outcome) {
        var callback = completion;
        if (callback == null) return;
        completion = null;
        main.removeCallbacksAndMessages(null);
        PluginWatchLink.removeListener(listener);
        status.reset();
        installation.reset();
        anisette.reset();
        wipe();
        callback.accept(outcome);
    }

    @Override public void close() { finish("WATCH_SIGN_IN_FAILED"); }
}
