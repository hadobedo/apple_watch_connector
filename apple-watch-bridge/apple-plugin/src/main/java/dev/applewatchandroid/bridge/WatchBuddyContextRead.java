package dev.applewatchandroid.bridge;

import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;

import java.io.IOException;
import java.util.Arrays;
import java.util.Map;
import java.util.UUID;
import java.util.function.Consumer;

/** Reads the Watch registry and credential-free anisette proof on the same activated epoch. */
final class WatchBuddyContextRead implements AutoCloseable {
    private final Handler main = new Handler(Looper.getMainLooper());
    private final NativeAnisetteRead anisette = new NativeAnisetteRead();
    private final Consumer<Bundle> listener = this::receive;
    private String pair;
    private UUID epoch, target, proof;
    private Consumer<Bundle> completion;

    void start(Consumer<Bundle> callback) {
        if (completion != null) { callback.accept(status("BUSY")); return; }
        Bundle scope = PluginWatchLink.context();
        pair = scope.getString("pair");
        epoch = IdsExtensionFrame.uuid(scope.getString("epoch"));
        if (pair == null || epoch == null) { callback.accept(status("WATCH_NOT_CONNECTED")); return; }
        completion = callback;
        target = UUID.randomUUID();
        proof = null;
        PluginWatchLink.addListener(listener);
        if (!PluginWatchLink.sendCommand("REQUEST_REGISTRY", target, epoch)) { finish("WATCH_NOT_CONNECTED"); return; }
        main.postDelayed(() -> finish("WATCH_CONTEXT_UNAVAILABLE"), 110_000);
    }

    private void receive(Bundle event) {
        if (!epoch.toString().equals(event.getString("epoch")) || !pair.equals(event.getString("pair"))) {
            finish("WATCH_NOT_CONNECTED");
            return;
        }
        if (proof == null && target.toString().equals(event.getString("registryRequest"))) {
            proof = UUID.randomUUID();
            long now = android.os.SystemClock.elapsedRealtime();
            byte[] request = anisette.begin(proof, now + 50_000, now);
            try {
                if (!PluginWatchLink.send(epoch, NativeAnisetteRead.TOPIC, IdsSocketPairCodec.COMMAND_DICTIONARY,
                        -1, null, null, false, 0, 0, request)) finish("WATCH_NOT_CONNECTED");
            } finally { Arrays.fill(request, (byte) 0); }
        } else if (proof != null && NativeAnisetteRead.TOPIC.equals(event.getString("topic"))) {
            try {
                var result = anisette.receive(event.getByteArray("payload"), android.os.SystemClock.elapsedRealtime(), this::save);
                if (result != null) finish(result.success() && result.proofPresent() ? "WATCH_CONTEXT_READY" : "WATCH_CONTEXT_UNAVAILABLE");
            } catch (IllegalArgumentException | java.io.UncheckedIOException invalid) {
                finish("WATCH_CONTEXT_UNAVAILABLE");
            }
        }
    }

    private void save(byte[] archive) {
        byte[] scoped = AppleBinaryPropertyList.encode(Map.of("version", 1L, "pair", pair, "epoch", epoch.toString(),
                "request", proof.toString(), "expiresAt", System.currentTimeMillis() + 120_000L, "proof", archive));
        try { PluginWatchLink.writePrivate("apple-watch-auth-proof.bplist", scoped); }
        catch (IOException unavailable) { throw new java.io.UncheckedIOException(unavailable); }
        finally { Arrays.fill(scoped, (byte) 0); }
    }

    private void finish(String outcome) {
        var callback = completion;
        if (callback == null) return;
        completion = null;
        main.removeCallbacksAndMessages(null);
        PluginWatchLink.removeListener(listener);
        anisette.reset();
        Bundle data = status(outcome);
        if ("WATCH_CONTEXT_READY".equals(outcome)) {
            data.putString("watchContextPair", pair);
            data.putString("watchContextEpoch", epoch.toString());
            data.putString("watchContextTarget", target.toString());
            data.putString("watchContextProof", proof.toString());
        }
        pair = null;
        epoch = target = proof = null;
        callback.accept(data);
    }

    private static Bundle status(String outcome) {
        Bundle value = new Bundle();
        value.putString("status", outcome);
        return value;
    }

    @Override public void close() { finish("CANCELLED"); }
}
