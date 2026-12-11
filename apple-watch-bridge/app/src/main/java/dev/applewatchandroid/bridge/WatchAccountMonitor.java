package dev.applewatchandroid.bridge;

import android.content.SharedPreferences;
import android.os.Bundle;
import android.os.SystemClock;

import java.util.Arrays;
import java.util.HashMap;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;

/** Bound to the signed extension service. All observations require a matching operational epoch and request. */
final class WatchAccountMonitor {
    private static final long MIN_INTERVAL = 600_000;
    /** A read that never got a correlated reply must not lock refresh out for the full interval. */
    private static final long FAILED_RETRY_INTERVAL = 30_000;
    private static final long TIMEOUT = 15_000;
    private final SharedPreferences prefs;
    private final int bootCount;
    private record Request(UUID epoch, boolean fetch, long expires) {}
    private final HashMap<UUID, Request> pluginRequests = new HashMap<>();
    private record Read(String pair, UUID epoch, UUID id, CompletableFuture<Void> done) {}
    private Read pending;

    WatchAccountMonitor(SharedPreferences prefs, int bootCount) {
        this.prefs = prefs;
        this.bootCount = bootCount;
    }

    static boolean mayRead(boolean sameEpoch, boolean explicit, long age) {
        return mayRead(sameEpoch, explicit, age, false);
    }

    static boolean mayRead(boolean sameEpoch, boolean explicit, long age, boolean lastFailed) {
        return (!sameEpoch || explicit) && age >= (lastFailed ? FAILED_RETRY_INTERVAL : MIN_INTERVAL);
    }

    /** Pending (process died mid-read), unavailable and timed-out reads carry no correlated reply. */
    static boolean failedSource(String source) {
        return "ACCOUNT_LIST_PENDING".equals(source) || "ACCOUNT_LIST_UNAVAILABLE".equals(source)
                || "ACCOUNT_LIST_TIMEOUT".equals(source);
    }

    private long age() {
        long seen = prefs.getLong("seen", 0);
        if (seen == 0) return Long.MAX_VALUE;
        if (bootCount >= 0 && bootCount == prefs.getInt("boot", -1))
            return SystemClock.elapsedRealtime() - prefs.getLong("elapsed", 0);
        long elapsed = System.currentTimeMillis() - seen;
        return elapsed < 0 ? Long.MAX_VALUE : elapsed;
    }

    synchronized void addCached(Bundle context) {
        String pair = context.getString("pair");
        if (pair == null || !pair.equals(prefs.getString("pair", null))) return;
        long seen = prefs.getLong("seen", 0);
        boolean sameEpoch = context.getString("epoch", "").equals(prefs.getString("epoch", null));
        if (!sameEpoch && mayRead(false, false, age())) return;
        context.putString("watchAccountState", prefs.getString("state", "UNKNOWN"));
        context.putString("watchAccountSource", prefs.getString("source", "NONE"));
        context.putLong("watchAccountSeen", seen);
    }

    Bundle read(String expected, boolean explicit) {
        Read read;
        synchronized (this) {
            Bundle context = OperationalWatchService.extensionContext();
            if (expected == null || !expected.equals(context.getString("epoch"))) return Bundle.EMPTY;
            if (!OperationalWatchService.extensionSupported()) {
                context.putString("watchAccountState", WatchAccountQuery.State.UNKNOWN.name());
                context.putString("watchAccountSource", "UNSUPPORTED");
                return context;
            }
            String pair = context.getString("pair");
            UUID epoch = UUID.fromString(expected);
            if (pending != null && !pending.epoch.equals(epoch)) finish(pending);
            if (pending == null) {
                boolean samePair = pair.equals(prefs.getString("pair", null));
                if (!mayRead(samePair && expected.equals(prefs.getString("epoch", null)), explicit,
                        samePair ? age() : Long.MAX_VALUE, samePair && failedSource(prefs.getString("source", null)))) {
                    addCached(context);
                    return context;
                }
                read = new Read(pair, epoch, UUID.randomUUID(), new CompletableFuture<>());
                pending = read;
                store(pair, epoch, WatchAccountQuery.State.UNKNOWN, "ACCOUNT_LIST_PENDING");
                byte[] payload = WatchAccountQuery.request(read.id);
                try (var frame = new IdsExtensionFrame(epoch, WatchAccountQuery.TOPIC, IdsSocketPairCodec.COMMAND_DATA,
                        -1, null, null, false, 0, 2, payload)) {
                    if (!OperationalWatchService.sendExtension(IdsExtensionFrame.SEND, frame)) {
                        store(pair, epoch, WatchAccountQuery.State.UNKNOWN, "ACCOUNT_LIST_UNAVAILABLE");
                        finish(read);
                    }
                } finally { Arrays.fill(payload, (byte) 0); }
            } else read = pending;
        }
        try { read.done.get(TIMEOUT, TimeUnit.MILLISECONDS); }
        catch (InterruptedException interrupted) { Thread.currentThread().interrupt(); }
        catch (java.util.concurrent.ExecutionException | java.util.concurrent.TimeoutException unavailable) { }
        synchronized (this) {
            Bundle context = OperationalWatchService.extensionContext();
            boolean current = expected.equals(context.getString("epoch")) && read.pair.equals(context.getString("pair"));
            if (pending == read) {
                if (current) store(read.pair, read.epoch, WatchAccountQuery.State.UNKNOWN, "ACCOUNT_LIST_TIMEOUT");
                finish(read);
            }
            if (!current) return Bundle.EMPTY;
            addCached(context);
            return context;
        }
    }

    synchronized void trackPlugin(IdsExtensionFrame frame) {
        var message = WatchAccountQuery.inspect(frame.payload());
        long now = SystemClock.elapsedRealtime();
        pluginRequests.values().removeIf(request -> !frame.epoch().equals(request.epoch) || now >= request.expires);
        if (!message.reply() && pluginRequests.size() < 32)
            pluginRequests.put(message.id(), new Request(frame.epoch(), message.fetch(), now + 60_000));
    }

    /** Only replies to the plugin's own existing operations can enter its raw-data callback. */
    synchronized boolean receive(IdsExtensionFrame frame, String pair) {
        WatchAccountQuery.Message message;
        try { message = WatchAccountQuery.inspect(frame.payload()); }
        catch (IllegalArgumentException invalid) { return false; }
        if (!message.reply()) return false;
        if (pending != null && pending.epoch.equals(frame.epoch()) && pending.pair.equals(pair)
                && pending.id.equals(message.id())) {
            store(pair, frame.epoch(), message.state(), "ACCOUNT_LIST");
            finish(pending);
            return false;
        }
        Request request = pluginRequests.remove(message.id());
        if (request == null || !request.epoch.equals(frame.epoch()) || SystemClock.elapsedRealtime() >= request.expires)
            return false;
        if (request.fetch) {
            store(pair, frame.epoch(), message.state(), "OBSERVED_ACCOUNT_LIST");
            if (pending != null && pending.epoch.equals(frame.epoch())) finish(pending);
        }
        return true;
    }

    private void store(String pair, UUID epoch, WatchAccountQuery.State state, String source) {
        prefs.edit().putString("pair", pair).putString("epoch", epoch.toString()).putString("state", state.name())
                .putString("source", source).putLong("seen", System.currentTimeMillis())
                .putInt("boot", bootCount).putLong("elapsed", SystemClock.elapsedRealtime()).apply();
    }

    private void finish(Read read) {
        pending = null;
        read.done.complete(null);
    }
}
