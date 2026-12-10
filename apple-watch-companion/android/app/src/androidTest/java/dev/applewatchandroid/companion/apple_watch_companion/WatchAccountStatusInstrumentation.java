package dev.applewatchandroid.companion.apple_watch_companion;

import android.app.Activity;
import android.app.Instrumentation;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.ServiceConnection;
import android.os.Bundle;
import android.os.Handler;
import android.os.IBinder;
import android.os.Looper;
import android.os.Message;
import android.os.Messenger;

import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;

/** Read the installed status through Companion's signed IPC, including when the phone UI is locked. */
final class WatchAccountStatusInstrumentation {
    static void run(Instrumentation runner, boolean libraryStatus) {
        Context context = runner.getTargetContext();
        String plugin = "dev.applewatchandroid.bridge.appleplugin";
        var service = new CompletableFuture<Messenger>();
        var answer = new CompletableFuture<Bundle>();
        String request = UUID.randomUUID().toString();
        ServiceConnection connection = new ServiceConnection() {
            public void onServiceConnected(ComponentName name, IBinder binder) { service.complete(new Messenger(binder)); }
            public void onServiceDisconnected(ComponentName name) { answer.complete(new Bundle()); }
        };
        Bundle result = new Bundle();
        boolean bound = false;
        String key = libraryStatus ? "librarySource" : "watchAccountStatus";
        try {
            if (context.getPackageManager().checkSignatures(context.getPackageName(), plugin)
                    != android.content.pm.PackageManager.SIGNATURE_MATCH) throw new IllegalStateException();
            int pluginUid = context.getPackageManager().getPackageUid(plugin, 0);
            Intent intent = new Intent().setComponent(new ComponentName(plugin, "dev.applewatchandroid.bridge.ApplePluginService"));
            bound = context.bindService(intent, connection, Context.BIND_AUTO_CREATE);
            if (!bound) throw new IllegalStateException();
            Message message = Message.obtain(null, 1);
            message.replyTo = new Messenger(new Handler(Looper.getMainLooper(), reply -> {
                if (reply.what == 101 && reply.sendingUid == pluginUid && request.equals(reply.getData().getString("requestId")))
                    answer.complete(new Bundle(reply.getData()));
                return true;
            }));
            message.getData().putString("method", libraryStatus ? "appleAuthLibraryStatus" : "appleAuthWatchStatus");
            message.getData().putString("requestId", request);
            service.get(10, TimeUnit.SECONDS).send(message);
            Bundle reply = answer.get(25, TimeUnit.SECONDS);
            String state = reply.getString("status", "UNAVAILABLE");
            if (libraryStatus) {
                if (!"OK".equals(state)) throw new IllegalStateException();
                result.putString(key, reply.getString("librarySource", "NO_VERIFIED_DOWNLOAD"));
                result.putBoolean("musicInstalled", reply.containsKey("musicVersionCode"));
            } else {
                if (!Set.of("WATCH_ACCOUNT_SIGNED_IN", "WATCH_ACCOUNT_SAVED", "WATCH_ACCOUNT_SIGNED_OUT",
                    "WATCH_ACCOUNT_UNKNOWN", "WATCH_NOT_CONNECTED").contains(state)) throw new IllegalStateException();
                result.putString(key, state);
            }
        } catch (Exception unavailable) { result.putString(key, "UNAVAILABLE"); }
        finally { if (bound) context.unbindService(connection); }
        runner.finish("UNAVAILABLE".equals(result.getString(key)) ? Activity.RESULT_CANCELED : Activity.RESULT_OK, result);
    }
}
