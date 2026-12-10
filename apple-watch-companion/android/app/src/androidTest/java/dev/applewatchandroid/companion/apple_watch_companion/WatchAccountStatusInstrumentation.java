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
    static void run(Instrumentation runner) {
        Context context = runner.getTargetContext();
        String plugin = "dev.applewatchandroid.bridge.appleplugin";
        var service = new CompletableFuture<Messenger>();
        var answer = new CompletableFuture<String>();
        String request = UUID.randomUUID().toString();
        ServiceConnection connection = new ServiceConnection() {
            public void onServiceConnected(ComponentName name, IBinder binder) { service.complete(new Messenger(binder)); }
            public void onServiceDisconnected(ComponentName name) { answer.complete("UNAVAILABLE"); }
        };
        Bundle result = new Bundle();
        boolean bound = false;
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
                    answer.complete(reply.getData().getString("status", "UNAVAILABLE"));
                return true;
            }));
            message.getData().putString("method", "appleAuthWatchStatus");
            message.getData().putString("requestId", request);
            service.get(10, TimeUnit.SECONDS).send(message);
            String state = answer.get(25, TimeUnit.SECONDS);
            if (!Set.of("WATCH_ACCOUNT_SIGNED_IN", "WATCH_ACCOUNT_SAVED", "WATCH_ACCOUNT_SIGNED_OUT",
                    "WATCH_ACCOUNT_UNKNOWN", "WATCH_NOT_CONNECTED").contains(state)) throw new IllegalStateException();
            result.putString("watchAccountStatus", state);
        } catch (Exception unavailable) { result.putString("watchAccountStatus", "UNAVAILABLE"); }
        finally { if (bound) context.unbindService(connection); }
        runner.finish("UNAVAILABLE".equals(result.getString("watchAccountStatus")) ? Activity.RESULT_CANCELED : Activity.RESULT_OK, result);
    }
}
