package dev.applewatchandroid.bridge;

import android.app.Service;
import android.content.Intent;
import android.os.Binder;
import android.os.IBinder;

/** Keeps the optional IDS handler process available for the lifetime of a paired connection. */
public final class PluginConnectionService extends Service {
    private final Binder presence = new Binder();
    @Override public IBinder onBind(Intent intent) { return presence; }
}
