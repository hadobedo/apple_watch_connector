package dev.applewatchandroid.bridge.plugin;

import android.os.Bundle;
import dev.applewatchandroid.bridge.plugin.IIdsHandler;

interface IIdsExtension {
    int version();
    Bundle pairingContext();
    boolean register(String topic, int command, int type, IIdsHandler handler);
    void unregister(IIdsHandler handler);
    boolean send(String epoch, in Bundle message);
    boolean requestWatchRegistry(String epoch, String requestId);
    Bundle watchAccountStatus(String epoch, boolean refresh);
    /** Withdraws the plugin's opt-in: drops its registrations and stops the Bridge binding it. */
    void disable();
}
