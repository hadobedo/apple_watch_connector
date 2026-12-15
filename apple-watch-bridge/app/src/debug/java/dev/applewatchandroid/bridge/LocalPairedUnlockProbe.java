package dev.applewatchandroid.bridge;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.util.Log;
import java.util.UUID;

/**
 * Explicit local Unlock-with-iPhone controls. "state" reads the Watch passcode state; "prompt" only
 * shows the Watch's passcode prompt (setup is ignored); "setup" also accepts the Watch's setup;
 * "unlock" tries an unlock now; "lock" locks it again; "disable" turns it off on the Watch and forgets the keys.
 */
public final class LocalPairedUnlockProbe extends BroadcastReceiver {
    @Override public void onReceive(Context context, Intent intent) {
        if (intent == null || !"dev.applewatchandroid.bridge.PAIRED_UNLOCK_PROBE".equals(intent.getAction())) return;
        String step = intent.getStringExtra("step");
        int passcodeType = intent.getIntExtra("passcodeType", 0);
        if ("setup".equals(step) || "unlock".equals(step) || "disable".equals(step) || "lock".equals(step)) {
            Log.i("PairedUnlockProbe", "step=" + step + " accepted=" + OperationalWatchService.phoneUnlocksWatch(step, passcodeType)
                    + " enabled=" + OperationalWatchService.phoneUnlocksWatchEnabled());
            return;
        }
        String command;
        if ("state".equals(step)) command = NativePairedUnlockAction.STATE_COMMAND;
        else if ("prompt".equals(step)) command = NativePairedUnlockAction.setupPromptCommand(passcodeType);
        else { Log.i("PairedUnlockProbe", "unknown step; nothing sent"); return; }
        UUID id = UUID.randomUUID();
        Log.i("PairedUnlockProbe", "step=" + step + " request=" + id + " queued="
                + OperationalWatchService.sendCommand(command, id));
    }
}
