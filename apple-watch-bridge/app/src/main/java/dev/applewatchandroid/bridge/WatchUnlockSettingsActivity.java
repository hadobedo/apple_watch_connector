package dev.applewatchandroid.bridge;

import android.app.Activity;
import android.content.Context;
import android.hardware.biometrics.BiometricManager;
import android.hardware.biometrics.BiometricPrompt;
import android.os.Bundle;
import android.os.CancellationSignal;
import android.view.WindowManager;

/**
 * Same-signature, invisible step behind Companion's Unlock screen. It only shows Android's own
 * credential prompt; only that result can turn on, check or reset Watch unlock. The outcome is read
 * back by Companion through {@link #lastResult}.
 */
public final class WatchUnlockSettingsActivity extends Activity {
    static final String ENABLED = "ENABLED", VERIFIED = "VERIFIED", FAILED = "FAILED", CREDENTIAL = "CREDENTIAL",
            PRIVILEGE = "PRIVILEGE", CONNECT = "CONNECT", RESET_DONE = "RESET_DONE";
    private static final String PREFS = "watch-unlock-ui", RESULT = "lastResult";
    private CancellationSignal cancellation;
    private boolean busy, destroyed;

    static String lastResult(Context context) {
        return context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getString(RESULT, null);
    }

    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        // A recreated Activity must not ask twice; the first prompt already owns this request.
        if (state != null) { finish(); return; }
        getSharedPreferences(PREFS, MODE_PRIVATE).edit().remove(RESULT).commit();
        String action = getIntent() == null ? null : getIntent().getStringExtra("action");
        if ("enable".equals(action)) verify(true);
        else if ("check".equals(action)) verify(false);
        else if ("reset".equals(action)) verifyReset();
        else finish();
    }

    private void finishCheck(String result) {
        if (destroyed) return;
        busy = false;
        getSharedPreferences(PREFS, MODE_PRIVATE).edit().putString(RESULT, result).commit();
        finish();
    }

    private void verify(boolean turnOn) {
        if (busy) return;
        if (!OperationalWatchService.nativeUnlockProbeReady()) { finishCheck(CONNECT); return; }
        var requestedEpoch = OperationalWatchService.readyEpoch();
        busy = true;
        cancellation = new CancellationSignal();
        try {
            new BiometricPrompt.Builder(this).setTitle(getString(R.string.unlock_credential))
                    .setAllowedAuthenticators(BiometricManager.Authenticators.DEVICE_CREDENTIAL).build()
                    .authenticate(cancellation, getMainExecutor(), new BiometricPrompt.AuthenticationCallback() {
                        @Override public void onAuthenticationSucceeded(BiometricPrompt.AuthenticationResult result) {
                            if (destroyed) return;
                            if (requestedEpoch == null || !requestedEpoch.equals(OperationalWatchService.readyEpoch())) {
                                finishCheck(CONNECT); return;
                            }
                            if (result.getAuthenticationType() != BiometricPrompt.AUTHENTICATION_RESULT_TYPE_DEVICE_CREDENTIAL
                                    || !AndroidWatchUnlockAgent.credentialVerified(WatchUnlockSettingsActivity.this)) {
                                finishCheck(CREDENTIAL); return;
                            }
                            if (turnOn && !AndroidWatchUnlockAgent.status(WatchUnlockSettingsActivity.this).getBoolean("watchUnlockEnrolled")) {
                                OperationalWatchService.enrollWatch(reply -> {
                                    if (destroyed) return;
                                    if (reply.getBoolean("nativePairingSaved")) checkWatch(true);
                                    else finishCheck(FAILED);
                                });
                            } else checkWatch(turnOn);
                        }
                        @Override public void onAuthenticationError(int code, CharSequence message) {
                            finishCheck(CREDENTIAL);
                        }
                    });
        } catch (RuntimeException unavailable) { finishCheck(CREDENTIAL); }
    }

    private void verifyReset() {
        if (busy) return;
        busy = true;
        cancellation = new CancellationSignal();
        try {
            new BiometricPrompt.Builder(this).setTitle(getString(R.string.unlock_credential))
                    .setAllowedAuthenticators(BiometricManager.Authenticators.DEVICE_CREDENTIAL).build()
                    .authenticate(cancellation, getMainExecutor(), new BiometricPrompt.AuthenticationCallback() {
                        @Override public void onAuthenticationSucceeded(BiometricPrompt.AuthenticationResult result) {
                            if (destroyed) return;
                            if (result.getAuthenticationType() != BiometricPrompt.AUTHENTICATION_RESULT_TYPE_DEVICE_CREDENTIAL) {
                                finishCheck(CREDENTIAL); return;
                            }
                            OperationalWatchService.resetWatchUnlockEnrollment(WatchUnlockSettingsActivity.this);
                            finishCheck(RESET_DONE);
                        }
                        @Override public void onAuthenticationError(int code, CharSequence message) {
                            finishCheck(CREDENTIAL);
                        }
                    });
        } catch (RuntimeException unavailable) { finishCheck(CREDENTIAL); }
    }

    private void checkWatch(boolean turnOn) {
        OperationalWatchService.checkBluetoothUnlock(reply -> {
            if (destroyed) return;
            if (!reply.getBoolean("verified")) { finishCheck(FAILED); return; }
            if (turnOn && !AndroidWatchUnlockAgent.enabled(this, true)) { finishCheck(PRIVILEGE); return; }
            finishCheck(turnOn ? ENABLED : VERIFIED);
        });
    }

    @Override protected void onDestroy() {
        destroyed = true;
        if (cancellation != null) cancellation.cancel();
        OperationalWatchService.cancelBluetoothUnlockCheck();
        super.onDestroy();
    }
}
