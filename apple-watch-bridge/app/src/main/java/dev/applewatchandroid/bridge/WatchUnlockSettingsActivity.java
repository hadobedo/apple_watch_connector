package dev.applewatchandroid.bridge;

import android.app.Activity;
import android.hardware.biometrics.BiometricManager;
import android.hardware.biometrics.BiometricPrompt;
import android.os.Bundle;
import android.os.CancellationSignal;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.Switch;
import android.widget.TextView;

/** Same-signature entry point. Only the platform credential result can begin enrollment. */
public final class WatchUnlockSettingsActivity extends Activity {
    private TextView status;
    private Button check;
    private Button reset;
    private Switch enabled;
    private CancellationSignal cancellation;
    private boolean busy, destroyed, rendering;
    // Unlock Apple Watch with this phone (the reverse direction).
    private TextView watchStatus;
    private Switch watchEnabled, watchWhenLocks;
    private boolean watchSetupRunning;
    private final android.os.Handler main = new android.os.Handler(android.os.Looper.getMainLooper());
    private final Runnable watchPoll = this::pollWatchSetup;

    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        var layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.VERTICAL);
        int inset = (int) (20 * getResources().getDisplayMetrics().density);
        layout.setPadding(inset, inset, inset, inset);
        setTitle(R.string.unlock_title);
        var details = new TextView(this);
        details.setText(R.string.unlock_details);
        layout.addView(details);
        status = new TextView(this);
        layout.addView(status);
        enabled = new Switch(this);
        enabled.setText(R.string.unlock_title);
        layout.addView(enabled);
        enabled.setOnCheckedChangeListener((button, value) -> {
            if (rendering) return;
            if (value) { refresh(); verify(true); }
            else {
                AndroidWatchUnlockAgent.enabled(this, false);
                refresh();
            }
        });
        check = new Button(this);
        check.setText(R.string.unlock_check);
        layout.addView(check);
        check.setOnClickListener(v -> verify(false));
        reset = new Button(this);
        reset.setText(R.string.unlock_reset);
        layout.addView(reset);
        reset.setOnClickListener(v -> verifyReset());
        addWatchSection(layout, inset);
        var scroll = new ScrollView(this);
        scroll.addView(layout);
        setContentView(scroll);
    }

    @Override public void onResume() {
        super.onResume();
        if (!busy) refresh();
        refreshWatch(0);
    }

    private void addWatchSection(LinearLayout layout, int inset) {
        var title = new TextView(this);
        title.setText(R.string.watch_unlock_title);
        title.setTextAppearance(android.R.style.TextAppearance_Material_Subhead);
        title.setPadding(0, inset * 2, 0, inset / 2);
        layout.addView(title);
        var details = new TextView(this);
        details.setText(R.string.watch_unlock_details);
        layout.addView(details);
        watchStatus = new TextView(this);
        layout.addView(watchStatus);
        watchEnabled = new Switch(this);
        watchEnabled.setText(R.string.watch_unlock_switch);
        layout.addView(watchEnabled);
        watchEnabled.setOnCheckedChangeListener((button, value) -> {
            if (rendering) return;
            if (value) startWatchSetup();
            else {
                watchSetupRunning = false;
                main.removeCallbacks(watchPoll);
                refreshWatch(OperationalWatchService.phoneUnlocksWatch("disable", 0) ? R.string.watch_unlock_off : R.string.watch_unlock_connect);
            }
        });
        watchWhenLocks = new Switch(this);
        watchWhenLocks.setText(R.string.watch_unlock_when_locks);
        layout.addView(watchWhenLocks);
        watchWhenLocks.setOnCheckedChangeListener((button, value) -> {
            if (!rendering) PhoneUnlocksWatchController.unlockWhenWatchLocks(this, value);
        });
        var hint = new TextView(this);
        hint.setText(R.string.watch_unlock_when_locks_hint);
        layout.addView(hint);
    }

    private void startWatchSetup() {
        // The Watch asks for its own passcode; that is the real check before this phone gets a key.
        if (!OperationalWatchService.phoneUnlocksWatch("setup", 0)) { refreshWatch(R.string.watch_unlock_connect); return; }
        watchSetupRunning = true;
        refreshWatch(R.string.watch_unlock_enter_passcode);
        main.postDelayed(watchPoll, 1000);
    }

    private void pollWatchSetup() {
        if (destroyed || !watchSetupRunning) return;
        if (OperationalWatchService.phoneUnlocksWatchEnabled()) {
            watchSetupRunning = false;
            refreshWatch(R.string.watch_unlock_on);
        } else if (!OperationalWatchService.phoneUnlocksWatchSetupPending()) {
            watchSetupRunning = false;
            refreshWatch(R.string.watch_unlock_setup_failed);
        } else main.postDelayed(watchPoll, 1000);
    }

    /** message 0 picks the status from the current state. */
    private void refreshWatch(int message) {
        boolean ready = OperationalWatchService.phoneUnlocksWatchReady();
        boolean on = OperationalWatchService.phoneUnlocksWatchEnabled();
        rendering = true;
        watchEnabled.setChecked(on || watchSetupRunning);
        watchWhenLocks.setChecked(PhoneUnlocksWatchController.unlockWhenWatchLocks(this));
        rendering = false;
        watchEnabled.setEnabled(ready && !watchSetupRunning);
        watchWhenLocks.setEnabled(on);
        if (message == 0) message = watchSetupRunning ? R.string.watch_unlock_enter_passcode
                : !ready ? R.string.watch_unlock_connect : on ? R.string.watch_unlock_on : R.string.watch_unlock_off;
        watchStatus.setText(message);
    }

    private void refresh() {
        var state = AndroidWatchUnlockAgent.status(this);
        boolean apiSupported = state.getBoolean("watchUnlockSupported", true);
        rendering = true;
        enabled.setChecked(state.getBoolean("watchUnlockEnabled"));
        rendering = false;
        boolean privileged = apiSupported && state.getBoolean("androidUnlockPrivilege")
                && checkSelfPermission("android.permission.WRITE_SECURE_SETTINGS")
                        == android.content.pm.PackageManager.PERMISSION_GRANTED;
        enabled.setEnabled(!busy && (privileged || enabled.isChecked()));
        check.setEnabled(!busy && apiSupported && state.getBoolean("watchUnlockEnrolled"));
        reset.setEnabled(!busy && apiSupported);
        int hint = !apiSupported ? R.string.unlock_unsupported_android
                : !privileged ? R.string.unlock_privilege
                : !OperationalWatchService.nativeUnlockProbeReady() ? R.string.unlock_connect
                : !state.getBoolean("watchUnlockEnrolled") ? R.string.unlock_enroll_hint
                : enabled.isChecked() && state.getBoolean("phoneCredentialRequired") ? R.string.unlock_credential
                : R.string.unlock_enrolled;
        status.setText(hint);
    }

    private void finishCheck(int message) {
        if (destroyed) return;
        busy = false;
        refresh();
        status.setText(message);
    }

    private void verify(boolean turnOn) {
        if (busy) return;
        if (!OperationalWatchService.nativeUnlockProbeReady()) { status.setText(R.string.unlock_connect); return; }
        var requestedEpoch = OperationalWatchService.readyEpoch();
        busy = true;
        enabled.setEnabled(false);
        check.setEnabled(false);
        reset.setEnabled(false);
        cancellation = new CancellationSignal();
        try {
            new BiometricPrompt.Builder(this).setTitle(getString(R.string.unlock_credential))
                    .setAllowedAuthenticators(BiometricManager.Authenticators.DEVICE_CREDENTIAL).build()
                    .authenticate(cancellation, getMainExecutor(), new BiometricPrompt.AuthenticationCallback() {
                        @Override public void onAuthenticationSucceeded(BiometricPrompt.AuthenticationResult result) {
                            if (destroyed) return;
                            if (requestedEpoch == null || !requestedEpoch.equals(OperationalWatchService.readyEpoch())) {
                                finishCheck(R.string.unlock_connect); return;
                            }
                            if (result.getAuthenticationType() != BiometricPrompt.AUTHENTICATION_RESULT_TYPE_DEVICE_CREDENTIAL
                                    || !AndroidWatchUnlockAgent.credentialVerified(WatchUnlockSettingsActivity.this)) {
                                finishCheck(R.string.unlock_credential); return;
                            }
                            status.setText(R.string.unlock_checking);
                            if (turnOn && !AndroidWatchUnlockAgent.status(WatchUnlockSettingsActivity.this).getBoolean("watchUnlockEnrolled")) {
                                OperationalWatchService.enrollWatch(reply -> {
                                    if (destroyed) return;
                                    if (reply.getBoolean("nativePairingSaved")) checkWatch(true);
                                    else finishCheck(R.string.unlock_failed);
                                });
                            } else checkWatch(turnOn);
                        }
                        @Override public void onAuthenticationError(int code, CharSequence message) {
                            finishCheck(R.string.unlock_credential);
                        }
                    });
        } catch (RuntimeException unavailable) { finishCheck(R.string.unlock_credential); }
    }

    private void verifyReset() {
        if (busy) return;
        busy = true;
        enabled.setEnabled(false);
        check.setEnabled(false);
        reset.setEnabled(false);
        cancellation = new CancellationSignal();
        try {
            new BiometricPrompt.Builder(this).setTitle(getString(R.string.unlock_credential))
                    .setAllowedAuthenticators(BiometricManager.Authenticators.DEVICE_CREDENTIAL).build()
                    .authenticate(cancellation, getMainExecutor(), new BiometricPrompt.AuthenticationCallback() {
                        @Override public void onAuthenticationSucceeded(BiometricPrompt.AuthenticationResult result) {
                            if (destroyed) return;
                            if (result.getAuthenticationType() != BiometricPrompt.AUTHENTICATION_RESULT_TYPE_DEVICE_CREDENTIAL) {
                                finishCheck(R.string.unlock_credential); return;
                            }
                            OperationalWatchService.resetWatchUnlockEnrollment(WatchUnlockSettingsActivity.this);
                            finishCheck(R.string.unlock_reset_done);
                        }
                        @Override public void onAuthenticationError(int code, CharSequence message) {
                            finishCheck(R.string.unlock_credential);
                        }
                    });
        } catch (RuntimeException unavailable) { finishCheck(R.string.unlock_credential); }
    }

    private void checkWatch(boolean turnOn) {
        OperationalWatchService.checkBluetoothUnlock(reply -> {
            if (destroyed) return;
            if (!reply.getBoolean("verified")) { finishCheck(R.string.unlock_failed); return; }
            if (turnOn && !AndroidWatchUnlockAgent.enabled(this, true)) { finishCheck(R.string.unlock_privilege); return; }
            finishCheck(turnOn ? R.string.unlock_enabled : R.string.unlock_verified);
        });
    }

    @Override protected void onDestroy() {
        destroyed = true;
        main.removeCallbacks(watchPoll);
        if (cancellation != null) cancellation.cancel();
        OperationalWatchService.cancelBluetoothUnlockCheck();
        super.onDestroy();
    }
}
