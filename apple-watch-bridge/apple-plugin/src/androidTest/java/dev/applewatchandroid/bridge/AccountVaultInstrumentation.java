package dev.applewatchandroid.bridge;

import android.app.Activity;
import android.app.Instrumentation;
import android.os.Bundle;

import java.io.File;
import java.nio.file.Files;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.util.Arrays;
import java.util.Map;
import java.util.UUID;

/** Runs with synthetic credentials and a dedicated private Keystore alias. */
public final class AccountVaultInstrumentation extends Instrumentation {
    @Override public void onCreate(Bundle arguments) {
        super.onCreate(arguments);
        start();
    }

    @Override public void onStart() {
        String alias = "awc.plugin.vault.test." + UUID.randomUUID();
        File file = new File(getTargetContext().getCacheDir(), alias);
        var store = new AppleAccountStore(file, alias, "test-installation");
        var result = new Bundle();
        int outcome = Activity.RESULT_CANCELED;
        try {
            try (var account = AppleAccountCredentials.verified("synthetic@example.invalid",
                    "synthetic-id", "synthetic-value", Map.of())) {
                account.retainRenewalDigest(new byte[32]);
                store.save(account);
            }
            var keys = KeyStore.getInstance("AndroidKeyStore");
            keys.load(null);
            if (keys.getKey(alias, null).getEncoded() != null) throw new AssertionError("Key exportable");
            try (var restored = store.load()) {
                if (restored == null || !Arrays.equals(new byte[32], restored.renewalDigest()))
                    throw new AssertionError("Renewal credential missing");
            }
            rejects(new AppleAccountStore(file, alias, "another-installation"));
            byte[] ciphertext = Files.readAllBytes(file.toPath());
            try {
                ciphertext[ciphertext.length - 1] ^= 1;
                Files.write(file.toPath(), ciphertext);
            } finally { Arrays.fill(ciphertext, (byte) 0); }
            rejects(store);
            store.clear();
            keys.load(null);
            if (keys.containsAlias(alias) || file.exists()) throw new AssertionError("Vault removal incomplete");
            result.putBoolean("renewalRoundTripAndTamperRejection", true);
            outcome = Activity.RESULT_OK;
        } catch (Exception | AssertionError failure) {
            result.putString("errorClass", failure.getClass().getSimpleName());
        } finally {
            try { store.clear(); }
            catch (Exception unavailable) { outcome = Activity.RESULT_CANCELED; }
        }
        finish(outcome, result);
    }

    private static void rejects(AppleAccountStore store) throws Exception {
        try (var ignored = store.load()) {
            throw new AssertionError("Invalid vault accepted");
        } catch (GeneralSecurityException expected) {
            // Android Keystore rejects the authenticated scope or ciphertext.
        }
    }
}
