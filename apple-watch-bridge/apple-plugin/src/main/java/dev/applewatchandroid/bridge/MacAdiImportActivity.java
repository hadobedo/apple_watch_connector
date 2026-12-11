package dev.applewatchandroid.bridge;

import android.app.Activity;
import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import android.util.AtomicFile;

import java.io.File;
import java.io.FileOutputStream;
import java.util.Arrays;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/** Imports the owner's copy of the pinned CoreADI image into the plugin UID. */
public final class MacAdiImportActivity extends Activity {
    private final ExecutorService copier = Executors.newSingleThreadExecutor();

    @Override protected void onCreate(Bundle saved) {
        super.onCreate(saved);
        if (saved == null) {
            try {
                startActivityForResult(new Intent(Intent.ACTION_OPEN_DOCUMENT).setType("*/*")
                        .addCategory(Intent.CATEGORY_OPENABLE), 1);
            } catch (android.content.ActivityNotFoundException unavailable) { close("UNAVAILABLE"); }
        }
    }

    @Override protected void onActivityResult(int request, int outcome, Intent selection) {
        super.onActivityResult(request, outcome, selection);
        if (request != 1 || outcome != RESULT_OK || selection == null || selection.getData() == null) {
            close("CANCELLED");
            return;
        }
        Uri source = selection.getData();
        // Document providers may fetch from the network; keep the read and write off the main thread.
        copier.execute(() -> {
            String status = importImage(source);
            runOnUiThread(() -> { if (!isDestroyed()) close(status); });
        });
    }

    private String importImage(Uri source) {
        byte[] bytes = null;
        try (var input = getContentResolver().openInputStream(source)) {
            if (input == null) throw new java.io.IOException("CoreADI selection unavailable");
            bytes = input.readNBytes(MacAppleAnisette.IMAGE_LENGTH + 1);
            MacAppleAnisette.requireImage(bytes);
            var image = new AtomicFile(new File(MacAppleAnisette.directory(this), "CoreADI"));
            FileOutputStream output = image.startWrite();
            try {
                android.system.Os.fchmod(output.getFD(), 0600);
                output.write(bytes);
                image.finishWrite(output);
            } catch (Exception error) {
                image.failWrite(output);
                throw error;
            }
            return "MAC_ADI_IMPORTED";
        } catch (Exception invalid) { return "MAC_ADI_INVALID"; }
        finally { if (bytes != null) Arrays.fill(bytes, (byte) 0); }
    }

    @Override protected void onDestroy() {
        // A copy already running finishes its atomic write; nothing new starts.
        copier.shutdown();
        super.onDestroy();
    }

    private void close(String status) {
        setResult(RESULT_OK, new Intent().putExtra("status", status));
        finish();
    }
}
