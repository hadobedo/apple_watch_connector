package dev.applewatchandroid.bridge;

import android.app.Activity;
import android.content.Intent;
import android.os.Bundle;
import android.util.AtomicFile;

import java.io.File;
import java.io.FileOutputStream;
import java.util.Arrays;

/** Imports the owner's copy of the pinned CoreADI image into the plugin UID. */
public final class MacAdiImportActivity extends Activity {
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
        byte[] bytes = null;
        try (var input = getContentResolver().openInputStream(selection.getData())) {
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
            close("MAC_ADI_IMPORTED");
        } catch (Exception invalid) { close("MAC_ADI_INVALID"); }
        finally { if (bytes != null) Arrays.fill(bytes, (byte) 0); }
    }

    private void close(String status) {
        setResult(RESULT_OK, new Intent().putExtra("status", status));
        finish();
    }
}
