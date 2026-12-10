package dev.applewatchandroid.bridge.appleauth;

import android.content.Context;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.os.Bundle;
import android.util.AtomicFile;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import org.json.JSONException;
import org.bouncycastle.util.encoders.Hex;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/** Read-only inventory. Observing a package does not select it as the active source. */
public final class AppleMusicInventory {
    private static final String PACKAGE = "com.apple.android.music";
    private static final List<String> NAMES =
            List.of("libc++_shared.so", "libstoreservicescore.so", "libCoreADI.so");

    private AppleMusicInventory() {}

    public static Bundle read(Context context) {
        Bundle result = new Bundle();
        result.putString("status", "OK");
        Properties metadata = new Properties();
        File cache = new File(context.getNoBackupFilesDir(), "apple-auth/libraries");
        try {
            AdiLibraryManifest manifest = AdiLibraryManifest.load(context);
            if (NAMES.stream().allMatch(name -> manifest.verify(new File(cache, name), "arm64-v8a") == null)) {
                for (String name : NAMES) {
                    metadata.setProperty("cache.sha256." + name, manifest.expectedDigest(name, "arm64-v8a"));
                }
                metadata.setProperty("cache.source", "DOWNLOAD");
                result.putString("librarySource", "DOWNLOAD");
            }
        } catch (IOException | JSONException unavailable) {
            // A missing or unreadable cache has no verified source to display.
        }

        try {
            PackageInfo info = context.getPackageManager().getPackageInfo(PACKAGE, 0);
            result.putString("musicVersionName", info.versionName);
            result.putLong("musicVersionCode", info.getLongVersionCode());
            recordVersion(metadata, info.versionName, info.getLongVersionCode());
            var app = info.applicationInfo;
            List<File> apks = new ArrayList<>();
            apks.add(new File(app.sourceDir));
            if (app.splitSourceDirs != null) {
                for (String path : app.splitSourceDirs) apks.add(new File(path));
            }
            var digests = inspectArm64(app.nativeLibraryDir == null ? null : new File(app.nativeLibraryDir), apks);
            Bundle hashes = new Bundle();
            digests.forEach((name, digest) -> {
                hashes.putString(name, digest);
                metadata.setProperty("installed.sha256." + name, digest);
            });
            result.putBundle("installedLibraryDigests", hashes);
        } catch (PackageManager.NameNotFoundException | IOException absentOrUnreadable) {
            // Package version remains useful even if an ABI split is absent.
        }
        saveMetadata(context, metadata);
        return result;
    }

    static void recordVersion(Properties metadata, String versionName, long versionCode) {
        metadata.setProperty("installed.package", PACKAGE);
        if (versionName != null) metadata.setProperty("installed.versionName", versionName);
        metadata.setProperty("installed.versionCode", Long.toString(versionCode));
    }

    private static void saveMetadata(Context context, Properties metadata) {
        AtomicFile file = new AtomicFile(new File(context.getNoBackupFilesDir(),
                "apple-auth/library-inventory.properties"));
        FileOutputStream output = null;
        try {
            if (file.getBaseFile().exists()) {
                var previous = new Properties();
                try (var input = file.openRead()) { previous.load(input); }
                if (previous.equals(metadata)) return;
            }
            output = file.startWrite();
            metadata.store(output, "Android library inventory");
            file.finishWrite(output);
        } catch (IOException failure) {
            if (output != null) file.failWrite(output);
        }
    }

    static Map<String, String> inspectArm64(File extracted, List<File> apks) throws IOException {
        Map<String, String> digests = new LinkedHashMap<>();
        for (File apk : apks) {
            if (digests.size() == NAMES.size()) break;
            try (ZipFile zip = new ZipFile(apk)) {
                for (String name : NAMES) {
                    if (digests.containsKey(name)) continue;
                    ZipEntry entry = zip.getEntry("lib/arm64-v8a/" + name);
                    if (entry == null) continue;
                    try (InputStream input = zip.getInputStream(entry)) {
                        digests.put(name, digestArm64(input));
                    }
                }
            }
        }
        for (String name : NAMES) {
            if (digests.containsKey(name)) continue;
            File file = extracted == null ? null : new File(extracted, name);
            if (file != null && file.isFile()) {
                try (InputStream input = Files.newInputStream(file.toPath())) {
                    digests.put(name, digestArm64(input));
                }
            }
        }
        if (digests.size() != NAMES.size()) throw new IOException("Incomplete arm64 library set");
        return Map.copyOf(digests);
    }

    private static String digestArm64(InputStream input) throws IOException {
        byte[] header = input.readNBytes(64);
        if (header.length != 64 || header[0] != 0x7f || header[1] != 'E' || header[2] != 'L'
                || header[3] != 'F' || header[4] != 2 || header[5] != 1 || header[6] != 1
                || header[16] != 3 || header[17] != 0 || (header[18] & 255) != 183 || header[19] != 0)
            throw new IOException("Expected a little-endian arm64 ELF shared library");
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            digest.update(header);
            byte[] buffer = new byte[32 * 1024];
            long size = header.length;
            int count;
            while ((count = input.read(buffer)) != -1) {
                size += count;
                if (size > 64L * 1024 * 1024) throw new IOException("Library exceeds inventory limit");
                digest.update(buffer, 0, count);
            }
            return Hex.toHexString(digest.digest());
        } catch (NoSuchAlgorithmException impossible) {
            throw new AssertionError(impossible);
        }
    }
}
