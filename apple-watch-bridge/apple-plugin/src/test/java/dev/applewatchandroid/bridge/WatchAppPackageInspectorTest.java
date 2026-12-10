package dev.applewatchandroid.bridge;

import static org.junit.Assert.*;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

public final class WatchAppPackageInspectorTest {
    @Rule public TemporaryFolder temporary = new TemporaryFolder();

    @Test public void watchOnlyArchiveReportsMetadataWithoutClaimingSignatureVerification() throws Exception {
        var files = app("Payload/Probe.app/", info(), executable(4, 0x0a0000));
        var snapshot = WatchAppPackageInspector.inspect(archive(files), "10.1.1");
        assertEquals("dev.example.probe", snapshot.bundleIdentifier());
        assertEquals("Probe", snapshot.name());
        assertEquals("10.0", snapshot.minimumWatchOs());
        assertTrue(snapshot.independent());
        assertEquals("", snapshot.companionBundleIdentifier());
        assertEquals(4, snapshot.files().size());
        assertEquals(files.values().stream().mapToLong(bytes -> bytes.length).sum(), snapshot.expandedBytes());
        // Fixtures contain deliberately invalid signature bytes and profile data.
        assertFalse(snapshot.cryptographicSignatureVerified());
        assertThrows(UnsupportedOperationException.class, () -> snapshot.files().clear());
    }

    @Test public void unsignedImportIsExplicitAndStillRejectsWrongPlatform() throws Exception {
        byte[] binary=executable(4,0x0a0000);
        ByteBuffer.wrap(binary).order(ByteOrder.LITTLE_ENDIAN).putInt(16,1).putInt(20,24);
        var files=app("Payload/Probe.app/",info(),binary);
        files.remove("Payload/Probe.app/embedded.mobileprovision");files.remove("Payload/Probe.app/_CodeSignature/CodeResources");
        Path ipa=archive(files);
        assertThrows(IOException.class,()->WatchAppPackageInspector.inspect(ipa,"10.1.1"));
        var manifest=WatchAppPackageInspector.inspectForSigning(ipa,"10.1.1");
        Path parent=temporary.newFolder().toPath();Path app=WatchAppStaging.extract(ipa,manifest,parent);
        assertEquals("Probe",WatchAppStaging.prepare(app,"dev.example.signed"));
        assertEquals("dev.example.signed",AppleAuthenticationPlist.decode(Files.readAllBytes(app.resolve("Info.plist"))).get("CFBundleIdentifier"));
        assertArrayEquals(binary,Files.readAllBytes(app.resolve("Probe")));
        assertEquals("dev.example.probe",WatchAppPackageInspector.inspectForSigning(ipa,"10.1.1").bundleIdentifier());
        ByteBuffer.wrap(binary).order(ByteOrder.LITTLE_ENDIAN).putInt(36,9);
        assertThrows(IOException.class,()->WatchAppPackageInspector.inspectForSigning(archive(files),"10.1.1"));
    }

    @Test public void thinningPreservesSliceAndRejectsOverlaps() throws Exception {
        byte[] slice=executable(4,0x0a0000);
        assertArrayEquals(slice,WatchAppStaging.thin(fat(slice,false)));
        assertArrayEquals(slice,WatchAppStaging.thin(fat(slice,true)));
        byte[] broken=fat(slice,false);ByteBuffer.wrap(broken).order(ByteOrder.BIG_ENDIAN).putInt(16,7);
        assertThrows(IOException.class,()->WatchAppStaging.thin(broken));
    }

    @Test public void embeddedWatchSelectionKeepsCompanionDependencyVisible() throws Exception {
        var info = info();
        info.put("WKCompanionAppBundleIdentifier", "dev.example.phone");
        var files = app("Payload/Phone.app/Watch/Probe.app/", info, executable(4, 0x0a0000));
        files.put("Payload/Phone.app/Info.plist", AppleAuthenticationPlist.encode(Map.of(
                "CFBundleIdentifier", "dev.example.phone", "CFBundleSupportedPlatforms", List.of("iPhoneOS"))));
        files.put("Payload/Phone.app/UnrelatedPhoneFile", new byte[]{1, 2, 3});
        var snapshot = WatchAppPackageInspector.inspect(archive(files), "10.1.1");
        assertEquals("Payload/Phone.app/Watch/Probe.app/", snapshot.bundlePath());
        assertEquals("dev.example.phone", snapshot.companionBundleIdentifier());
        assertFalse(snapshot.independent());
        assertEquals(4, snapshot.files().size());
        info.put("WKCompanionAppBundleIdentifier", "dev.example.other");
        files.put("Payload/Phone.app/Watch/Probe.app/Info.plist", AppleBinaryPropertyList.encode(info));
        reject(files);
    }

    @Test public void xmlInfoAndFatExecutableSelectCompatibleDeviceSlice() throws Exception {
        var files = app("Payload/Probe.app/", info(), fat(executable(4, 0x0a0101), false));
        files.put("Payload/Probe.app/Info.plist", AppleAuthenticationPlist.encode(info()));
        assertEquals("10.1.1", WatchAppPackageInspector.inspect(archive(files), "10.1.1").minimumWatchOs());
        files.put("Payload/Probe.app/Probe", fat(executable(4, 0x0a0000), true));
        assertTrue(WatchAppPackageInspector.inspect(archive(files), "10.1.1").independent());
    }

    @Test public void simulatorWrongCpuEncryptedAndMalformedExecutablesAreRejected() throws Exception {
        reject(app("Payload/Probe.app/", info(), executable(9, 0x0a0000)));
        byte[] wrongCpu = executable(4, 0x0a0000);
        ByteBuffer.wrap(wrongCpu).order(ByteOrder.LITTLE_ENDIAN).putInt(4, 0x0100000c);
        reject(app("Payload/Probe.app/", info(), wrongCpu));
        byte[] encrypted = executable(4, 0x0a0000);
        ByteBuffer data = ByteBuffer.wrap(encrypted).order(ByteOrder.LITTLE_ENDIAN);
        data.putInt(16, 3).putInt(20, 60);
        data.putInt(52, 0x21).putInt(56, 20).putInt(68, 1);
        data.putInt(72, 0x1d).putInt(76, 16).putInt(80, 88).putInt(84, 4);
        reject(app("Payload/Probe.app/", info(), encrypted));
        for (int badSize : List.of(0, 7, 11, 1000)) {
            byte[] bad = executable(4, 0x0a0000);
            ByteBuffer.wrap(bad).order(ByteOrder.LITTLE_ENDIAN).putInt(32, badSize);
            reject(app("Payload/Probe.app/", info(), bad));
        }
    }

    @Test public void bothPlistAndExecutableMinimumVersionsAreEnforced() throws Exception {
        var tooNew = info(); tooNew.put("MinimumOSVersion", "10.2");
        reject(app("Payload/Probe.app/", tooNew, executable(4, 0x0a0000)));
        reject(app("Payload/Probe.app/", info(), executable(4, 0x0a0102)));
        for (String invalid : List.of("10..1", "10.256", "10.x", "-1")) {
            var values = info(); values.put("MinimumOSVersion", invalid);
            reject(app("Payload/Probe.app/", values, executable(4, 0x0a0000)));
        }
    }

    @Test public void missingSigningFilesAndSignatureRangeAreRejected() throws Exception {
        for (String required : List.of("embedded.mobileprovision", "_CodeSignature/CodeResources", "Probe")) {
            var files = app("Payload/Probe.app/", info(), executable(4, 0x0a0000));
            files.remove("Payload/Probe.app/" + required); reject(files);
        }
        byte[] invalid = executable(4, 0x0a0000);
        ByteBuffer.wrap(invalid).order(ByteOrder.LITTLE_ENDIAN).putInt(60, Integer.MAX_VALUE);
        reject(app("Payload/Probe.app/", info(), invalid));
    }

    @Test public void traversalCollisionsAndAmbiguousAppsAreRejected() throws Exception {
        for (String path : List.of("../outside", "/outside", "Payload/./bad", "Payload//bad", "a\\b", "C:/bad")) {
            var files = app("Payload/Probe.app/", info(), executable(4, 0x0a0000));
            files.put(path, new byte[]{1}); reject(files);
        }
        var collision = app("Payload/Probe.app/", info(), executable(4, 0x0a0000));
        collision.put("Payload/Probe.app", new byte[]{1}); reject(collision);
        var ambiguous = app("Payload/First.app/", info(), executable(4, 0x0a0000));
        ambiguous.putAll(app("Payload/Second.app/", info(), executable(4, 0x0a0000))); reject(ambiguous);
    }

    @Test public void invalidBundleAndExecutableNamesDoNotEscapeSelectedApp() throws Exception {
        for (String name : List.of("../Probe", "/Probe", "a\\Probe", ".", "..")) {
            var values = info(); values.put("CFBundleExecutable", name);
            reject(app("Payload/Probe.app/", values, executable(4, 0x0a0000)));
        }
        var values = info(); values.put("CFBundleIdentifier", "dev/example");
        reject(app("Payload/Probe.app/", values, executable(4, 0x0a0000)));
    }

    private void reject(Map<String, byte[]> files) throws Exception {
        Path path = archive(files);
        assertThrows(IOException.class, () -> WatchAppPackageInspector.inspect(path, "10.1.1"));
    }
    private Path archive(Map<String, byte[]> files) throws IOException {
        Path path = temporary.newFile().toPath();
        try (var zip = new ZipOutputStream(Files.newOutputStream(path))) {
            for (var entry : files.entrySet()) {
                zip.putNextEntry(new ZipEntry(entry.getKey())); zip.write(entry.getValue()); zip.closeEntry();
            }
        }
        return path;
    }
    private static Map<String, Object> info() {
        return new LinkedHashMap<>(Map.of("CFBundleIdentifier", "dev.example.probe", "CFBundleName", "Probe",
                "CFBundleVersion", "1", "CFBundleExecutable", "Probe", "MinimumOSVersion", "10.0",
                "CFBundleSupportedPlatforms", List.of("WatchOS"), "UIDeviceFamily", List.of(4L), "WKApplication", true));
    }
    private static Map<String, byte[]> app(String root, Map<String, Object> info, byte[] binary) {
        var files = new LinkedHashMap<String, byte[]>();
        files.put(root + "Info.plist", AppleBinaryPropertyList.encode(info));
        files.put(root + "Probe", binary);
        files.put(root + "embedded.mobileprovision", new byte[]{1});
        files.put(root + "_CodeSignature/CodeResources", new byte[]{2});
        return files;
    }
    private static byte[] executable(int platform, int minimum) {
        var data = ByteBuffer.allocate(92).order(ByteOrder.LITTLE_ENDIAN);
        data.putInt(0xfeedface).putInt(0x0200000c).putInt(1).putInt(2).putInt(2).putInt(40).putInt(0);
        data.putInt(0x32).putInt(24).putInt(platform).putInt(minimum).putInt(0x0a0101).putInt(0);
        data.putInt(0x1d).putInt(16).putInt(88).putInt(4);
        return data.array();
    }
    private static byte[] fat(byte[] slice, boolean wide) {
        var data = ByteBuffer.allocate(256 + slice.length).order(ByteOrder.BIG_ENDIAN);
        data.putInt(wide ? 0xcafebabf : 0xcafebabe).putInt(1).putInt(0x0200000c).putInt(1);
        if (wide) data.putLong(256).putLong(slice.length).putInt(8).putInt(0);
        else data.putInt(256).putInt(slice.length).putInt(8);
        data.position(256); data.put(slice);
        return data.array();
    }
}
