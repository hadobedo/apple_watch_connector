package dev.applewatchandroid.bridge.appleauth;

import static org.junit.Assert.*;
import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.security.MessageDigest;
import java.util.List;
import java.util.zip.CRC32;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;
import org.bouncycastle.util.encoders.Hex;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

public class AppleMusicInventoryTest {
    @Rule public final TemporaryFolder files = new TemporaryFolder();
    private static final String PREFIX = "lib/arm64-v8a/";

    private static byte[] elf(int machine) {
        byte[] result = new byte[79];
        byte[] header = {0x7f, 'E', 'L', 'F', 2, 1, 1};
        System.arraycopy(header, 0, result, 0, header.length);
        result[16] = 3;
        result[18] = (byte) machine;
        return result;
    }

    private File zip(String name, int compression, String... paths) throws IOException {
        File apk = files.newFile(name);
        try (var out = new ZipOutputStream(Files.newOutputStream(apk.toPath()))) {
            for (String path : paths) {
                byte[] bytes = elf(path.contains("x86_64/") ? 62 : 183);
                ZipEntry entry = new ZipEntry(path);
                entry.setMethod(compression);
                CRC32 crc = new CRC32();
                crc.update(bytes);
                entry.setCrc(crc.getValue());
                entry.setSize(bytes.length);
                out.putNextEntry(entry);
                out.write(bytes);
                out.closeEntry();
            }
        }
        return apk;
    }

    @Test public void inventoriesBaseSplitAndExtractedLibraries() throws Exception {
        File base = zip("base.apk", ZipEntry.STORED, PREFIX + "libCoreADI.so");
        File x86 = zip("x86.apk", ZipEntry.DEFLATED, "lib/x86_64/libstoreservicescore.so");
        File arm = zip("arm.apk", ZipEntry.DEFLATED, PREFIX + "libstoreservicescore.so");
        File extracted = files.newFolder();
        Files.write(new File(extracted, "libc++_shared.so").toPath(), elf(183));
        var hashes = AppleMusicInventory.inspectArm64(extracted, List.of(x86, base, arm));
        assertEquals(3, hashes.size());
        String expected = Hex.toHexString(MessageDigest.getInstance("SHA-256").digest(elf(183)));
        assertEquals(expected, hashes.get("libCoreADI.so"));
        assertEquals(expected, hashes.get("libstoreservicescore.so"));
        assertEquals(expected, hashes.get("libc++_shared.so"));
    }

    @Test public void recordsInstalledVersionSeparatelyFromActiveSource() {
        var metadata = new java.util.Properties();
        AppleMusicInventory.recordVersion(metadata, "5.2", 4_294_967_300L);
        assertEquals("5.2", metadata.getProperty("installed.versionName"));
        assertEquals("4294967300", metadata.getProperty("installed.versionCode"));
        assertEquals("com.apple.android.music", metadata.getProperty("installed.package"));
        assertFalse(metadata.containsKey("cache.source"));
    }

    @Test public void rejectsWrongMachineAndMissingArmSplit() throws Exception {
        File x86 = zip("other.apk", ZipEntry.STORED, "lib/x86_64/libCoreADI.so");
        assertThrows(IOException.class, () -> AppleMusicInventory.inspectArm64(null, List.of(x86)));
        File extracted = files.newFolder();
        File core = new File(extracted, "libCoreADI.so");
        Files.write(core.toPath(), elf(62));
        assertTrue(assertThrows(IOException.class,
                () -> AppleMusicInventory.inspectArm64(extracted, List.of())).getMessage().contains("ELF"));
        Files.write(core.toPath(), new byte[64]);
        assertTrue(assertThrows(IOException.class,
                () -> AppleMusicInventory.inspectArm64(extracted, List.of())).getMessage().contains("ELF"));
    }
}
