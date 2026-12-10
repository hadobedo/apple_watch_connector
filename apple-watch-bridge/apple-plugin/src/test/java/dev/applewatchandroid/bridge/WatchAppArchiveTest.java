package dev.applewatchandroid.bridge;

import static org.junit.Assert.*;
import java.io.IOException;
import java.io.RandomAccessFile;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.zip.CRC32;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

public final class WatchAppArchiveTest {
    @Rule public TemporaryFolder temporary = new TemporaryFolder();
    private record Entry(byte[] data, int mode,int flags) { }

    /** Independent local-header/descriptor parser; standard ZIP readers require a full central directory. */
    private static Map<String, Entry> read(byte[] archive) {
        var input = ByteBuffer.wrap(archive).order(ByteOrder.LITTLE_ENDIAN);
        var result = new LinkedHashMap<String, Entry>();
        int standardFileMode = 0100644;
        while (input.remaining() > 4) {
            assertEquals(0x04034b50, input.getInt()); assertEquals(20, input.getShort());
            int flags = input.getShort() & 0xffff; assertEquals(0, input.getShort());
            input.getShort(); input.getShort();
            long crc = Integer.toUnsignedLong(input.getInt()); int compressed = input.getInt(), expanded = input.getInt();
            assertEquals(compressed, expanded);
            int nameSize = input.getShort() & 0xffff, extraSize = input.getShort() & 0xffff;
            byte[] bytes = new byte[nameSize]; input.get(bytes); String name = new String(bytes, StandardCharsets.UTF_8);
            var extra = input.slice().order(ByteOrder.LITTLE_ENDIAN); extra.limit(extraSize); input.position(input.position() + extraSize);
            int mode = name.endsWith("/") ? 040755 : standardFileMode;
            while (extra.hasRemaining()) {
                int kind = extra.getShort() & 0xffff, count = extra.getShort() & 0xffff;
                if (kind == 0x5a53) { assertEquals(2, count); mode = extra.getShort() & 0xffff; }
                else extra.position(extra.position() + count);
            }
            byte[] content = new byte[compressed]; input.get(content);
            if ((flags & 8) != 0) {
                assertEquals(0x08074b50, input.getInt()); crc = Integer.toUnsignedLong(input.getInt());
                assertEquals(compressed, input.getInt()); assertEquals(expanded, input.getInt());
            }
            var checksum = new CRC32(); checksum.update(content); assertEquals(checksum.getValue(), crc);
            assertNull(result.put(name, new Entry(content, mode,flags)));
            if (name.equals("META-INF/com.apple.ZipMetadata.plist")) {
                var metadata = AppleAuthenticationPlist.decode(content);
                standardFileMode = ((Long) metadata.get("StandardFilePerms")).intValue() & 0xffff;
            }
        }
        assertEquals(4, input.remaining()); assertEquals(0x02014b50, input.getInt());
        return result;
    }

    private Path app() throws IOException {
        Path app = temporary.newFolder("Fixture.app").toPath();
        Files.write(app.resolve("Info.plist"), "synthetic metadata, not a signed app".getBytes(java.nio.charset.StandardCharsets.UTF_8));
        Files.write(app.resolve("Fixture"), "synthetic executable".getBytes(java.nio.charset.StandardCharsets.UTF_8));
        return app;
    }

    @Test public void nativeReferenceHasRootContentsMetadataAndOnlyCentralSignatureTerminator() throws Exception {
        byte[] bytes;
        try (var input = getClass().getResourceAsStream("/app-install/ios17-synthetic-native-streamable.zip")) { bytes = input.readAllBytes(); }
        var entries = read(bytes);
        assertEquals(List.of("META-INF/", "META-INF/com.apple.ZipMetadata.plist", "Check.txt", "Folder/", "Folder/Second.txt"), List.copyOf(entries.keySet()));
        var metadata = (Map<?, ?>) AppleBinaryPropertyList.decode(entries.get("META-INF/com.apple.ZipMetadata.plist").data);
        assertEquals(2L, metadata.get("Version")); assertEquals(3L, metadata.get("RecordCount"));
        assertEquals(52L, metadata.get("TotalUncompressedBytes")); assertEquals(040755L, metadata.get("StandardDirectoryPerms"));
        assertEquals((long) (short) 0100755, metadata.get("StandardFilePerms"));
        assertEquals(0100755, entries.get("Check.txt").mode); assertEquals(0100644, entries.get("Folder/Second.txt").mode);
    }

    @Test public void canonicalArchivePreservesContentsAndExecutableModeWithoutPayloadOrAppPrefix() throws Exception {
        Path app = app(); Files.createDirectory(app.resolve("Resources")); Files.write(app.resolve("Resources/Test.txt"), "fixture".getBytes(java.nio.charset.StandardCharsets.UTF_8));
        Path output = temporary.getRoot().toPath().resolve("result.szip");
        WatchAppArchive.write(app, "Fixture", output);
        var entries = read(Files.readAllBytes(output));
        assertEquals(6, entries.size()); assertEquals(0100755, entries.get("Fixture").mode); assertEquals(0100644, entries.get("Info.plist").mode);
        assertEquals("fixture", new String(entries.get("Resources/Test.txt").data, StandardCharsets.UTF_8));
        var metadata = (Map<?, ?>) AppleBinaryPropertyList.decode(entries.get("META-INF/com.apple.ZipMetadata.plist").data);
        assertEquals(4L, metadata.get("RecordCount"));
        assertEquals(Files.size(app.resolve("Info.plist")) + Files.size(app.resolve("Fixture")) + 7, metadata.get("TotalUncompressedBytes"));
        Path second = output.resolveSibling("second.szip"); WatchAppArchive.write(app, "Fixture", second);
        assertArrayEquals(Files.readAllBytes(output), Files.readAllBytes(second));
    }

    @Test public void unsafeOrMissingStagingEntriesCannotCreateAnArchive() throws Exception {
        Path app = app(), output = temporary.getRoot().toPath().resolve("result.szip");
        Files.createSymbolicLink(app.resolve("link"), app.resolve("Info.plist"));
        assertThrows(IOException.class, () -> WatchAppArchive.write(app, "Fixture", output)); assertFalse(Files.exists(output));
        Files.delete(app.resolve("link")); Files.write(app.resolve("bad\\name"), "fixture".getBytes(java.nio.charset.StandardCharsets.UTF_8));
        assertThrows(IOException.class, () -> WatchAppArchive.write(app, "Fixture", output)); assertFalse(Files.exists(output));
        Files.delete(app.resolve("bad\\name")); Files.createDirectory(app.resolve("META-INF"));
        assertThrows(IOException.class, () -> WatchAppArchive.write(app, "Fixture", output));
        Files.delete(app.resolve("META-INF")); Files.delete(app.resolve("Fixture"));
        assertThrows(IOException.class, () -> WatchAppArchive.write(app, "Fixture", output));
        assertThrows(IOException.class, () -> WatchAppArchive.write(app, "../outside", output));
    }
    @Test public void developerArchiveWrapsSignedBytesInPayloadWithoutChangingResources() throws Exception {
        Path app=app(),output=temporary.getRoot().toPath().resolve("developer.szip");
        byte[] executable=Files.readAllBytes(app.resolve("Fixture")),info=Files.readAllBytes(app.resolve("Info.plist"));
        WatchAppArchive.writeDeveloper(app,"Fixture",output);var entries=read(Files.readAllBytes(output));
        assertFalse(entries.containsKey("Payload/"));assertFalse(entries.containsKey("Payload/Application.app/"));
        assertArrayEquals(executable,entries.get("Payload/Application.app/Fixture").data);
        assertArrayEquals(info,entries.get("Payload/Application.app/Info.plist").data);
        assertEquals(0100644,entries.get("Payload/Application.app/Fixture").mode);
        for(var entry:entries.values())assertEquals(0,entry.flags);
        assertEquals('<',entries.get("META-INF/com.apple.ZipMetadata.plist").data[0]);
        var metadata=AppleAuthenticationPlist.decode(entries.get("META-INF/com.apple.ZipMetadata.plist").data);
        assertEquals((long)entries.size(),metadata.get("RecordCount"));
    }
    @Test public void executableNamesWithSpacesPreserveNameBytesAndLayoutModes() throws Exception {
        Path app=app();String executable="Peepo Watch App";Files.move(app.resolve("Fixture"),app.resolve(executable));
        byte[] original=Files.readAllBytes(app.resolve(executable));
        Path nativeArchive=temporary.getRoot().toPath().resolve("native.szip"),developerArchive=temporary.getRoot().toPath().resolve("developer.szip");
        WatchAppArchive.write(app,executable,nativeArchive);WatchAppArchive.writeDeveloper(app,executable,developerArchive);
        for(var entry:List.of(read(Files.readAllBytes(nativeArchive)).get(executable),read(Files.readAllBytes(developerArchive)).get("Payload/Application.app/"+executable))) {
            assertNotNull(entry);assertArrayEquals(original,entry.data);
        }
        assertEquals(0100755,read(Files.readAllBytes(nativeArchive)).get(executable).mode);
        assertEquals(0100644,read(Files.readAllBytes(developerArchive)).get("Payload/Application.app/"+executable).mode);
    }

    @Test public void sizeBoundAndCreateNewPreventOversizeOrReplacement() throws Exception {
        Path app = app(), output = temporary.getRoot().toPath().resolve("result.szip");
        try (var file = new RandomAccessFile(app.resolve("TooLarge").toFile(), "rw")) { file.setLength(256L * 1024 * 1024 + 1); }
        assertThrows(IOException.class, () -> WatchAppArchive.write(app, "Fixture", output)); assertFalse(Files.exists(output));
        Files.delete(app.resolve("TooLarge"));
        Files.write(output, new byte[]{1, 2, 3});
        assertThrows(IOException.class, () -> WatchAppArchive.write(app, "Fixture", output)); assertArrayEquals(new byte[]{1, 2, 3}, Files.readAllBytes(output));
        assertThrows(IOException.class, () -> WatchAppArchive.write(app, "Fixture", app.resolve("output.szip")));
    }
}
