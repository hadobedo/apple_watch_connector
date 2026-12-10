package dev.applewatchandroid.bridge;

import java.io.IOException;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileVisitResult;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.SimpleFileVisitor;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.zip.CRC32;

/** Canonical AppConduit stream archive, reconstructed from the iOS17 native sender. */
final class WatchAppArchive {
    private static final long MAX_BYTES = 256L * 1024 * 1024;
    private static final int MAX_ENTRIES = 8192;
    private static final String METADATA = "META-INF/com.apple.ZipMetadata.plist";
    // UT timestamps and Unix uid/gid fields used by the developer sparse-IPA sender.
    private static final byte[] DEVELOPER_EXTRA={0x55,0x54,0x0d,0,7,(byte)0xf3,(byte)0xa2,(byte)0xec,0x60,(byte)0xf6,(byte)0xa2,(byte)0xec,0x60,
            (byte)0xf3,(byte)0xa2,(byte)0xec,0x60,0x75,0x78,0x0b,0,1,4,(byte)0xf5,1,0,0,4,0x14,0,0,0};
    private record Entry(Path path, String name, long size, boolean directory) { }

    private WatchAppArchive() { }

    /** Input must be a frozen, privately staged app after signature verification; this does not validate signing. */
    static void write(Path app, String executable, Path output) throws IOException {
        write(app,executable,output,false);
    }
    static void writeDeveloper(Path app,String executable,Path output) throws IOException {
        write(app,executable,output,true);
    }
    private static void write(Path app,String executable,Path output,boolean developer) throws IOException {
        Path root = app.toAbsolutePath().normalize(), destination = output.toAbsolutePath().normalize();
        if (destination.startsWith(root) || executable == null || !executable.matches("[A-Za-z0-9_. -]{1,255}")
                || executable.equals(".") || executable.equals("..") || Files.isSymbolicLink(root)
                || !Files.isDirectory(root, LinkOption.NOFOLLOW_LINKS)) throw new IOException("Invalid Watch app staging directory");
        var entries = new ArrayList<Entry>();
        long[] size = {0};
        Files.walkFileTree(root, new SimpleFileVisitor<>() {
            private void add(Path path, BasicFileAttributes attributes, boolean directory) throws IOException {
                if (path.equals(root)) return;
                String name = root.relativize(path).toString();
                if (name.equals("META-INF") || name.startsWith("META-INF/") || name.length() > 1024
                        || name.chars().anyMatch(c -> c < 32 || c == 127) || entries.size() >= MAX_ENTRIES
                        || name.contains("\\") || name.startsWith("/") || List.of(name.split("/")).contains(".."))
                    throw new IOException("Invalid Watch app archive entry");
                if (!directory && !attributes.isRegularFile()) throw new IOException("Watch app contains a non-regular file");
                size[0] += directory ? 0 : attributes.size();
                if (size[0] > MAX_BYTES) throw new IOException("Watch app archive exceeded limit");
                entries.add(new Entry(path, name + (directory ? "/" : ""), directory ? 0 : attributes.size(), directory));
            }
            @Override public FileVisitResult preVisitDirectory(Path path, BasicFileAttributes attributes) throws IOException {
                add(path, attributes, true); return FileVisitResult.CONTINUE;
            }
            @Override public FileVisitResult visitFile(Path path, BasicFileAttributes attributes) throws IOException {
                add(path, attributes, false); return FileVisitResult.CONTINUE;
            }
        });
        if (entries.stream().noneMatch(e -> e.name.equals(executable) && !e.directory)
                || entries.stream().noneMatch(e -> e.name.equals("Info.plist") && !e.directory))
            throw new IOException("Watch app executable or metadata missing");
        entries.sort(Comparator.comparing(Entry::name));
        if(developer)entries.removeIf(Entry::directory);
        var metadataFields=Map.of("Version", 2L, "RecordCount", (long) entries.size()+(developer?2:0),
                "TotalUncompressedBytes", size[0], "StandardDirectoryPerms", 040755L,
                "StandardFilePerms", (long) (short) 0100644);
        byte[] metadata=developer?AppleAuthenticationPlist.encode(metadataFields):AppleBinaryPropertyList.encode(metadataFields);
        // CREATE_NEW never truncates an existing package. Failed partial output is never installable/reused.
        boolean created = false, completed = false;
        try {
            try (OutputStream out = Files.newOutputStream(destination, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE)) {
                created = true;
                header(out, "META-INF/", 0, 0, false, false,developer);
                var crc = new CRC32(); crc.update(metadata);
                header(out, METADATA, metadata.length, crc.getValue(), false, false,developer);
                out.write(metadata);
                byte[] buffer = new byte[32768];
                for (var entry : entries) {
                    long expectedCrc=0;
                    if(developer) {
                        crc.reset();try(var input=Files.newInputStream(entry.path,LinkOption.NOFOLLOW_LINKS)) {
                            for(int n;(n=input.read(buffer))!=-1;)crc.update(buffer,0,n);
                        }
                        expectedCrc=crc.getValue();
                    }
                    header(out, (developer?"Payload/Application.app/":"")+entry.name, entry.size, expectedCrc, !developer && !entry.directory, entry.name.equals(executable),developer);
                    if (entry.directory) continue;
                    crc.reset(); long count = 0;
                    try (var input = Files.newInputStream(entry.path, LinkOption.NOFOLLOW_LINKS)) {
                        for (int n; (n = input.read(buffer)) != -1;) {
                            count += n;
                            if (count > entry.size) throw new IOException("Watch app changed while archiving");
                            crc.update(buffer, 0, n); out.write(buffer, 0, n);
                        }
                    }
                    if (count != entry.size) throw new IOException("Watch app changed while archiving");
                    if(developer) {
                        if(crc.getValue()!=expectedCrc)throw new IOException("Watch app changed while archiving");
                    }else {
                        number(out, 0x08074b50, 4); number(out, crc.getValue(), 4); number(out, count, 4); number(out, count, 4);
                    }
                }
                // No central directory: native SZExtractor uses this four-byte signature as stream completion.
                number(out, 0x02014b50, 4);
            }
            completed = true;
        } finally {
            if (created && !completed) Files.deleteIfExists(destination);
        }
    }

    private static void header(OutputStream out, String name, long size, long crc,
                               boolean descriptor, boolean executable,boolean developer) throws IOException {
        byte[] bytes = name.getBytes(StandardCharsets.UTF_8);
        number(out, 0x04034b50, 4); number(out, 20, 2);
        number(out, developer?0:(descriptor ? 8 : 0) | (name.equals(METADATA) ? 0 : 0x800), 2);
        number(out, 0, 2); number(out, 0, 2); number(out, 33, 2); // Stored, 1980-01-01, deterministic.
        number(out, crc, 4); number(out, size, 4); number(out, size, 4);
        number(out, bytes.length, 2); number(out, developer?DEVELOPER_EXTRA.length:executable ? 6 : 0, 2); out.write(bytes);
        if(developer)out.write(DEVELOPER_EXTRA);
        else if (executable) {
            number(out, 0x5a53, 2); number(out, 2, 2); number(out, 0100755, 2);
        }
    }

    private static void number(OutputStream out, long value, int bytes) throws IOException {
        for (int i = 0; i < bytes; i++) out.write((int) (value >>> (8 * i)) & 255);
    }
}
