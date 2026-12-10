package dev.applewatchandroid.bridge;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.file.*;
import java.util.*;
import java.util.zip.ZipFile;

/** Extracts a validated manifest into a new private copy. The original IPA is never modified. */
final class WatchAppStaging {
    static Path extract(Path ipa, WatchAppPackageInspector.Snapshot manifest, Path parent) throws IOException {
        Path app = parent.resolve("Application.app");
        Files.createDirectory(app);
        try (var zip = new ZipFile(ipa.toFile())) {
            for (var file : manifest.files()) {
                String relative = file.relativePath();
                if (relative.equals("embedded.mobileprovision") || relative.startsWith("_CodeSignature/")) continue;
                if (relative.contains(".app/") || relative.contains(".appex/")) throw new IOException("Nested Watch apps are not supported yet");
                Path target = app.resolve(relative).normalize();
                if (!target.startsWith(app)) throw new IOException("Invalid app path");
                Files.createDirectories(target.getParent());
                try (var input = zip.getInputStream(zip.getEntry(file.archivePath()));
                     var output = Files.newOutputStream(target, StandardOpenOption.CREATE_NEW)) {
                    byte[] buffer = new byte[65536];long total = 0;
                    for (int count; (count = input.read(buffer)) != -1;) {
                        total += count;
                        if (total > file.bytes()) throw new IOException("App changed after inspection");
                        output.write(buffer, 0, count);
                    }
                    if (total != file.bytes()) throw new IOException("App changed after inspection");
                }
            }
        }
        return app;
    }

    static String prepare(Path app, String bundleIdentifier) throws IOException {
        Path infoPath = app.resolve("Info.plist");
        var info = AppleAuthenticationPlist.decode(Files.readAllBytes(infoPath));
        if (!(info.get("CFBundleExecutable") instanceof String executable) || executable.contains("/") || executable.contains("\\"))
            throw new IOException("Invalid executable name");
        info.put("CFBundleIdentifier", bundleIdentifier);
        Files.write(infoPath, AppleBinaryPropertyList.encode(info));
        Path executablePath = app.resolve(executable);
        byte[] fat = Files.readAllBytes(executablePath), thin = thin(fat);
        try { Files.write(executablePath, thin); }
        finally { Arrays.fill(fat, (byte) 0);Arrays.fill(thin, (byte) 0); }
        return executable;
    }

    static byte[] thin(byte[] binary) throws IOException {
        if (binary.length < 28) throw invalid();
        var data = ByteBuffer.wrap(binary).order(ByteOrder.BIG_ENDIAN);
        int magic = data.getInt(0);
        if (magic == 0xcefaedfe) {
            if (data.order(ByteOrder.LITTLE_ENDIAN).getInt(4) != 0x0200000c) throw invalid();
            return binary.clone();
        }
        if (magic != 0xcafebabe && magic != 0xcafebabf) throw invalid();
        int count = data.getInt(4), stride = magic == 0xcafebabe ? 20 : 32;
        if (count < 1 || count > 16 || 8L + count * stride > binary.length) throw invalid();
        var ranges = new ArrayList<long[]>();int start = -1, length = -1;
        for (int i = 0; i < count; i++) {
            int p = 8 + i * stride;
            long offset = stride == 20 ? Integer.toUnsignedLong(data.getInt(p + 8)) : data.getLong(p + 8);
            long size = stride == 20 ? Integer.toUnsignedLong(data.getInt(p + 12)) : data.getLong(p + 16);
            int align = data.getInt(p + (stride == 20 ? 16 : 24));
            if (offset < 8L + count * stride || size < 28 || offset > binary.length - size || align < 0 || align > 31
                    || offset % (1L << align) != 0) throw invalid();
            for (long[] range : ranges) if (offset < range[1] && range[0] < offset + size) throw invalid();
            ranges.add(new long[]{offset, offset + size});
            if (data.getInt(p) == 0x0200000c) {
                if (start != -1) throw invalid();start = (int)offset;length = (int)size;
            }
        }
        if (start == -1) throw invalid();
        byte[] result = Arrays.copyOfRange(binary, start, start + length);
        var selected = ByteBuffer.wrap(result).order(ByteOrder.LITTLE_ENDIAN);
        if (selected.getInt(0) != 0xfeedface || selected.getInt(4) != 0x0200000c) throw invalid();
        return result;
    }
    private static IOException invalid() { return new IOException("Invalid Watch executable slices"); }
}
