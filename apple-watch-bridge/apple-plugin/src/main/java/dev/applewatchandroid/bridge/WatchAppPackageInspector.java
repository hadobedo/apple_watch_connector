package dev.applewatchandroid.bridge;

import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import java.util.zip.CRC32;

/** Offline IPA structure checks. Signing files are observed, never authenticated here. */
final class WatchAppPackageInspector {
    private static final int ARM64_32 = 0x0200000c;
    private static final int MAX_ENTRIES = 10_000;
    private static final int MAX_INFO_BYTES = 512 * 1024;
    private static final long MAX_ARCHIVE_BYTES = 512L * 1024 * 1024;
    private static final long MAX_APP_BYTES = 256L * 1024 * 1024;

    record Entry(String archivePath, String relativePath, long bytes) { }
    record Snapshot(String bundlePath, String bundleIdentifier, String name, String version,
                    String minimumWatchOs, String companionBundleIdentifier, boolean independent,
                    long expandedBytes, List<Entry> files) {
        Snapshot { files = List.copyOf(files); }
        boolean cryptographicSignatureVerified() { return false; }
    }

    static Snapshot inspect(Path archive, String targetWatchOs) throws IOException {
        return inspect(archive, targetWatchOs, true);
    }

    static Snapshot inspectForSigning(Path archive, String targetWatchOs) throws IOException {
        return inspect(archive, targetWatchOs, false);
    }

    private static Snapshot inspect(Path archive, String targetWatchOs, boolean requireSignature) throws IOException {
        int target = version(targetWatchOs);
        if (!Files.isRegularFile(archive) || Files.size(archive) > MAX_ARCHIVE_BYTES)
            throw invalid("Archive is missing or exceeds the size limit");
        try (var zip = new ZipFile(archive.toFile())) {
            var entries = new HashMap<String, ZipEntry>();
            var allNames = new HashSet<String>();
            var infos = new ArrayList<String>();
            var iterator = zip.entries();
            while (iterator.hasMoreElements()) {
                ZipEntry entry = iterator.nextElement();
                String path = entry.getName();
                String canonical = entry.isDirectory() ? path.substring(0, path.length() - 1) : path;
                if (allNames.size() >= MAX_ENTRIES || !safe(canonical) || !allNames.add(canonical))
                    throw invalid("Archive contains an unsafe or duplicate path");
                if (!entry.isDirectory()) {
                    if (entry.getSize() < 0) throw invalid("Archive file size is unknown");
                    entries.put(path, entry);
                    if (path.matches("Payload/[^/]+\\.app/(?:Watch/[^/]+\\.app/)?Info\\.plist")) infos.add(path);
                }
            }
            for (String path : allNames) {
                int slash = path.indexOf('/');
                while (slash >= 0) {
                    if (entries.containsKey(path.substring(0, slash))) throw invalid("Archive has a file/directory collision");
                    slash = path.indexOf('/', slash + 1);
                }
            }
            var candidates = new ArrayList<String>();
            for (String info : infos) {
                Map<String, Object> values = plist(read(zip, entries.get(info), MAX_INFO_BYTES));
                if (values.get("CFBundleSupportedPlatforms") instanceof List<?> platforms && platforms.contains("WatchOS"))
                    candidates.add(info);
            }
            if (candidates.size() != 1) throw invalid("Archive must contain exactly one watchOS app");
            String infoPath = candidates.get(0), root = infoPath.substring(0, infoPath.length() - "Info.plist".length());
            Map<String, Object> info = plist(read(zip, entries.get(infoPath), MAX_INFO_BYTES));
            String bundle = text(info, "CFBundleIdentifier", 255), executable = text(info, "CFBundleExecutable", 255);
            if (!bundle.matches("[A-Za-z0-9][A-Za-z0-9.-]+") || executable.contains("/") || executable.contains("\\")
                    || executable.equals(".") || executable.equals("..")) throw invalid("Invalid Watch app identity");
            String minimum = text(info, "MinimumOSVersion", 32);
            int minimumVersion = version(minimum);
            if (minimumVersion > target) throw invalid("Watch app requires a newer watchOS version");
            if (!(info.get("UIDeviceFamily") instanceof List<?> family) || !family.contains(4L))
                throw invalid("App does not declare the Watch device family");
            if (!Boolean.TRUE.equals(info.get("WKApplication")) && !Boolean.TRUE.equals(info.get("WKWatchKitApp")))
                throw invalid("App does not declare a Watch application");
            String companion = info.containsKey("WKCompanionAppBundleIdentifier")
                    ? text(info, "WKCompanionAppBundleIdentifier", 255) : "";
            boolean independent = companion.isEmpty() || Boolean.TRUE.equals(info.get("WKRunsIndependentlyOfCompanionApp"));
            boolean embedded = root.contains("/Watch/");
            if (embedded) {
                String hostRoot = root.substring(0, root.indexOf("/Watch/") + 1);
                Map<String, Object> host = plist(read(zip, entries.get(hostRoot + "Info.plist"), MAX_INFO_BYTES));
                if (!text(host, "CFBundleIdentifier", 255).equals(companion))
                    throw invalid("Watch companion relationship does not match its iPhone host");
            }
            ZipEntry binary = entries.get(root + executable);
            if (binary == null) throw invalid("Watch executable is missing");
            int binaryMinimum = inspectExecutable(zip, binary, requireSignature);
            if (binaryMinimum > target) throw invalid("Watch executable requires a newer watchOS version");
            if (binaryMinimum > minimumVersion) minimum = versionText(binaryMinimum);
            for (String required : requireSignature ? List.of("embedded.mobileprovision", "_CodeSignature/CodeResources") : List.<String>of()) {
                ZipEntry signing = entries.get(root + required);
                if (signing == null || signing.getSize() == 0) throw invalid("Watch app is missing signing files");
            }
            long expanded = 0;
            var files = new ArrayList<Entry>();
            byte[] buffer = new byte[65536];
            for (String path : entries.keySet().stream().filter(path -> path.startsWith(root)).sorted()
                    .collect(java.util.stream.Collectors.toUnmodifiableList())) { // Stream.toList() is API 34
                ZipEntry file = entries.get(path);
                if (file.getSize() > MAX_APP_BYTES - expanded) throw invalid("Watch app exceeds expanded size limit");
                long actual = 0;
                var crc = new CRC32();
                try (InputStream input = zip.getInputStream(file)) {
                    int count;
                    while ((count = input.read(buffer)) != -1) {
                        actual += count;
                        if (actual > MAX_APP_BYTES - expanded) throw invalid("Watch app exceeds expanded size limit");
                        crc.update(buffer, 0, count);
                    }
                }
                if (actual != file.getSize()) throw invalid("Watch app file size does not match archive metadata");
                if (crc.getValue() != file.getCrc()) throw invalid("Watch app file checksum does not match archive metadata");
                expanded += actual;
                files.add(new Entry(path, path.substring(root.length()), actual));
            }
            String name = info.get("CFBundleDisplayName") instanceof String display && !display.isBlank()
                    ? text(info, "CFBundleDisplayName", 255) : text(info, "CFBundleName", 255);
            return new Snapshot(root, bundle, name, text(info, "CFBundleVersion", 64), minimum, companion,
                    independent, expanded, files);
        } catch (IllegalArgumentException malformed) {
            throw invalid("Watch app contains invalid property-list metadata");
        }
    }

    private static int inspectExecutable(ZipFile zip, ZipEntry binary, boolean requireSignature) throws IOException {
        long offset = 0, size = binary.getSize();
        byte[] header = range(zip, binary, 0, 32);
        var data = ByteBuffer.wrap(header).order(ByteOrder.BIG_ENDIAN);
        int magic = data.getInt();
        if (magic == 0xcafebabe || magic == 0xcafebabf) {
            int count = data.getInt(), stride = magic == 0xcafebabe ? 20 : 32;
            if (count < 1 || count > 16) throw invalid("Invalid universal executable");
            data = ByteBuffer.wrap(range(zip, binary, 8, count * stride)).order(ByteOrder.BIG_ENDIAN);
            boolean found = false;
            for (int i = 0; i < count; i++) {
                int type = data.getInt(i * stride);
                if (type != ARM64_32) continue;
                if (found) throw invalid("Watch executable has duplicate CPU slices");
                found = true;
                offset = stride == 20 ? Integer.toUnsignedLong(data.getInt(i * stride + 8)) : data.getLong(i * stride + 8);
                size = stride == 20 ? Integer.toUnsignedLong(data.getInt(i * stride + 12)) : data.getLong(i * stride + 16);
            }
            if (!found || offset < 8L + count * stride || size < 28 || offset > binary.getSize() - size)
                throw invalid("Watch executable has no valid arm64_32 slice");
            header = range(zip, binary, offset, 28);
        }
        data = ByteBuffer.wrap(header).order(ByteOrder.LITTLE_ENDIAN);
        if (data.getInt(0) != 0xfeedface || data.getInt(4) != ARM64_32 || data.getInt(12) != 2)
            throw invalid("Watch executable must be an arm64_32 device application");
        int count = data.getInt(16), commandBytes = data.getInt(20);
        if (count < 1 || count > 512 || commandBytes < 8 || commandBytes > 65536 || commandBytes > size - 28)
            throw invalid("Invalid Watch executable load commands");
        data = ByteBuffer.wrap(range(zip, binary, offset + 28, commandBytes)).order(ByteOrder.LITTLE_ENDIAN);
        int position = 0, minimum = -1;
        boolean signature = false;
        for (int i = 0; i < count; i++) {
            if (position > commandBytes - 8) throw invalid("Truncated Watch executable load command");
            int command = data.getInt(position), bytes = data.getInt(position + 4);
            if (bytes < 8 || bytes % 4 != 0 || bytes > commandBytes - position)
                throw invalid("Invalid Watch executable command size");
            if (command == 0x32) {
                if (bytes < 24 || data.getInt(position + 8) != 4) throw invalid("Executable is not for watchOS devices");
                int tools = data.getInt(position + 20);
                if (tools < 0 || tools > (bytes - 24) / 8) throw invalid("Invalid executable build-tool list");
                minimum = Math.max(minimum, data.getInt(position + 12));
            } else if (command == 0x30) {
                if (bytes < 16) throw invalid("Truncated watchOS minimum version");
                minimum = Math.max(minimum, data.getInt(position + 8));
            } else if (command == 0x24 || command == 0x25 || command == 0x2f) {
                throw invalid("Executable declares another Apple platform");
            } else if (command == 0x1d) {
                if (bytes != 16) throw invalid("Invalid code-signature command");
                long start = Integer.toUnsignedLong(data.getInt(position + 8));
                long length = Integer.toUnsignedLong(data.getInt(position + 12));
                if (signature || start < 28L + commandBytes || length == 0 || start > size - length)
                    throw invalid("Invalid code-signature range");
                signature = true;
            } else if (command == 0x21 || command == 0x2c) {
                if (bytes < 20 || data.getInt(position + 16) != 0) throw invalid("Encrypted App Store executables are unsupported");
            }
            position += bytes;
        }
        if (position != commandBytes || minimum < 0 || (requireSignature && !signature)) throw invalid("Watch executable metadata or signature is missing");
        return minimum;
    }

    private static byte[] range(ZipFile zip, ZipEntry entry, long offset, int count) throws IOException {
        if (offset < 0 || count < 0 || offset > entry.getSize() - count) throw invalid("Truncated Watch executable");
        try (InputStream input = zip.getInputStream(entry)) {
            skipFully(input, offset);
            byte[] bytes = input.readNBytes(count);
            if (bytes.length != count) throw invalid("Truncated Watch executable");
            return bytes;
        }
    }
    /** InputStream.skipNBytes() is API 34; skip() may return short counts, so fall back to reading. */
    private static void skipFully(InputStream input, long count) throws IOException {
        while (count > 0) {
            long skipped = input.skip(count);
            if (skipped <= 0) {
                if (input.read() < 0) throw invalid("Truncated Watch executable");
                skipped = 1;
            }
            count -= skipped;
        }
    }

    private static byte[] read(ZipFile zip, ZipEntry entry, int limit) throws IOException {
        if (entry == null || entry.getSize() < 1 || entry.getSize() > limit) throw invalid("Missing or oversized app property list");
        try (InputStream input = zip.getInputStream(entry)) {
            byte[] bytes = input.readNBytes(limit + 1);
            if (bytes.length > limit || bytes.length != entry.getSize()) throw invalid("App property list exceeds its size limit");
            return bytes;
        }
    }
    private static Map<String, Object> plist(byte[] bytes) { return AppleAuthenticationPlist.decode(bytes); }
    private static String text(Map<String, Object> info, String key, int max) throws IOException {
        if (!(info.get(key) instanceof String value) || value.isBlank() || value.length() > max
                || value.chars().anyMatch(c -> c < 32 || c == 127)) throw invalid("Missing or invalid Watch app metadata");
        return value;
    }
    private static boolean safe(String path) {
        if (path.isEmpty() || path.indexOf('\\') >= 0 || path.indexOf(':') >= 0 || path.chars().anyMatch(c -> c < 32 || c == 127)) return false;
        for (String part : path.split("/", -1)) if (part.isEmpty() || part.equals(".") || part.equals("..")) return false;
        return true;
    }
    private static int version(String value) throws IOException {
        if (value == null || !value.matches("[0-9]{1,3}(\\.[0-9]{1,3}){0,2}")) throw invalid("Invalid watchOS version");
        String[] parts = value.split("\\.");
        int result = Integer.parseInt(parts[0]) << 16;
        for (int i = 1; i < parts.length; i++) {
            int part = Integer.parseInt(parts[i]);
            if (part > 255) throw invalid("Invalid watchOS version");
            result |= part << (i == 1 ? 8 : 0);
        }
        return result;
    }
    private static String versionText(int value) { return (value >>> 16) + "." + ((value >>> 8) & 255) + "." + (value & 255); }
    private static IOException invalid(String message) { return new IOException(message); }
}
