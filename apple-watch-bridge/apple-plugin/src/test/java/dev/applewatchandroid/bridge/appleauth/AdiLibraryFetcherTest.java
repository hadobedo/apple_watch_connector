package dev.applewatchandroid.bridge.appleauth;

import static org.junit.Assert.*;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.MessageDigest;
import java.util.*;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.zip.CRC32;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;
import org.junit.*;
import org.junit.rules.TemporaryFolder;

public final class AdiLibraryFetcherTest {
    @Rule public TemporaryFolder temporary = new TemporaryFolder();
    private static final List<String> NAMES = List.of("libDeflated.so", "libStored.so");
    private final Map<String, byte[]> libraries = new HashMap<>();
    private final AtomicInteger requests = new AtomicInteger();
    private ServerSocket server;
    private String url;

    @Before public void serveApk() throws Exception {
        libraries.put("libDeflated.so", elf(200_000, 7));
        libraries.put("libStored.so", elf(5_000, 11));
        var zipped = new ByteArrayOutputStream();
        try (var zip = new ZipOutputStream(zipped)) {
            zip.putNextEntry(new ZipEntry("lib/arm64-v8a/libDeflated.so"));
            zip.write(libraries.get("libDeflated.so"));
            zip.closeEntry();
            byte[] stored = libraries.get("libStored.so");
            var entry = new ZipEntry("lib/arm64-v8a/libStored.so");
            var crc = new CRC32();
            crc.update(stored);
            entry.setMethod(ZipEntry.STORED);
            entry.setSize(stored.length);
            entry.setCompressedSize(stored.length);
            entry.setCrc(crc.getValue());
            zip.putNextEntry(entry);
            zip.write(stored);
            zip.closeEntry();
        }
        byte[] apk = zipped.toByteArray();
        server = new ServerSocket(0, 8, InetAddress.getLoopbackAddress());
        Thread serving = new Thread(() -> {
            while (!server.isClosed()) {
                try (Socket client = server.accept()) { respond(client, apk); }
                catch (IOException closed) { }
            }
        }, "test-apk-server");
        serving.setDaemon(true);
        serving.start();
        url = "http://127.0.0.1:" + server.getLocalPort() + "/apk";
    }

    /** Just enough HTTP/1.1 for HEAD and single byte ranges; one request per connection. */
    private void respond(Socket client, byte[] apk) throws IOException {
        requests.incrementAndGet();
        var input = client.getInputStream();
        var head = new StringBuilder();
        while (!head.toString().endsWith("\r\n\r\n")) {
            int next = input.read();
            if (next == -1) return;
            head.append((char) next);
        }
        String request = head.toString();
        var output = client.getOutputStream();
        if (request.startsWith("HEAD ")) {
            output.write(("HTTP/1.1 200 OK\r\nContent-Length: " + apk.length + "\r\nConnection: close\r\n\r\n")
                    .getBytes(StandardCharsets.US_ASCII));
            output.flush();
            return;
        }
        Matcher matcher = Pattern.compile("(?im)^Range: bytes=(\\d+)-(\\d+)").matcher(request);
        if (!matcher.find()) {
            output.write("HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
            output.flush();
            return;
        }
        int start = Integer.parseInt(matcher.group(1));
        int end = Math.min(Integer.parseInt(matcher.group(2)), apk.length - 1);
        output.write(("HTTP/1.1 206 Partial Content\r\nContent-Length: " + (end - start + 1) + "\r\nConnection: close\r\n\r\n")
                .getBytes(StandardCharsets.US_ASCII));
        output.write(apk, start, end - start + 1);
        output.flush();
    }

    @After public void stop() throws IOException { server.close(); }

    @Test public void downloadsVerifyBeforeTakingTheirFinalNames() throws Exception {
        File libs = temporary.newFolder();
        Files.write(new File(libs, "libStored.so.123.download").toPath(), new byte[]{1});
        AdiLibraryFetcher.fetchInto(libs, "arm64-v8a", NAMES, pinned(), url);
        for (String name : NAMES)
            assertArrayEquals(libraries.get(name), Files.readAllBytes(new File(libs, name).toPath()));
        assertEquals(Set.of("libDeflated.so", "libStored.so"), Set.of(libs.list()));

        int before = requests.get();
        assertEquals(0, AdiLibraryFetcher.fetchInto(libs, "arm64-v8a", NAMES, pinned(), url));
        assertEquals("verified cache needs no network", before, requests.get());
    }

    @Test public void truncatedCachedLibraryIsDeletedAndFetchedAgain() throws Exception {
        File libs = temporary.newFolder();
        byte[] full = libraries.get("libDeflated.so");
        Files.write(new File(libs, "libDeflated.so").toPath(), Arrays.copyOf(full, 4096));
        Files.write(new File(libs, "libStored.so").toPath(), libraries.get("libStored.so"));
        assertTrue(AdiLibraryFetcher.fetchInto(libs, "arm64-v8a", NAMES, pinned(), url) > 0);
        assertArrayEquals(full, Files.readAllBytes(new File(libs, "libDeflated.so").toPath()));
    }

    @Test public void unverifiedDownloadLeavesNothingUnderTheFinalName() throws Exception {
        File libs = temporary.newFolder();
        Map<String, String> digests = digests();
        digests.put("libStored.so", "00".repeat(32));
        try {
            AdiLibraryFetcher.fetchInto(libs, "arm64-v8a", NAMES, verifier(digests), url);
            fail("expected verification failure");
        } catch (IOException expected) { }
        assertFalse(new File(libs, "libStored.so").exists());
        for (String name : libs.list()) assertFalse(name, name.endsWith(".download"));
    }

    private AdiLibraryFetcher.Verifier pinned() throws Exception { return verifier(digests()); }

    private Map<String, String> digests() throws Exception {
        var result = new HashMap<String, String>();
        for (var entry : libraries.entrySet()) result.put(entry.getKey(), sha256(entry.getValue()));
        return result;
    }

    private static AdiLibraryFetcher.Verifier verifier(Map<String, String> digests) {
        return (file, name, abi) -> {
            try {
                return "arm64-v8a".equals(abi) && sha256(Files.readAllBytes(file.toPath())).equals(digests.get(name))
                        ? null : "mismatch";
            } catch (Exception unreadable) { return "unreadable"; }
        };
    }

    private static String sha256(byte[] bytes) throws Exception {
        var hex = new StringBuilder();
        for (byte b : MessageDigest.getInstance("SHA-256").digest(bytes)) hex.append(String.format(Locale.ROOT, "%02x", b & 255));
        return hex.toString();
    }

    private static byte[] elf(int length, int seed) {
        byte[] bytes = new byte[length];
        new Random(seed).nextBytes(bytes);
        bytes[0] = 0x7f; bytes[1] = 'E'; bytes[2] = 'L'; bytes[3] = 'F';
        return bytes;
    }
}
