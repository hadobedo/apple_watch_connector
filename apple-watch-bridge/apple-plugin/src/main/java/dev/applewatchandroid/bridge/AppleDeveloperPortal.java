package dev.applewatchandroid.bridge;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.TimeUnit;
import java.util.function.LongSupplier;
import okhttp3.ConnectionPool;
import okhttp3.MediaType;
import okhttp3.OkHttpClient;
import okhttp3.Protocol;
import okhttp3.Request;
import okhttp3.RequestBody;

/** Fixed developer-service operations for signing a Watch app. Revocation is used only after a separate owner confirmation. No App ID deletion API. */
final class AppleDeveloperPortal implements AutoCloseable {
    private static final int MAX_RESPONSE = 2 * 1024 * 1024;
    private static final String BASE = "https://developerservices2.apple.com/services/QH65B2/";
    // Watch uses the ios/ service path and DTDK_Platform=watchos, as in isideload f7b9f3d.
    enum Operation {
        TEAMS("listTeams", false, List.of()),
        DEVICES("listDevices", true, List.of("teamId")),
        ADD_DEVICE("addDevice", true, List.of("teamId", "name", "deviceNumber")),
        CERTIFICATES("listAllDevelopmentCerts", false, List.of("teamId")),
        REVOKE_CERTIFICATE("revokeDevelopmentCert", false, List.of("teamId", "serialNumber")),
        SUBMIT_CSR("submitDevelopmentCSR", false, List.of("teamId", "csrContent", "machineName", "machineId")),
        APP_IDS("listAppIds", true, List.of("teamId")),
        ADD_APP_ID("addAppId", true, List.of("teamId", "identifier", "name")),
        PROFILE("downloadTeamProvisioningProfile", true, List.of("teamId", "appIdId"));

        final String name;
        final boolean watchPlatform;
        final List<String> fields;
        Operation(String name, boolean watchPlatform, List<String> fields) {
            this.name = name; this.watchPlatform = watchPlatform; this.fields = fields;
        }
        String url() { return BASE + (this == TEAMS ? "" : "ios/") + name + ".action?clientId=XABBG36SBA"; }
    }

    static final class Failure extends IOException {
        final int httpStatus;
        final Long appleCode;
        final Operation operation;
        Failure(int httpStatus, Long appleCode) { this(httpStatus,appleCode,null); }
        Failure(int httpStatus, Long appleCode, Operation operation) {
            super("Apple developer request rejected");
            this.httpStatus = httpStatus; this.appleCode = appleCode;this.operation=operation;
        }
    }

    private final String accountIdentifier;
    private final long expirySeconds;
    private final AppleAuthenticationClient.Anisette anisette;
    private final OkHttpClient http;
    private final LongSupplier clock;
    private char[] token;

    AppleDeveloperPortal(String accountIdentifier, char[] token, long expirySeconds,
                         AppleAuthenticationClient.Anisette anisette) {
        this(accountIdentifier, token, expirySeconds, anisette, new OkHttpClient.Builder()
                .connectTimeout(10, TimeUnit.SECONDS).readTimeout(20, TimeUnit.SECONDS).callTimeout(30, TimeUnit.SECONDS)
                .followRedirects(false).followSslRedirects(false).retryOnConnectionFailure(false)
                .protocols(List.of(Protocol.HTTP_1_1)).connectionPool(new ConnectionPool(0, 1, TimeUnit.SECONDS)).build(),
                () -> System.currentTimeMillis() / 1000);
    }

    AppleDeveloperPortal(String accountIdentifier, char[] token, long expirySeconds,
                         AppleAuthenticationClient.Anisette anisette, OkHttpClient http, LongSupplier clock) {
        text(accountIdentifier, 1024);
        if (token == null || token.length == 0 || token.length > 32768)
            throw new IllegalArgumentException("Invalid developer token");
        for (char c : token) if (c < 32 || c > 126) throw new IllegalArgumentException("Invalid developer token");
        this.accountIdentifier = accountIdentifier; this.token = token.clone(); this.expirySeconds = expirySeconds;
        this.anisette = anisette; this.http = http; this.clock = clock;
        // Credentials may never follow a redirect or be automatically replayed after a transport failure.
        if (http.followRedirects() || http.followSslRedirects() || http.retryOnConnectionFailure()) {
            close(); throw new IllegalArgumentException("Unsafe developer HTTP policy");
        }
    }

    /** Call only from the private account worker after the owner's signing action. Never expose this map through IPC. */
    Map<String, Object> request(Operation operation, Map<String, String> arguments) throws IOException {
        if (token == null) throw new IllegalStateException("Developer session is closed");
        if (clock.getAsLong() >= expirySeconds) throw new IOException("Developer authorization expired");
        if (!arguments.keySet().equals(new java.util.HashSet<>(operation.fields)))
            throw new IllegalArgumentException("Invalid developer operation fields");
        var body = new LinkedHashMap<String, Object>();
        body.put("clientId", "XABBG36SBA"); body.put("protocolVersion", "QH65B2");
        body.put("requestId", UUID.randomUUID().toString().toUpperCase(java.util.Locale.ROOT));
        body.put("userLocale", List.of("en_US"));
        for (var field : operation.fields) {
            String value = arguments.get(field);
            if (field.equals("csrContent")) {
                if (value == null || value.isBlank() || value.length() > 16384
                        || value.chars().anyMatch(c -> (c < 32 && c != '\r' && c != '\n') || c > 126))
                    throw new IllegalArgumentException("Invalid developer CSR");
            } else text(value, 1024);
            body.put(field, value);
        }
        if (operation.watchPlatform) body.put("DTDK_Platform", "watchos");
        byte[] encoded = AppleAuthenticationPlist.encode(body), received = null;
        try {
            var request = new Request.Builder().url(operation.url());
            // Forward device proof only. Host, cookies, account and service headers are set here.
            Map<String,String> proof=anisette.headers();
            for (var entry : proof.entrySet()) {
                if (proofHeader(entry.getKey())) request.header(entry.getKey(), entry.getValue());
            }
            String clientInfo=AppleDeveloperTokens.CLIENT_INFO;
            if(proof.entrySet().stream().anyMatch(e->e.getKey().equalsIgnoreCase("X-MMe-Client-Info")
                    && e.getValue().contains("<macOS;")))clientInfo=AppleDeveloperTokens.macClientInfo(proof);
            request.header("X-MMe-Client-Info", clientInfo)
                    .header("X-Apple-I-Identity-Id", accountIdentifier).header("X-Apple-GS-Token", new String(token))
                    .header("User-Agent", anisette.userAgent())
                    .header("X-Xcode-Version", "27.0 (27A5218g)")
                    .header("X-Apple-App-Info", AppleDeveloperTokens.SERVICE).header("Accept", "text/x-xml-plist")
                    .header("Connection", "close")
                    .post(RequestBody.create(encoded, MediaType.get("text/x-xml-plist")));
            try (var response = http.newCall(request.build()).execute()) {
                if (response.code() < 200 || response.code() >= 300) throw new Failure(response.code(), null, operation);
                if (response.body() == null || response.body().contentLength() > MAX_RESPONSE)
                    throw new IOException("Invalid developer response size");
                try (InputStream input = response.body().byteStream(); var output = new ByteArrayOutputStream()) {
                    byte[] buffer = new byte[8192];
                    try {
                        for (int count; (count = input.read(buffer)) != -1;) {
                            if (output.size() + count > MAX_RESPONSE) throw new IOException("Developer response exceeded limit");
                            output.write(buffer, 0, count);
                        }
                        received = output.toByteArray();
                    } finally { Arrays.fill(buffer, (byte) 0); }
                }
                Map<String, Object> reply;
                try { reply = AppleAuthenticationPlist.decodeBounded(received, MAX_RESPONSE); }
                catch (IllegalArgumentException malformed) { throw new IOException("Invalid developer response plist"); }
                if (!(reply.get("resultCode") instanceof Long code)) {
                    IdsMessageProtectionIdentity.wipeValues(reply);
                    throw new IOException("Developer response omitted its result");
                }
                if (code != 0) {
                    IdsMessageProtectionIdentity.wipeValues(reply);
                    throw new Failure(response.code(), code, operation);
                }
                return reply;
            }
        } finally {
            Arrays.fill(encoded, (byte) 0);
            if (received != null) Arrays.fill(received, (byte) 0);
        }
    }

    private static boolean proofHeader(String name) {
        return List.of("x-apple-i-md", "x-apple-i-md-m", "x-apple-i-md-rinfo", "x-apple-i-md-lu",
                "x-mme-device-id", "x-apple-i-client-time", "x-apple-i-timezone", "x-apple-locale")
                .contains(name.toLowerCase(java.util.Locale.ROOT));
    }

    private static void text(String value, int max) {
        if (value == null || value.isBlank() || value.length() > max || value.chars().anyMatch(c -> c < 32 || c == 127))
            throw new IllegalArgumentException("Invalid developer request value");
    }

    @Override public void close() {
        if (token != null) Arrays.fill(token, '\0');
        token = null;
    }
    @Override public String toString() { return "AppleDeveloperPortal[REDACTED]"; }
}
