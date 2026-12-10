package dev.applewatchandroid.bridge;

import static org.junit.Assert.*;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import org.junit.Test;

public final class AppleDeveloperTokensTest {
    private static final long NOW = 1800000000L;
    // Independently generated with Python plistlib + cryptography.AESGCM; all inputs synthetic.
    private static final String PYTHON_CIPHERTEXT = "WFlaICEiIyQlJicoKSorLC0uL/fz3ItwoW+KzHBnxGsO3K+y/UDGtYpzqwFI6lMCmKG7IePkLocn1iNsQ+nHWUvSmGVPYg33AIVp9m7xGJR4O33uI/S3M6QAbpXEkeKKU6USEDl5E46TQXZKdoJ90f0JrWoTiTQtXyhUtWzz+Tfdx8toVZf/NyXcQyVhmJV7gqFFML0Ah9rlD4tW7eQdq1Vhakvv08sPPTsRkb6vJ1ri8WzMaao8fQmfj0t2xLDSOCkDWJbFKVj9FdPE0OPL9ra3h9gKqvEHfAg3Pr6pRfm/ucHC5FkOZal0ZibdZvUoOLYqnzHfqsEmgLZH4+4lhugKYyGeRcztilsHFMSTb1o2llSAwDYKkT0Fq5f74Yr5lU17j9TsNTCWMZt+tAxNXoXorqPd4zZ47KXS/WhVl39M8Iqh94DJZfdDWNfP9znvbXG8bXsvBlRxcxv62dFe6BrXds9GGc1sr15Uw+NzB8XnMZh2Vmiz68zNIOf+RhDiyUf8SDh730YPNvzfO6Mah9VmSNy/ubbNAoBziYrlsxdbXca/pnyNC4LDtx+WBtN51AtUllX0d3NEib0At3urmoPVomY1AQp9Dc5+13iglOdteRaZ+O0Qa1WAcwMk8Q==";

    @Test public void fixedDeveloperServiceUsesIndependentChecksumAndAuthenticatedCiphertext() throws Exception {
        try (var account = account(true)) {
            byte[] before = account.encode();
            byte[][] requestBytes = {null};
            var original = new LinkedHashMap<>(Map.of("x-mme-client-info", "synthetic-android-profile",
                    "X-Apple-I-MD", "synthetic-android-device-proof", "X-Apple-I-MD-M", "synthetic-machine-proof"));
            int[] calls = {0};
            try (var token = AppleDeveloperTokens.fetch(account, () -> original, (endpoint, headers, body) -> {
                calls[0]++; requestBytes[0] = body;
                assertEquals(AppleAuthenticationClient.Endpoint.GSA, endpoint);
                assertEquals(AppleDeveloperTokens.CLIENT_INFO, headers.get("X-MMe-Client-Info"));
                assertFalse(headers.containsKey("x-mme-client-info"));
                assertEquals("text/xml", headers.get("Content-Type"));
                assertEquals("synthetic-android-device-proof", headers.get("X-Apple-I-MD"));
                var envelope = AppleAuthenticationPlist.decode(body);
                var request = (Map<?, ?>) envelope.get("Request");
                assertEquals(List.of("com.apple.gs.xcode.auth"), request.get("app"));
                assertEquals("apptokens", request.get("o"));
                assertEquals("synthetic-adsid", request.get("u"));
                assertEquals("synthetic-idms-session", request.get("t"));
                assertEquals("a82f4175ac350d3f410d919ab75cd6f3a7b9bc303ac088e1dd176d5194485fd8",
                        HexFormat.of().formatHex((byte[]) request.get("checksum")));
                var cpd = (Map<?, ?>) request.get("cpd");
                assertEquals(AppleDeveloperTokens.CLIENT_INFO, cpd.get("X-MMe-Client-Info"));
                assertEquals("synthetic-machine-proof", cpd.get("X-Apple-I-MD-M"));
                assertFalse(cpd.containsKey("x-mme-client-info"));
                assertEquals("iCloud", cpd.get("svct"));
                assertFalse(request.containsKey("password"));
                return reply(Base64.getDecoder().decode(PYTHON_CIPHERTEXT));
            }, NOW)) {
                assertArrayEquals("synthetic-developer-token".toCharArray(), token.copyToken());
                assertEquals(NOW + 3600, token.expirySeconds());
                assertFalse(token.toString().contains("synthetic-developer-token"));
                char[] copy = token.copyToken(); copy[0] = 'X';
                assertEquals('s', token.copyToken()[0]);
            }
            assertEquals(1, calls[0]);
            assertTrue(Arrays.equals(new byte[requestBytes[0].length], requestBytes[0]));
            assertArrayEquals(before, account.encode());
            assertEquals("synthetic-android-profile", original.get("x-mme-client-info"));
            assertEquals(List.of("com.apple.gs.idms.plt", "com.apple.gs.idmsdata"), AppleWatchSetupTokens.SERVICES);
        }
    }

    @Test public void tokenCloseRevokesFurtherCopiesAndIsIdempotent() throws Exception {
        try (var account = account(true)) {
            var token = AppleDeveloperTokens.fetch(account, Map::of,
                    (e, h, b) -> reply(Base64.getDecoder().decode(PYTHON_CIPHERTEXT)), NOW);
            token.close(); token.close();
            assertThrows(IllegalStateException.class, token::copyToken);
            assertFalse(token.toString().contains("synthetic-developer-token"));
        }
    }

    @Test public void missingVerifiedSessionDoesNotContactAnisetteOrApple() throws Exception {
        try (var account = account(false)) {
            assertThrows(IOException.class, () -> AppleDeveloperTokens.fetch(account,
                    () -> { fail("No proof request without saved SRP session"); return null; },
                    (e, h, b) -> { fail("No token request without saved SRP session"); return null; }, NOW));
        }
    }

    @Test public void numericAppleRefusalAndHttpFailureArePreservedWithoutRetry() throws Exception {
        try (var account = account(true)) {
            int[] calls = {0};
            var refusal = assertThrows(AppleAuthenticationClient.Failure.class, () -> AppleDeveloperTokens.fetch(account,
                    Map::of, (e, h, b) -> {
                        calls[0]++;
                        return new AppleAuthenticationClient.Reply(200, AppleAuthenticationPlist.encode(
                                Map.of("Response", Map.of("Status", Map.of("ec", -80046L)))));
                    }, NOW));
            assertEquals(Long.valueOf(-80046), refusal.appleCode);
            assertEquals(AppleAuthenticationClient.Operation.APP_TOKENS, refusal.operation);
            assertEquals(1, calls[0]);
            var http = assertThrows(AppleAuthenticationClient.Failure.class, () -> AppleDeveloperTokens.fetch(account,
                    Map::of, (e, h, b) -> new AppleAuthenticationClient.Reply(503, new byte[]{'<', 'h', '>'}), NOW));
            assertEquals(503, http.httpStatus); assertNull(http.appleCode);
        }
    }

    @Test public void modifiedCiphertextWrongServiceExpiredAndMalformedTokensAreRejected() throws Exception {
        try (var account = account(true)) {
            byte[] modified = Base64.getDecoder().decode(PYTHON_CIPHERTEXT); modified[modified.length - 1] ^= 1;
            assertThrows(IOException.class, () -> AppleDeveloperTokens.fetch(account, Map::of, (e, h, b) -> reply(modified), NOW));
            assertThrows(IOException.class, () -> AppleDeveloperTokens.fetch(account, Map::of,
                    (e, h, b) -> reply(encrypted(Map.of("status-code", 200L, "t", Map.of("com.apple.gs.idms.plt",
                            Map.of("token", "synthetic-wrong-service", "expiry", NOW + 100))))), NOW));
            for (Object expiry : List.of(NOW, NOW - 1, "not-an-expiry", NOW + 0.5)) {
                assertThrows(IOException.class, () -> AppleDeveloperTokens.fetch(account, Map::of,
                        (e, h, b) -> reply(encrypted(issued("synthetic-value", expiry))), NOW));
            }
            for (String value : List.of("", " ", "synthetic\r\nheader", "x".repeat(32769))) {
                assertThrows(IOException.class, () -> AppleDeveloperTokens.fetch(account, Map::of,
                        (e, h, b) -> reply(encrypted(issued(value, NOW + 100))), NOW));
            }
        }
    }

    @Test public void nativeMacTokenKeepsItsOwnMachineProfileAndAgent() throws Exception {
        String profile="<MacBookPro13,2> <macOS;13.1;22C65> <com.apple.AuthKit/1 (com.apple.akd/1.0)>";
        var original=Map.of("x-mme-client-info",profile,"X-Apple-I-MD","synthetic-mac-proof");
        var proof=new AppleAuthenticationClient.Anisette() {
            public Map<String,String> headers(){return original;}
            public String userAgent(){return "synthetic-native-mac-agent";}
        };
        try(var account=account(true);var token=AppleDeveloperTokens.fetchMac(account,proof,(endpoint,headers,body)->{
            assertEquals(profile,headers.get("X-MMe-Client-Info"));
            assertEquals("synthetic-native-mac-agent",headers.get("User-Agent"));
            assertEquals("synthetic-mac-proof",headers.get("X-Apple-I-MD"));
            var request=(Map<?,?>)AppleAuthenticationPlist.decode(body).get("Request");
            assertEquals(profile,((Map<?,?>)request.get("cpd")).get("X-MMe-Client-Info"));
            return reply(Base64.getDecoder().decode(PYTHON_CIPHERTEXT));
        },NOW)) {
            assertEquals(NOW+3600,token.expirySeconds());
            assertEquals(profile,original.get("x-mme-client-info"));
        }
        try(var account=account(true)) {
            assertThrows(IOException.class,()->AppleDeveloperTokens.fetchMac(account,
                    ()->Map.of("X-MMe-Client-Info","synthetic-android-profile"),
                    (e,h,b)->{fail("No request with mismatched Mac proof");return null;},NOW));
        }
        assertThrows(IOException.class,()->AppleDeveloperTokens.macClientInfo(Map.of("X-MMe-Client-Info",profile,
                "x-mme-client-info",profile)));
    }

    private static Map<String, Object> issued(String value, Object expiry) {
        return Map.of("status-code", 200L, "t", Map.of(AppleDeveloperTokens.SERVICE, Map.of("token", value, "expiry", expiry)));
    }
    private static AppleAccountCredentials account(boolean session) {
        var values = new LinkedHashMap<String, Object>();
        if (session) values.putAll(Map.of("sk", key(), "c", new byte[]{1, 2}, "GsIdmsToken", "synthetic-idms-session"));
        return AppleAccountCredentials.verified("synthetic@example.invalid", "synthetic-adsid", "synthetic-unused-PET", values);
    }
    private static byte[] key() {
        byte[] key = new byte[32]; for (int i = 0; i < key.length; i++) key[i] = (byte) i; return key;
    }
    private static AppleAuthenticationClient.Reply reply(byte[] ciphertext) {
        return new AppleAuthenticationClient.Reply(200, AppleAuthenticationPlist.encode(
                Map.of("Response", Map.of("Status", Map.of("ec", 0L), "et", ciphertext))));
    }
    private static byte[] encrypted(Map<String, Object> value) throws IOException {
        try {
            byte[] plain = AppleBinaryPropertyList.encode(value), iv = new byte[16]; Arrays.fill(iv, (byte) 23);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key(), "AES"), new GCMParameterSpec(128, iv));
            cipher.updateAAD(new byte[]{'X', 'Y', 'Z'});
            var output = new ByteArrayOutputStream(); output.write(new byte[]{'X', 'Y', 'Z'}); output.write(iv); output.write(cipher.doFinal(plain));
            return output.toByteArray();
        } catch (java.security.GeneralSecurityException failure) { throw new IOException("Synthetic fixture encryption failed", failure); }
    }
}
