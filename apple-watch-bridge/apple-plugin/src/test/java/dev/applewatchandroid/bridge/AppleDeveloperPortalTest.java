package dev.applewatchandroid.bridge;

import static org.junit.Assert.*;
import java.io.IOException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import okhttp3.OkHttpClient;
import okhttp3.Protocol;
import okhttp3.Request;
import okhttp3.Response;
import okhttp3.ResponseBody;
import okhttp3.MediaType;
import okio.Buffer;
import org.junit.Test;

public final class AppleDeveloperPortalTest {
    private static final long NOW = 1800000000;
    private static OkHttpClient.Builder http() {
        return new OkHttpClient.Builder().followRedirects(false).followSslRedirects(false).retryOnConnectionFailure(false);
    }
    private static Response response(Request request, int status, byte[] bytes) {
        return new Response.Builder().request(request).protocol(Protocol.HTTP_1_1).code(status).message("Synthetic")
                .body(ResponseBody.create(bytes, MediaType.get("text/x-xml-plist"))).build();
    }
    private static AppleDeveloperPortal portal(OkHttpClient client, char[] token, long expires) {
        return new AppleDeveloperPortal("synthetic-account", token, expires, () -> Map.of(
                "X-Apple-I-MD", "synthetic-device-proof", "X-MMe-Client-Info", "old-android-claim",
                "Host", "example.invalid", "X-Apple-GS-Token", "wrong-token", "Cookie", "wrong-cookie"), client, () -> NOW);
    }
    private static Map<String, Object> body(Request request) throws IOException {
        try (var bytes = new Buffer()) {
            request.body().writeTo(bytes);
            return AppleAuthenticationPlist.decode(bytes.readByteArray());
        }
    }

    @Test public void teamsStayOnFixedAppleHostWithDeveloperCredentialsAndFreshProof() throws Exception {
        var requests = new ArrayList<Request>();
        var client = http().addInterceptor(chain -> {
            var request = chain.request(); requests.add(request);
            assertEquals("https://developerservices2.apple.com/services/QH65B2/listTeams.action?clientId=XABBG36SBA", request.url().toString());
            assertEquals("POST", request.method()); assertEquals("close", request.header("Connection"));
            assertEquals("synthetic-token", request.header("X-Apple-GS-Token"));
            assertEquals("synthetic-account", request.header("X-Apple-I-Identity-Id"));
            assertEquals("synthetic-device-proof", request.header("X-Apple-I-MD"));
            assertEquals(AppleDeveloperTokens.CLIENT_INFO, request.header("X-MMe-Client-Info"));
            assertEquals(AppleDeveloperTokens.SERVICE, request.header("X-Apple-App-Info"));
            assertEquals(AppleAuthenticationProfile.USER_AGENT, request.header("User-Agent"));
            assertNull(request.header("Host")); assertNull(request.header("Cookie"));
            var body = body(request);
            assertEquals("QH65B2", body.get("protocolVersion")); assertEquals("XABBG36SBA", body.get("clientId"));
            assertEquals(List.of("en_US"), body.get("userLocale"));
            assertTrue(((String) body.get("requestId")).matches("[A-F0-9]{8}-[A-F0-9]{4}-[A-F0-9]{4}-[A-F0-9]{4}-[A-F0-9]{12}"));
            assertFalse(body.containsKey("DTDK_Platform"));
            return response(request, 200, AppleAuthenticationPlist.encode(Map.of("resultCode", 0, "teams", List.of(Map.of("teamId", "TESTTEAM01")))));
        }).build();
        char[] source = "synthetic-token".toCharArray();
        try (var portal = portal(client, source, NOW + 60)) {
            Arrays.fill(source, 'x');
            var reply = portal.request(AppleDeveloperPortal.Operation.TEAMS, Map.of());
            assertEquals(1, ((List<?>) reply.get("teams")).size());
            assertFalse(portal.toString().contains("synthetic-token"));
        }
        assertEquals(1, requests.size());
    }

    @Test public void portalPreservesTheNativeMacIdentityUsedForTokenIssuance() throws Exception {
        String profile="<MacBookPro13,2> <macOS;13.1;22C65> <com.apple.AuthKit/1 (com.apple.akd/1.0)>";
        var proof=new AppleAuthenticationClient.Anisette() {
            public Map<String,String> headers(){return Map.of("X-MMe-Client-Info",profile);}
            public String userAgent(){return "synthetic-native-mac-agent";}
        };
        var client=http().addInterceptor(chain->{
            assertEquals(profile,chain.request().header("X-MMe-Client-Info"));
            assertEquals("synthetic-native-mac-agent",chain.request().header("User-Agent"));
            return response(chain.request(),200,AppleAuthenticationPlist.encode(Map.of("resultCode",0)));
        }).build();
        try(var portal=new AppleDeveloperPortal("synthetic-account","synthetic-token".toCharArray(),NOW+60,proof,client,()->NOW)) {
            portal.request(AppleDeveloperPortal.Operation.TEAMS,Map.of());
        }
    }

    @Test public void watchOperationsUseIosPathAndExplicitWatchMarkerWhileCertificatesDoNot() throws Exception {
        int[] calls = {0};
        var client = http().addInterceptor(chain -> {
            calls[0]++; var request = chain.request();
            assertTrue(request.url().encodedPath().startsWith("/services/QH65B2/ios/"));
            var body = body(request);
            assertEquals("TESTTEAM01", body.get("teamId"));
            if (request.url().encodedPath().contains("DevelopmentCerts")) assertFalse(body.containsKey("DTDK_Platform"));
            else assertEquals("watchos", body.get("DTDK_Platform"));
            return response(request, 200, AppleAuthenticationPlist.encode(Map.of("resultCode", 0)));
        }).build();
        try (var portal = portal(client, "synthetic-token".toCharArray(), NOW + 60)) {
            for (var operation : List.of(AppleDeveloperPortal.Operation.DEVICES, AppleDeveloperPortal.Operation.CERTIFICATES,
                    AppleDeveloperPortal.Operation.APP_IDS)) portal.request(operation, Map.of("teamId", "TESTTEAM01"));
            portal.request(AppleDeveloperPortal.Operation.PROFILE, Map.of("teamId", "TESTTEAM01", "appIdId", "synthetic-app-id"));
        }
        assertEquals(4, calls[0]);
    }

    @Test public void csrPreservesPemNewlinesWithoutAllowingUnspecifiedFields() throws Exception {
        String pem = "-----BEGIN CERTIFICATE REQUEST-----\nU3ludGhldGlj\n-----END CERTIFICATE REQUEST-----\n";
        var client = http().addInterceptor(chain -> {
            assertEquals(pem, body(chain.request()).get("csrContent"));
            return response(chain.request(), 200, AppleAuthenticationPlist.encode(Map.of("resultCode", 0)));
        }).build();
        try (var portal = portal(client, "synthetic-token".toCharArray(), NOW + 60)) {
            portal.request(AppleDeveloperPortal.Operation.SUBMIT_CSR, Map.of("teamId", "TESTTEAM01", "csrContent", pem,
                    "machineName", "AWC Android", "machineId", "00000000-0000-0000-0000-000000000001"));
            assertThrows(IllegalArgumentException.class, () -> portal.request(AppleDeveloperPortal.Operation.TEAMS, Map.of("url", "https://example.invalid")));
            assertThrows(IllegalArgumentException.class, () -> portal.request(AppleDeveloperPortal.Operation.DEVICES, Map.of()));
        }
    }

    @Test public void refusalsNeverReturnPartialSuccessOrServerTextAndAreNotRetried() throws Exception {
        for (int status : new int[]{200, 302, 503}) {
            int[] calls = {0};
            var client = http().addInterceptor(chain -> {
                calls[0]++;
                return response(chain.request(), status, AppleAuthenticationPlist.encode(Map.of("resultCode", 35,
                        "resultString", "private-server-text", "teams", List.of("not-success"))));
            }).build();
            try (var portal = portal(client, "synthetic-token".toCharArray(), NOW + 60)) {
                var failure = assertThrows(AppleDeveloperPortal.Failure.class,
                        () -> portal.request(AppleDeveloperPortal.Operation.TEAMS, Map.of()));
                assertEquals(status, failure.httpStatus); assertEquals(status == 200 ? Long.valueOf(35) : null, failure.appleCode);
                assertFalse(failure.toString().contains("private-server-text")); assertEquals(1, calls[0]);
            }
        }
    }

    @Test public void missingOrMalformedResultsAndOversizedBodiesFailClosed() throws Exception {
        for (byte[] reply : List.of(new byte[]{1, 2, 3}, AppleAuthenticationPlist.encode(Map.of("teams", List.of())),
                new byte[2 * 1024 * 1024 + 1])) {
            var client = http().addInterceptor(chain -> response(chain.request(), 200, reply)).build();
            try (var portal = portal(client, "synthetic-token".toCharArray(), NOW + 60)) {
                assertThrows(IOException.class, () -> portal.request(AppleDeveloperPortal.Operation.TEAMS, Map.of()));
            }
        }
    }

    @Test public void expiredOrClosedAuthorizationCannotRequestProofOrUseTheNetwork() throws Exception {
        var client = http().addInterceptor(chain -> { fail("No network after expiry or close"); return null; }).build();
        try (var portal = new AppleDeveloperPortal("synthetic-account", "synthetic-token".toCharArray(), NOW,
                () -> { fail("No anisette after expiry"); return Map.of(); }, client, () -> NOW)) {
            assertThrows(IOException.class, () -> portal.request(AppleDeveloperPortal.Operation.TEAMS, Map.of()));
            portal.close(); portal.close();
            assertThrows(IllegalStateException.class, () -> portal.request(AppleDeveloperPortal.Operation.TEAMS, Map.of()));
        }
        assertThrows(IllegalArgumentException.class, () -> portal(new OkHttpClient(), "synthetic-token".toCharArray(), NOW + 60));
        assertThrows(IllegalArgumentException.class, () -> portal(client, "bad\ntoken".toCharArray(), NOW + 60));
    }
}
