package dev.applewatchandroid.bridge;

import org.junit.Test;
import java.io.IOException;
import java.security.SecureRandom;
import java.util.*;
import java.util.concurrent.atomic.AtomicLong;
import static org.junit.Assert.*;

public class AppleAuthenticationClientTest {
    @Test public void verifiedLoginRetainsRenewalDigestAndCanAuthenticateAfterRestart() throws Exception {
        var f=fixture();byte[] saved;
        try(var first=new AppleAuthenticationClient(this::headers,new Server(f),()->0,random(f))) {
            assertEquals(AppleAuthenticationClient.State.AUTHENTICATED,first.login((String)f.get("username"),((String)f.get("password")).toCharArray()));
            saved=first.accountForStorage();
        }
        try(var credentials=AppleAccountCredentials.decode(saved);var renewed=new AppleAuthenticationClient(this::headers,new Server(f),()->0,random(f))) {
            byte[] digest=credentials.renewalDigest();assertNotNull(digest);
            assertEquals(AppleAuthenticationClient.State.AUTHENTICATED,renewed.loginWithDigest(credentials.username(),digest));
            assertArrayEquals(new byte[32],digest);assertEquals(credentials.accountIdentifier(),renewed.accountIdentifier());
        }finally{Arrays.fill(saved,(byte)0);}
    }
    private static final String ANDROID_INFO=AppleAuthenticationProfile.clientInfo("Test Android","16","TEST");
    Map<String,Object> fixture() throws Exception {return fixture("gsa-synthetic-pysrp.bplist");}
    @SuppressWarnings("unchecked") private Map<String,Object> issuedFixture(String variant) throws Exception {
        try(var input=getClass().getResourceAsStream("/accounts/gsa-watch-issued-token-pysrp.bplist")) {
            return (Map<String,Object>)((Map<?,?>)AppleBinaryPropertyList.decode(input.readAllBytes())).get(variant);
        }
    }
    @SuppressWarnings("unchecked") private Map<String,Object> fixture(String name) throws Exception {
        try(var in=getClass().getResourceAsStream("/accounts/"+name)) {
            return (Map<String,Object>)((Map<?,?>)AppleBinaryPropertyList.decode(in.readAllBytes())).get("s2k");
        }
    }
    private byte[] bytes(Map<String,Object> f,String key){return HexFormat.of().parseHex((String)f.get(key));}
    Map<String,String> headers(){var r=new HashMap<String,String>();for(String k:List.of("X-Apple-I-MD","X-Apple-I-MD-M","X-Apple-I-MD-RINFO","X-Apple-I-MD-LU","X-Mme-Device-Id","X-Apple-I-Client-Time","X-Apple-I-TimeZone","X-Apple-Locale","X-MMe-Client-Info"))r.put(k,"synthetic");r.put("X-MMe-Client-Info",ANDROID_INFO);return r;}
    SecureRandom random(Map<String,Object> f){return new SecureRandom(){@Override public void nextBytes(byte[] into){System.arraycopy(bytes(f,"private"),0,into,0,into.length);}};}
    private AppleAuthenticationClient.Reply reply(int http,Map<String,Object> fields){return new AppleAuthenticationClient.Reply(http,AppleAuthenticationPlist.encode(Map.of("Response",fields)));}
    final class Server implements AppleAuthenticationClient.Exchange {
        String expectedInfo=ANDROID_INFO,expectedAgent=AppleAuthenticationProfile.USER_AGENT;
        final Map<String,Object> f;int calls,gsaCalls;boolean challenge2fa,badProof,implicitCode,passwordless;byte[] requestCodeBody=new byte[0];Map<?,?> challengeCpd;String implicitPayload="noPetEncrypted";
        Server(Map<String,Object> f){this.f=f;}
        @Override public AppleAuthenticationClient.Reply execute(AppleAuthenticationClient.Endpoint endpoint,Map<String,String> headers,byte[] body) {
            calls++;
            assertEquals(expectedInfo,headers.get("X-MMe-Client-Info"));
            assertEquals(expectedAgent,headers.get("User-Agent"));
            if(endpoint!=AppleAuthenticationClient.Endpoint.GSA) {
                assertNull(body);assertTrue(headers.containsKey("X-Apple-Identity-Token"));
                if(endpoint==AppleAuthenticationClient.Endpoint.VERIFY_CODE)assertEquals("123456",headers.get("security-code"));
                return new AppleAuthenticationClient.Reply(200,endpoint==AppleAuthenticationClient.Endpoint.REQUEST_CODE?requestCodeBody:new byte[0]);
            }
            gsaCalls++;var request=(Map<?,?>)AppleAuthenticationPlist.decode(body).get("Request");
            assertEquals(f.get("username"),request.get("u"));assertTrue(((Map<?,?>)request.get("cpd")).containsKey("X-Apple-I-MD"));
            // Native AKSRPContextHelper chooses bootstrap or PLT, never both, in both messages.
            assertEquals(passwordless?Boolean.TRUE:null,((Map<?,?>)request.get("cpd")).get("pltauth"));
            assertEquals(passwordless?null:Boolean.TRUE,((Map<?,?>)request.get("cpd")).get("bootstrap"));
            assertFalse(headers.containsKey("pltauth"));assertFalse(request.containsKey("password"));
            if("init".equals(request.get("o"))) {
                challengeCpd=(Map<?,?>)request.get("cpd");
                assertArrayEquals(bytes(f,"A"),(byte[])request.get("A2k"));
                return reply(200,Map.of("Status",Map.of("ec",0L),"s",bytes(f,"salt"),"B",bytes(f,"B"),"i",2048L,"sp","s2k","c","synthetic-challenge"));
            }
            assertEquals(challengeCpd,request.get("cpd"));
            assertEquals("complete",request.get("o"));assertArrayEquals(bytes(f,"M1"),(byte[])request.get("M1"));
            byte[] proof=bytes(f,"M2");if(badProof)proof[0]^=1;
            Map<String,Object> status=challenge2fa&&gsaCalls==2?Map.of("ec",0L,"hsc",409L):Map.of("ec",0L);
            return reply(200,Map.of("Status",status,"M2",proof,"spd",bytes(f,implicitCode && gsaCalls==2?implicitPayload:"encrypted")));
        }
    }
    @Test public void providerIdentitySurvivesSrpAndTwoFactor()throws Exception {
        var fixture=fixture();var server=new Server(fixture);server.challenge2fa=true;
        server.expectedInfo="<synthetic-model> <macOS;13.1;22C65> <synthetic-authkit>";
        server.expectedAgent="synthetic-akd/1 CFNetwork/1 Darwin/1";
        var provider=new AppleAuthenticationClient.Anisette() {
            public Map<String,String> headers(){var result=AppleAuthenticationClientTest.this.headers();result.put("X-MMe-Client-Info",server.expectedInfo);return result;}
            public String userAgent(){return server.expectedAgent;}
        };
        try(var client=new AppleAuthenticationClient(provider,server,()->0,random(fixture))) {
            assertEquals(AppleAuthenticationClient.State.TWO_FACTOR_REQUIRED,client.login((String)fixture.get("username"),((String)fixture.get("password")).toCharArray()));
            assertEquals(AppleAuthenticationClient.State.AUTHENTICATED,client.verifyTrustedDeviceCode("123456".toCharArray()));
        }
    }
    @Test public void directLoginAuthenticatesServerAndConsumesPasswordWithoutClaimingWatchInstalled() throws Exception {
        var f=fixture();var server=new Server(f);char[] password=((String)f.get("password")).toCharArray();
        try(var c=new AppleAuthenticationClient(this::headers,server,()->0,random(f))) {
            assertEquals(AppleAuthenticationClient.State.AUTHENTICATED,c.login((String)f.get("username"),password));
            assertEquals("synthetic-pet",c.passwordEquivalentToken());assertEquals("synthetic-account",c.accountIdentifier());
            byte[] stored=c.accountForStorage();try(var account=AppleAccountCredentials.decode(stored)) {
                assertEquals("synthetic-pet",account.passwordEquivalentToken());assertEquals(f.get("username"),account.username());
            }finally{Arrays.fill(stored,(byte)0);}
            assertEquals(2,server.calls);assertTrue(new String(password).chars().allMatch(x->x==0));
            assertThrows(IllegalStateException.class,()->c.verifyTrustedDeviceCode("123456".toCharArray()));
        }
    }
    @Test public void modernHsc409RequiresCodeAndNewSrpExchangeBeforeAuthenticated() throws Exception {
        var f=fixture();var server=new Server(f);server.challenge2fa=true;
        try(var c=new AppleAuthenticationClient(this::headers,server,()->0,random(f))) {
            assertEquals(AppleAuthenticationClient.State.TWO_FACTOR_REQUIRED,c.login((String)f.get("username"),((String)f.get("password")).toCharArray()));
            assertThrows(IllegalStateException.class,()->c.passwordEquivalentToken());
            assertThrows(IllegalStateException.class,()->c.accountForStorage());
            c.requestTrustedDeviceCode();c.requestTrustedDeviceCode();
            char[] code="123456".toCharArray();assertEquals(AppleAuthenticationClient.State.AUTHENTICATED,c.verifyTrustedDeviceCode(code));
            assertArrayEquals(new char[6],code);assertEquals(4,server.gsaCalls);
        }
    }
    @Test public void nonPlistTrustedDevicePushReplyKeepsLoginOpen() throws Exception {
        var f=fixture();var server=new Server(f);server.challenge2fa=true;
        server.requestCodeBody="<html><body>ok</body></html>".getBytes(java.nio.charset.StandardCharsets.UTF_8);
        try(var c=new AppleAuthenticationClient(this::headers,server,()->0,random(f))) {
            assertEquals(AppleAuthenticationClient.State.TWO_FACTOR_REQUIRED,c.login((String)f.get("username"),((String)f.get("password")).toCharArray()));
            c.requestTrustedDeviceCode();
            server.requestCodeBody="{\"trustedDeviceCount\":1}".getBytes(java.nio.charset.StandardCharsets.UTF_8);
            c.requestTrustedDeviceCode();
            assertEquals(AppleAuthenticationClient.State.AUTHENTICATED,c.verifyTrustedDeviceCode("123456".toCharArray()));
        }
    }
    @Test public void plistDetectionAcceptsPlistsOnly() {
        java.util.function.Function<String,byte[]> b=x->x.getBytes(java.nio.charset.StandardCharsets.UTF_8);
        assertTrue(AppleAuthenticationClient.looksLikePlist(b.apply("<?xml version=\"1.0\"?><plist><dict/></plist>")));
        assertTrue(AppleAuthenticationClient.looksLikePlist(b.apply("bplist00")));
        assertTrue(AppleAuthenticationClient.looksLikePlist(b.apply("\n<dict></dict>")));
        assertFalse(AppleAuthenticationClient.looksLikePlist(b.apply("<html></html>")));
        assertFalse(AppleAuthenticationClient.looksLikePlist(b.apply("{}")));
        assertFalse(AppleAuthenticationClient.looksLikePlist(b.apply("   ")));
    }
    @Test public void verifiedWatchLoginRetainsItsIssuedPltWithoutAddingItToTheHostVault() throws Exception {
        var f=issuedFixture("valid");var server=new Server(f);
        try(var context=NativeWatchBuddyContextTest.context();var client=new AppleAuthenticationClient(this::headers,server,()->0,random(f),context)) {
            assertEquals(AppleAuthenticationClient.State.AUTHENTICATED,client.login((String)f.get("username"),((String)f.get("password")).toCharArray()));
            char[] token=client.issuedWatchSetupToken(1800000000L);assertArrayEquals("synthetic-issued-watch-token".toCharArray(),token);
            Arrays.fill(token,'\0');char[] again=client.issuedWatchSetupToken(1800000000L);assertArrayEquals("synthetic-issued-watch-token".toCharArray(),again);Arrays.fill(again,'\0');
            assertEquals(2,server.calls);byte[] stored=client.accountForStorage();
            try {var values=AppleAuthenticationPlist.decode(stored);assertFalse(values.containsKey("t"));assertFalse(new String(stored,java.nio.charset.StandardCharsets.ISO_8859_1).contains("synthetic-issued-watch-token"));}
            finally {Arrays.fill(stored,(byte)0);}
            var field=AppleAuthenticationClient.class.getDeclaredField("issuedWatchToken");field.setAccessible(true);char[] internal=(char[])field.get(client);
            client.close();assertArrayEquals(new char[internal.length],internal);
            assertThrows(IllegalStateException.class,()->client.issuedWatchSetupToken(1800000000L));
        }
    }
    @Test public void expiredMissingExpiryAndOrdinaryHostTokensCannotBecomeWatchSetupTokens() throws Exception {
        for(String variant:List.of("expired","missingExpiry")) {
            var f=issuedFixture(variant);var server=new Server(f);
            try(var context=NativeWatchBuddyContextTest.context();var client=new AppleAuthenticationClient(this::headers,server,()->0,random(f),context)) {
                client.login((String)f.get("username"),((String)f.get("password")).toCharArray());assertNull(client.issuedWatchSetupToken(1800000000L));
            }
        }
        var f=issuedFixture("valid");var server=new Server(f);
        try(var client=new AppleAuthenticationClient(this::headers,server,()->0,random(f))) {
            client.login((String)f.get("username"),((String)f.get("password")).toCharArray());assertNull(client.issuedWatchSetupToken(1800000000L));
        }
    }
    @Test public void pendingTwoFactorOrInvalidServerProofNeverExposeAnIssuedWatchToken() throws Exception {
        for(boolean badProof:List.of(false,true)) {
            var f=issuedFixture(badProof?"valid":"pending");var server=new Server(f);server.badProof=badProof;
            try(var context=NativeWatchBuddyContextTest.context();var client=new AppleAuthenticationClient(this::headers,server,()->0,random(f),context)) {
                if(badProof)assertThrows(SecurityException.class,()->client.login((String)f.get("username"),((String)f.get("password")).toCharArray()));
                else assertEquals(AppleAuthenticationClient.State.TWO_FACTOR_REQUIRED,client.login((String)f.get("username"),((String)f.get("password")).toCharArray()));
                assertThrows(IllegalStateException.class,()->client.issuedWatchSetupToken(1800000000L));
            }
        }
    }
    @Test public void verifiedWatchPasswordCanPrepareNativeSaveWithoutAnExtraTokenRequest() throws Exception {
        var f=fixture();var server=new Server(f);char[] submitted=((String)f.get("password")).toCharArray();
        try(var context=NativeWatchBuddyContextTest.context();var client=new AppleAuthenticationClient(this::headers,server,()->0,random(f),context)) {
            assertEquals(AppleAuthenticationClient.State.AUTHENTICATED,client.login((String)f.get("username"),submitted));
            assertArrayEquals(new char[submitted.length],submitted);assertNull(client.issuedWatchSetupToken(1800000000L));
            byte[] stored=client.accountForStorage();
            try {assertFalse(new String(stored,java.nio.charset.StandardCharsets.ISO_8859_1).contains((String)f.get("password")));}
            finally {Arrays.fill(stored,(byte)0);}
            char[] password=client.takeVerifiedWatchPassword();assertArrayEquals(((String)f.get("password")).toCharArray(),password);
            assertNull(client.takeVerifiedWatchPassword());UUID request=UUID.randomUUID();
            String command=NativeAccountInstallCodec.command(request,(String)f.get("username"),password,
                    new NativeAccountInstallCodec.Companion(ANDROID_INFO,UUID.randomUUID().toString()));
            assertArrayEquals(new char[password.length],password);
            byte[] payload=NativeAccountInstallCodec.payload(command,request);assertTrue(payload.length>0);Arrays.fill(payload,(byte)0);
            assertEquals(2,server.calls);
        }
    }
    @Test public void watchPasswordHandoffWaitsForFinalTwoFactorAndNeverUsesHostOrPltSecrets() throws Exception {
        var f=fixture();var server=new Server(f);server.challenge2fa=true;
        try(var context=NativeWatchBuddyContextTest.context();var client=new AppleAuthenticationClient(this::headers,server,()->0,random(f),context)) {
            assertEquals(AppleAuthenticationClient.State.TWO_FACTOR_REQUIRED,client.login((String)f.get("username"),((String)f.get("password")).toCharArray()));
            assertThrows(IllegalStateException.class,client::takeVerifiedWatchPassword);
            assertEquals(AppleAuthenticationClient.State.AUTHENTICATED,client.verifyTrustedDeviceCode("123456".toCharArray()));
            char[] password=client.takeVerifiedWatchPassword();assertArrayEquals(((String)f.get("password")).toCharArray(),password);Arrays.fill(password,'\0');
        }
        try(var client=new AppleAuthenticationClient(this::headers,new Server(f),()->0,random(f))) {
            client.login((String)f.get("username"),((String)f.get("password")).toCharArray());assertNull(client.takeVerifiedWatchPassword());
        }
        var plt=fixture("gsa-plt-synthetic-pysrp.bplist");var pltServer=new Server(plt);pltServer.passwordless=true;
        try(var context=NativeWatchBuddyContextTest.context();var client=new AppleAuthenticationClient(this::headers,pltServer,()->0,random(plt),context)) {
            client.loginPasswordless((String)plt.get("username"),((String)plt.get("password")).toCharArray());assertNull(client.takeVerifiedWatchPassword());
        }
    }
    @Test public void temporaryWatchPasswordIsWipedOnServerFailureExpiryAndCancellation() throws Exception {
        var field=AppleAuthenticationClient.class.getDeclaredField("watchPassword");field.setAccessible(true);
        for(String ending:List.of("failure","expiry","cancel")) {
            var f=fixture();var server=new Server(f);var elapsed=new AtomicLong();char[][] retained={null};AppleAuthenticationClient[] active={null};
            AppleAuthenticationClient.Exchange capture=(endpoint,headers,body)->{
                try {retained[0]=(char[])field.get(active[0]);}catch(IllegalAccessException error){throw new AssertionError(error);}
                return server.execute(endpoint,headers,body);
            };
            try(var context=NativeWatchBuddyContextTest.context();var client=new AppleAuthenticationClient(this::headers,capture,elapsed::get,random(f),context)) {
                active[0]=client;server.badProof=ending.equals("failure");
                if(server.badProof)assertThrows(SecurityException.class,()->client.login((String)f.get("username"),((String)f.get("password")).toCharArray()));
                else {
                    client.login((String)f.get("username"),((String)f.get("password")).toCharArray());
                    if(ending.equals("expiry"))elapsed.set(300_000);else client.close();
                }
                assertThrows(IllegalStateException.class,client::takeVerifiedWatchPassword);
                assertNotNull(retained[0]);assertArrayEquals(new char[retained[0].length],retained[0]);assertNull(field.get(client));
            }
        }
    }
    @Test public void proxiedInitMatchesOfflineIos17SdkRequest() throws Exception {
        // Actual AppleIDAuthSupportCreate/Authenticate; synthetic input and intercepted network send.
        Map<String,Object> expected;
        try(var input=getClass().getResourceAsStream("/accounts/watch-buddy-init-ios17-native.plist")){expected=AppleAuthenticationPlist.decode(input.readAllBytes());}
        var request=(Map<?,?>)expected.get("Request");var nativeCpd=(Map<?,?>)request.get("cpd");var host=new HashMap<String,String>();
        for(var entry:nativeCpd.entrySet())if(entry.getKey() instanceof String key && key.startsWith("X-")
                && !key.contains("Proxied") && !key.equals("X-Apple-I-Request-UUID"))host.put(key,(String)entry.getValue());
        int[] calls={0};
        try(var context=NativeWatchBuddyContextTest.context();var client=new AppleAuthenticationClient(()->host,(endpoint,headers,body)->{
            calls[0]++;assertEquals("text/x-xml-plist",headers.get("Content-Type"));
            assertEquals("synthetic-watch-otp",headers.get("X-Apple-I-Proxied-MD"));
            var actual=AppleAuthenticationPlist.decode(body);var current=(Map<?,?>)actual.get("Request");
            assertEquals(expected.get("Header"),actual.get("Header"));assertEquals(request.keySet(),current.keySet());
            for(String key:List.of("o","u","ps"))assertEquals(request.get(key),current.get(key));
            // A is sent in minimal form, so about 1 in 256 runs it is a byte (or more) shorter.
            int nativeA=((byte[])request.get("A2k")).length,sentA=((byte[])current.get("A2k")).length;
            assertTrue(sentA<=nativeA&&sentA>=nativeA-8);
            var cpd=(Map<?,?>)current.get("cpd");assertEquals(nativeCpd.keySet(),cpd.keySet());
            for(var entry:nativeCpd.entrySet())if(!entry.getKey().equals("X-Apple-I-Request-UUID"))assertEquals(entry.getValue(),cpd.get(entry.getKey()));
            return reply(200,Map.of("Status",Map.of("ec",-20101L)));
        },()->0,new SecureRandom(),context)) {
            assertThrows(AppleAuthenticationClient.Failure.class,()->client.login((String)request.get("u"),"synthetic-password".toCharArray()));
            assertEquals(1,calls[0]);assertFalse(client.passwordVerified());
        }
    }
    @Test public void proxiedWatchAuthenticationPreservesVerifiedSrpAndTwoFactorWithFreshProof() throws Exception {
        var f=fixture();var server=new Server(f);server.challenge2fa=true;
        var observed=new ArrayList<Map<String,String>>();
        AppleAuthenticationClient.Exchange exchange=(endpoint,headers,body)->{
            observed.add(new HashMap<>(headers));
            assertEquals(NativeWatchBuddyContextTest.DEVICE,headers.get("X-Mme-Proxied-Device-Id"));
            if(body!=null) {
                var request=(Map<?,?>)AppleAuthenticationPlist.decode(body).get("Request");var cpd=(Map<?,?>)request.get("cpd");
                assertEquals(0L,cpd.get("at"));assertEquals("synthetic-watch-machine",cpd.get("X-Apple-I-Proxied-MD-M"));
                assertFalse(cpd.containsKey("X-Apple-I-Proxied-MD"));
                assertFalse(cpd.containsKey("X-MMe-Proxied-Client-Info"));
            }
            return server.execute(endpoint,headers,body);
        };
        try(var context=NativeWatchBuddyContextTest.context();var client=new AppleAuthenticationClient(this::headers,exchange,()->0,random(f),context)) {
            assertEquals(AppleAuthenticationClient.State.TWO_FACTOR_REQUIRED,client.login((String)f.get("username"),((String)f.get("password")).toCharArray()));
            String identity=observed.get(0).get("X-Apple-I-Request-UUID");
            try(var next=NativeWatchBuddyContextTest.context("fresh-synthetic-watch-otp")){context.refresh(next,0);}
            assertEquals(AppleAuthenticationClient.State.AUTHENTICATED,client.verifyTrustedDeviceCode("123456".toCharArray()));
            assertEquals("fresh-synthetic-watch-otp",observed.get(2).get("X-Apple-I-Proxied-MD"));
            for(var headers:observed)assertEquals(identity,headers.get("X-Apple-I-Request-UUID"));
            assertEquals("synthetic-pet",client.passwordEquivalentToken());assertEquals(5,server.calls);
        }
    }
    @Test public void passwordlessTokenUsesNativeSrpFlagAndVerifiedServerProof() throws Exception {
        var f=fixture("gsa-plt-synthetic-pysrp.bplist");var server=new Server(f);server.passwordless=true;
        char[] token=((String)f.get("password")).toCharArray();
        try(var c=new AppleAuthenticationClient(this::headers,server,()->0,random(f))) {
            assertEquals(AppleAuthenticationClient.State.AUTHENTICATED,c.loginPasswordless((String)f.get("username"),token));
            assertEquals(true,c.diagnostics().get("serverProofVerified"));assertEquals(2,server.calls);
            assertArrayEquals(new char[token.length],token);
        }
    }
    @Test public void passwordlessCheckDoesNotRequestCodesOrAcceptInvalidServerProof() throws Exception {
        var f=fixture("gsa-plt-synthetic-pysrp.bplist");var server=new Server(f);server.passwordless=true;server.challenge2fa=true;
        try(var c=new AppleAuthenticationClient(this::headers,server,()->0,random(f))) {
            assertEquals(AppleAuthenticationClient.State.TWO_FACTOR_REQUIRED,
                    c.loginPasswordless((String)f.get("username"),((String)f.get("password")).toCharArray()));
            assertEquals(2,server.calls);assertThrows(IllegalStateException.class,()->c.accountForStorage());
        }
        server=new Server(f);server.passwordless=true;server.badProof=true;
        char[] token=((String)f.get("password")).toCharArray();
        try(var c=new AppleAuthenticationClient(this::headers,server,()->0,random(f))) {
            assertThrows(SecurityException.class,()->c.loginPasswordless((String)f.get("username"),token));
            assertEquals(AppleAuthenticationClient.State.FAILED,c.state());
            assertEquals(false,c.diagnostics().get("serverProofVerified"));assertArrayEquals(new char[token.length],token);
        }
    }
    @Test public void pushedCodeWithoutAuOrHscShowsCodeEntryInsteadOfFailingForAMissingPet() throws Exception {
        var f=fixture();var server=new Server(f);server.implicitCode=true;
        try(var c=new AppleAuthenticationClient(this::headers,server,()->0,random(f))) {
            assertEquals(AppleAuthenticationClient.State.TWO_FACTOR_REQUIRED,c.login((String)f.get("username"),((String)f.get("password")).toCharArray()));
            assertThrows(IllegalStateException.class,()->c.passwordEquivalentToken());
            var diagnostic=c.diagnostics();assertEquals(true,diagnostic.get("serverProofVerified"));
            assertTrue(c.passwordVerified());
            assertEquals(true,diagnostic.get("identityTokenPresent"));assertEquals(false,diagnostic.get("petTokenPresent"));assertEquals(false,diagnostic.get("twoFactorFlagPresent"));
            assertEquals(AppleAuthenticationClient.State.AUTHENTICATED,c.verifyTrustedDeviceCode("123456".toCharArray()));
            assertEquals("synthetic-pet",c.passwordEquivalentToken());assertEquals(5,server.calls);
        }
    }
    @Test public void bareXmlSessionDictionaryCanReachAndCompleteCodeEntry() throws Exception { assertSessionShape("noPetBareEncrypted"); }
    @Test public void emptySessionContainersCanReachAndCompleteCodeEntry() throws Exception { assertSessionShape("noPetEmptyEncrypted"); }
    @Test public void sessionDateMetadataCanReachAndCompleteCodeEntry() throws Exception { assertSessionShape("noPetDateEncrypted"); }
    private void assertSessionShape(String fixtureKey) throws Exception {
        var f=fixture();var server=new Server(f);server.implicitCode=true;server.implicitPayload=fixtureKey;
        try(var c=new AppleAuthenticationClient(this::headers,server,()->0,random(f))) {
            assertEquals(AppleAuthenticationClient.State.TWO_FACTOR_REQUIRED,c.login((String)f.get("username"),((String)f.get("password")).toCharArray()));
            assertEquals(true,c.diagnostics().get("serverProofVerified"));
            assertThrows(IllegalStateException.class,()->c.passwordEquivalentToken());
            assertEquals(AppleAuthenticationClient.State.AUTHENTICATED,c.verifyTrustedDeviceCode("123456".toCharArray()));
        }
    }
    @Test public void invalidServerProofCannotExposeTokens() throws Exception {
        var f=fixture();var server=new Server(f);server.badProof=true;
        try(var c=new AppleAuthenticationClient(this::headers,server,()->0,random(f))) {
            assertThrows(SecurityException.class,()->c.login((String)f.get("username"),((String)f.get("password")).toCharArray()));
            assertEquals(AppleAuthenticationClient.State.FAILED,c.state());assertThrows(IllegalStateException.class,()->c.passwordEquivalentToken());
            assertFalse(c.passwordVerified());
        }
    }
    @Test public void expirationCannotExposeTokensOrCompleteAnOldCodeChallenge() throws Exception {
        var f=fixture();var time=new AtomicLong();var server=new Server(f);server.challenge2fa=true;
        try(var c=new AppleAuthenticationClient(this::headers,server,time::get,random(f),1000)) {
            c.login((String)f.get("username"),((String)f.get("password")).toCharArray());time.set(1000);
            assertEquals(AppleAuthenticationClient.State.EXPIRED,c.state());
            assertThrows(IllegalStateException.class,()->c.verifyTrustedDeviceCode("123456".toCharArray()));assertEquals(2,server.calls);
        }
    }
    @Test public void appleRefusalOnHttp500PreservesNumericCodeAndNeverEchoesAppleText() throws Exception {
        var f=fixture();var server=(AppleAuthenticationClient.Exchange)(endpoint,headers,body)->reply(500,Map.of("Status",Map.of("ec",-80045L,"em","synthetic-sensitive-server-text")));
        try(var c=new AppleAuthenticationClient(this::headers,server,()->0,random(f))) {
            var failure=assertThrows(AppleAuthenticationClient.Failure.class,()->c.login((String)f.get("username"),((String)f.get("password")).toCharArray()));
            assertEquals(500,failure.httpStatus);assertEquals(AppleAuthenticationClient.Operation.SRP_INIT,failure.operation);assertEquals(Long.valueOf(-80045),failure.appleCode);assertFalse(failure.getMessage().contains("synthetic"));
        }
    }
    @Test public void refusalKeepsOnlyNativeActionCodeAndPresenceWithoutRetryingOrRetainingServerText() throws Exception {
        for(long action:new long[]{400,409,433,434,435,436,123456789}) {
            var calls=new java.util.concurrent.atomic.AtomicInteger();
            try(var c=new AppleAuthenticationClient(this::headers,(endpoint,headers,body)->{
                calls.incrementAndGet();return reply(200,Map.of("Status",Map.of("ec",-22407L,"hsc",action,
                        "em","synthetic-sensitive-message","au","synthetic-sensitive-action")));
            },()->0,new SecureRandom())) {
                assertThrows(AppleAuthenticationClient.Failure.class,()->c.loginPasswordless("synthetic-alt","synthetic-token".toCharArray()));
                var metadata=c.diagnostics();assertEquals(action>=100 && action<=999?action:0L,metadata.get("serverActionCode"));
                assertEquals(true,metadata.get("serverSecondaryActionPresent"));assertEquals(1,calls.get());
                assertFalse(metadata.toString().contains("synthetic-sensitive"));assertFalse(c.passwordVerified());
            }
        }
    }
    @Test public void edge503IdentifiesItsOperationWithoutRetryingOrTreatingItAsBadCredentials() throws Exception {
        var f=fixture();var calls=new java.util.concurrent.atomic.AtomicInteger();
        AppleAuthenticationClient.Exchange exchange=(endpoint,headers,body)->{
            calls.incrementAndGet();assertEquals(ANDROID_INFO,headers.get("X-MMe-Client-Info"));
            return new AppleAuthenticationClient.Reply(503,"<html>synthetic edge rejection</html>".getBytes(java.nio.charset.StandardCharsets.UTF_8));
        };
        char[] password=((String)f.get("password")).toCharArray();
        try(var c=new AppleAuthenticationClient(this::headers,exchange,()->0,random(f))) {
            var failure=assertThrows(AppleAuthenticationClient.Failure.class,()->c.login((String)f.get("username"),password));
            assertEquals(503,failure.httpStatus);assertNull(failure.appleCode);
            assertEquals(AppleAuthenticationClient.Operation.SRP_INIT,failure.operation);assertEquals(1,calls.get());
            assertArrayEquals(new char[password.length],password);assertFalse(failure.getMessage().contains("synthetic"));
        }
        var server=new Server(f);
        try(var c=new AppleAuthenticationClient(this::headers,(endpoint,headers,body)-> {
            if(AppleAuthenticationPlist.decode(body).get("Request") instanceof Map<?,?> request && "complete".equals(request.get("o")))
                return new AppleAuthenticationClient.Reply(503,new byte[0]);
            return server.execute(endpoint,headers,body);
        },()->0,random(f))) {
            var failure=assertThrows(AppleAuthenticationClient.Failure.class,()->c.login((String)f.get("username"),((String)f.get("password")).toCharArray()));
            assertEquals(AppleAuthenticationClient.Operation.SRP_COMPLETE,failure.operation);assertNull(failure.appleCode);
        }
    }
    @Test public void oneDeviceProofSnapshotIsUsedForTheWholeSrpExchange() throws Exception {
        var f=fixture();var server=new Server(f);var generations=new java.util.concurrent.atomic.AtomicInteger();
        AppleAuthenticationClient.Anisette source=()->{var value=headers();value.put("X-Apple-I-MD","synthetic-"+generations.incrementAndGet());return value;};
        try(var c=new AppleAuthenticationClient(source,server,()->0,random(f))) {
            assertEquals(AppleAuthenticationClient.State.AUTHENTICATED,c.login((String)f.get("username"),((String)f.get("password")).toCharArray()));
            assertEquals(1,generations.get());assertEquals(2,server.gsaCalls);
        }
    }
    @Test public void localDeviceProbeStopsAfterInitAndCannotSendAPasswordProof() throws Exception {
        var calls=new java.util.concurrent.atomic.AtomicInteger();
        var result=AppleAuthenticationClient.probeLocalDevice(this::headers,(endpoint,headers,body)->{
            assertEquals(1,calls.incrementAndGet());assertEquals(AppleAuthenticationClient.Endpoint.GSA,endpoint);
            var request=(Map<?,?>)AppleAuthenticationPlist.decode(body).get("Request");
            assertEquals("init",request.get("o"));assertEquals("apple-watch-bridge-probe@example.invalid",request.get("u"));
            assertFalse(request.containsKey("M1"));assertFalse(request.containsKey("password"));
            return reply(200,Map.of("Status",Map.of("ec",-20101L)));
        });
        assertEquals("DEVICE_INIT_ACCOUNT_CHECK",result);assertEquals(1,calls.get());
    }
    @Test public void incompleteLocalAnisetteAndRedirectsCannotTriggerAnotherCredentialRequest() throws Exception {
        var f=fixture();var server=new Server(f);char[] password="synthetic-password".toCharArray();
        try(var c=new AppleAuthenticationClient(Map::of,server,()->0,random(f))) {
            assertThrows(IOException.class,()->c.login("synthetic@example.invalid",password));assertEquals(0,server.calls);assertArrayEquals(new char[password.length],password);
        }
        try(var c=new AppleAuthenticationClient(this::headers,(endpoint,headers,body)->new AppleAuthenticationClient.Reply(302,new byte[0]),()->0,random(f))) {
            var e=assertThrows(AppleAuthenticationClient.Failure.class,()->c.login("synthetic@example.invalid","synthetic".toCharArray()));assertEquals(302,e.httpStatus);
        }
    }
}
