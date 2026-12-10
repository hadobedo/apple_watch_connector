package dev.applewatchandroid.bridge;

import org.junit.Test;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.zip.GZIPInputStream;
import static org.junit.Assert.*;

public class AppleKeychainCloudSessionTest {
    private static final String TX="00000000-0000-4000-8000-000000000001";
    private static final String PROFILE="<synthetic-model> <macOS;13.1;synthetic-build> <synthetic-recovery>";
    private static AppleAccountCredentials account(){return AppleAccountCredentials.verified("synthetic@example.invalid","synthetic-alt","synthetic-pet",Map.of());}
    private static final AppleAuthenticationClient.Anisette PROOF=new AppleAuthenticationClient.Anisette() {
        public Map<String,String> headers(){throw new AssertionError("Wrong application profile");}
        public Map<String,String> recoveryHeaders(){return Map.of("X-Mme-Device-Id",TX,"X-MMe-Client-Info",PROFILE,"X-Apple-I-MD","synthetic-proof");}
        public Map<String,String> escrowHeaders(){return Map.of("X-Mme-Device-Id",TX,"X-MMe-Client-Info","synthetic-escrow","X-Apple-I-MD","synthetic-proof");}
        public String userAgent(){return "synthetic-akd";}
        public String escrowUserAgent(){return "synthetic-sbd";}
    };
    private static AppleAuthenticationClient.Reply plist(int status,Map<String,?> values){return new AppleAuthenticationClient.Reply(status,AppleAuthenticationPlist.encode(values));}
    private static AppleAuthenticationClient.Reply setup(int step) {
        return switch(step) {
            case 0 -> plist(200,Map.of("dsid",1234567890123456L,"delegates",Map.of("com.apple.mobileme",Map.of("service-data",Map.of("tokens",Map.of("cloudKitToken","synthetic-cloud","mmeAuthToken","synthetic-mme"))))));
            case 1 -> new AppleAuthenticationClient.Reply(200,"{\"cloudKitUserId\":\"synthetic-user\",\"cloudKitDatabaseUrl\":\"https://p12-ckdatabase.icloud.com/private\",\"cloudKitCodeGatewayUrl\":\"https://gateway.icloud.com/code\"}".getBytes(StandardCharsets.UTF_8));
            default -> throw new AssertionError("Unexpected request");
        };
    }
    @Test public void oneRecoveryUsesFreshPetSelectedProfileAndEchoedIdentityWithoutTrustWrites()throws Exception {
        int[] calls={0};List<byte[]> sent=new ArrayList<>();
        try(var account=account();var cloud=new AppleKeychainCloudSession(account,PROOF,(url,http,body)->{
            sent.add(body);int step=calls[0]++;
            if(step<2){assertEquals(PROFILE,http.get("X-MMe-Client-Info"));return setup(step);}
            assertEquals("synthetic-escrow",http.get("X-MMe-Client-Info"));assertEquals("synthetic-sbd",http.get("User-Agent"));
            assertEquals("application/x-apple-plst",http.get("Content-Type"));
            assertEquals("synthetic@example.invalid:synthetic-pet",new String(Base64.getDecoder().decode(http.get("Authorization").substring(6)),StandardCharsets.UTF_8));
            var values=AppleAuthenticationPlist.decode(body);assertEquals(TX,values.get("transactionUUID"));assertEquals("synthetic-label",values.get("label"));
            assertEquals(List.of(101L,102L,103L,500L),values.get("baseRootCertVersions"));assertEquals(values.get("baseRootCertVersions"),values.get("trustedRootCertVersions"));
            assertFalse(values.containsKey("passcode"));assertFalse(values.containsKey("password"));
            assertArrayEquals(new byte[]{1,2,3},Base64.getDecoder().decode((String)values.get("blob")));
            if(step==2){assertTrue(url.endsWith("/srp_init"));assertEquals("SRP_INIT",values.get("command"));return plist(200,Map.of("dsid","synthetic-srp-dsid","respBlob",new byte[]{4}));}
            assertEquals(3,step);assertTrue(url.endsWith("/recover"));assertEquals("RECOVER",values.get("command"));assertEquals("synthetic-srp-dsid",values.get("dsid"));return plist(200,Map.of("respBlob",new byte[]{5}));
        },()->0)) {
            assertEquals(List.of("synthetic-alt","1234567890123456"),cloud.accountSalts());
            var init=cloud.srpInit("synthetic-label",new byte[]{1,2,3},TX);
            cloud.recover("synthetic-label",new byte[]{1,2,3},TX,(String)init.get("dsid"));
        }
        assertEquals(4,calls[0]);for(byte[] bytes:sent)assertArrayEquals(new byte[bytes.length],bytes);
    }
    @Test public void refusalKeepsNumericStatusAndNeverRetries()throws Exception {
        int[] calls={0};
        try(var account=account();var cloud=new AppleKeychainCloudSession(account,PROOF,(url,http,body)->{
            int step=calls[0]++;return step<2?setup(step):plist(409,Map.of("status",-6015L));
        },()->0)) {
            var failure=assertThrows(AppleKeychainCloudSession.Failure.class,()->cloud.recover("synthetic-label",new byte[]{1},TX,"synthetic-dsid"));
            assertEquals(AppleKeychainCloudSession.Stage.RECOVER,failure.stage);assertEquals(409,failure.httpStatus);assertEquals(Long.valueOf(-6015),failure.serverCode);
        }
        assertEquals(3,calls[0]);
    }
    @Test public void deadlinePreventsNewNetworkRequestButAllowsInflightReply()throws Exception {
        long[] elapsed={0};int[] calls={0};
        try(var account=account();var cloud=new AppleKeychainCloudSession(account,PROOF,(url,http,body)->{
            int step=calls[0]++;if(step<2)return setup(step);elapsed[0]=240001;return plist(200,Map.of("success",true));
        },()->elapsed[0])) {
            assertNotNull(cloud.records());assertTrue(cloud.expired());
            assertThrows(IllegalStateException.class,cloud::records);assertEquals(3,calls[0]);
        }
    }
    @Test public void directoryContinuesThroughUnknownChangesUntilEmptyPage()throws Exception {
        int[] calls={0};var fixture=AppleRecoveryOptionsTest.fixture();
        try(var account=account();var cloud=new AppleKeychainCloudSession(account,PROOF,(url,http,body)->{
            int step=calls[0]++;if(step<2)return setup(step);
            assertFalse(http.containsKey("Authorization"));byte[] raw;
            try(var gzip=new GZIPInputStream(new ByteArrayInputStream(body))){raw=gzip.readAllBytes();}
            assertTrue(new String(raw,StandardCharsets.ISO_8859_1).contains("fetchChanges"));
            var changes=new AppleKeychainWire().text(1,"synthetic-token-"+step);
            if(step==2)changes.data(2,new AppleKeychainWire().data(91,new byte[]{1}).bytes());
            else if(step==3)changes.data(2,new AppleKeychainWire().data(3,AppleRecoveryOptionsTest.bytes(fixture,"peerWire")).bytes());
            else assertEquals(4,step);
            return new AppleAuthenticationClient.Reply(200,AppleRecoveryOptionsTest.functionReply(new AppleKeychainWire().data(1,changes.bytes()).bytes()));
        },()->0);var directory=cloud.directory()) {assertEquals(1,directory.size());}
        assertEquals(5,calls[0]);
    }
}
