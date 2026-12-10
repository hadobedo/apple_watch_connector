package dev.applewatchandroid.bridge;

import org.junit.Test;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.atomic.AtomicLong;
import static org.junit.Assert.*;

public class AppleTrustAuthorizationTest {
    private final AppleAuthenticationClientTest auth=new AppleAuthenticationClientTest();
    private Map<String,String> headers(){var result=new HashMap<>(auth.headers());result.put("X-Mme-Device-Id","00000000-0000-4000-8000-000000000001");return result;}
    private AppleAccountCredentials saved(Map<String,Object> fixture,String id){return AppleAccountCredentials.verified((String)fixture.get("username"),id,"synthetic-old-pet",Map.of());}
    private static AppleAuthenticationClient.Reply plist(Map<String,?> values){return new AppleAuthenticationClient.Reply(200,AppleAuthenticationPlist.encode(values));}
    private final class Recovery implements AppleTrustRecoveryRead.Exchange {
        int calls;boolean refuse;
        public AppleAuthenticationClient.Reply post(String url,Map<String,String> headers,byte[] body)throws IOException {
            int step=calls++;
            if(step==0) {
                assertEquals("synthetic-pet",AppleAuthenticationPlist.decode(body).get("password"));
                if(refuse)return plist(Map.of("status",1L,"localizedError","UNAUTHORIZED"));
                return plist(Map.of("status",0L,"dsid","synthetic-dsid","delegates",Map.of("com.apple.mobileme",Map.of("status",0L,
                        "service-data",Map.of("tokens",Map.of("cloudKitToken","synthetic-cloud","mmeAuthToken","synthetic-mme"))))));
            }
            if(step==1)return new AppleAuthenticationClient.Reply(200,("{\"cloudKitUserId\":\"synthetic\",\"cloudKitDatabaseUrl\":\"https://p12-ckdatabase.icloud.com/private\",\"cloudKitCodeGatewayUrl\":\"https://gateway.icloud.com/code\"}").getBytes(StandardCharsets.UTF_8));
            if(step==2) {
                try(var input=getClass().getResourceAsStream("/accounts/cloudkit-viable-ios17-responseWire.bin")) {
                    byte[] wire=input.readAllBytes();var out=new ByteArrayOutputStream();int value=wire.length;
                    do{int part=value&127;value>>>=7;out.write(part|(value!=0?128:0));}while(value!=0);out.writeBytes(wire);
                    return new AppleAuthenticationClient.Reply(200,out.toByteArray());
                }
            }
            if(step==3)return plist(Map.of("success",true,"metadataList",List.of(Map.of("label","synthetic-record","metadata",AppleBinaryPropertyList.encode(Map.of("bottleID","synthetic-bottle"))))));
            throw new AssertionError("Unexpected recovery retry");
        }
    }
    @Test public void freshVerifiedLoginImmediatelyFeedsRecoveryWithoutReplacingSavedAccount()throws Exception {
        var fixture=auth.fixture();var server=auth.new Server(fixture);var recovery=new Recovery();char[] password=((String)fixture.get("password")).toCharArray();
        try(var saved=saved(fixture,"synthetic-account");var flow=new AppleTrustAuthorization(saved,this::headers,server,recovery,()->0,auth.random(fixture))) {
            byte[] before=saved.encode();var result=flow.start(password);
            assertEquals(1,result.recoverableRecords());assertEquals(4,recovery.calls);assertEquals(2,server.gsaCalls);
            assertArrayEquals(new char[password.length],password);assertArrayEquals(before,saved.encode());
            assertThrows(IllegalStateException.class,()->flow.start("unused-after-finish".toCharArray()));assertEquals(4,recovery.calls);assertEquals(2,server.gsaCalls);
        }
    }
    @Test public void twoFactorMustFinishBeforeAnyRecoveryRequestAndCodeIsConsumed()throws Exception {
        var fixture=auth.fixture();var server=auth.new Server(fixture);server.challenge2fa=true;var recovery=new Recovery();
        char[] password=((String)fixture.get("password")).toCharArray(),code="123456".toCharArray();
        try(var saved=saved(fixture,"synthetic-account");var flow=new AppleTrustAuthorization(saved,this::headers,server,recovery,()->0,auth.random(fixture))) {
            assertNull(flow.start(password));assertEquals(0,recovery.calls);assertArrayEquals(new char[password.length],password);
            flow.requestCode();assertEquals(0,recovery.calls);assertEquals(1,flow.verify(code).recoverableRecords());
            assertArrayEquals(new char[6],code);assertEquals(4,server.gsaCalls);assertEquals("synthetic-old-pet",saved.passwordEquivalentToken());
        }
    }
    @Test public void verifiedForeignAccountCannotReachRecovery()throws Exception {
        var fixture=auth.fixture();var server=auth.new Server(fixture);var recovery=new Recovery();
        try(var saved=saved(fixture,"different-account");var flow=new AppleTrustAuthorization(saved,this::headers,server,recovery,()->0,auth.random(fixture))) {
            byte[] before=saved.encode();assertThrows(SecurityException.class,()->flow.start(((String)fixture.get("password")).toCharArray()));
            assertEquals(0,recovery.calls);assertArrayEquals(before,saved.encode());
        }
    }
    @Test public void invalidServerProofDoesNotReleaseFreshOrSavedPetToRecovery()throws Exception {
        var fixture=auth.fixture();var server=auth.new Server(fixture);server.badProof=true;var recovery=new Recovery();char[] password=((String)fixture.get("password")).toCharArray();
        try(var saved=saved(fixture,"synthetic-account");var flow=new AppleTrustAuthorization(saved,this::headers,server,recovery,()->0,auth.random(fixture))) {
            assertThrows(SecurityException.class,()->flow.start(password));assertEquals(0,recovery.calls);assertArrayEquals(new char[password.length],password);
        }
    }
    @Test public void cancellationOrExpiryConsumesCodeWithoutRecoveryAndPreservesAccount()throws Exception {
        for(boolean expire:List.of(false,true)) {
            var fixture=auth.fixture();var server=auth.new Server(fixture);server.challenge2fa=true;var recovery=new Recovery();var elapsed=new AtomicLong();
            try(var saved=saved(fixture,"synthetic-account");var flow=new AppleTrustAuthorization(saved,this::headers,server,recovery,elapsed::get,auth.random(fixture))) {
                byte[] before=saved.encode();assertNull(flow.start(((String)fixture.get("password")).toCharArray()));
                if(expire)elapsed.set(300_000);else flow.close();char[] code="123456".toCharArray();
                assertThrows(IllegalStateException.class,()->flow.verify(code));assertArrayEquals(new char[6],code);
                assertEquals(0,recovery.calls);assertArrayEquals(before,saved.encode());
            }
        }
    }
    @Test public void delegateRefusalIsSingleAttemptAndNeverFallsBackToStoredCredentials()throws Exception {
        var fixture=auth.fixture();var server=auth.new Server(fixture);var recovery=new Recovery();recovery.refuse=true;
        try(var saved=saved(fixture,"synthetic-account");var flow=new AppleTrustAuthorization(saved,this::headers,server,recovery,()->0,auth.random(fixture))) {
            byte[] before=saved.encode();var error=assertThrows(AppleTrustRecoveryRead.Failure.class,()->flow.start(((String)fixture.get("password")).toCharArray()));
            assertEquals(AppleTrustRecoveryRead.Stage.DELEGATE,error.stage);assertEquals(Long.valueOf(1),error.serverCode);
            assertTrue(error.unauthorized);
            assertEquals(1,recovery.calls);assertEquals(2,server.gsaCalls);assertArrayEquals(before,saved.encode());
        }
    }
}
