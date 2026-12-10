package dev.applewatchandroid.bridge;

import static org.junit.Assert.*;
import java.security.KeyPairGenerator;
import java.util.*;
import okhttp3.*;
import org.junit.Test;

public final class WatchAppProvisioningTest {
    @Test public void registrationNamesOnlyUseAppleAllowedCharactersAndAreBounded() {
        assertEquals("AWC com example awcprobe",WatchAppProvisioning.registrationName("com.example.awcprobe"));
        for(String bundle:List.of("com.example.test-name", "x".repeat(255))) {
            String name=WatchAppProvisioning.registrationName(bundle);assertTrue(name.matches("[A-Za-z0-9 ]{1,50}"));
            assertEquals(name.strip(),name);
        }
    }
    @Test public void certificateQuotaRefusalNeverRevokesAnExistingCertificate() throws Exception {
        var operations=new ArrayList<String>();boolean[] attempted={false},rejected={false};
        var http=new OkHttpClient.Builder().followRedirects(false).followSslRedirects(false).retryOnConnectionFailure(false)
            .addInterceptor(chain->{
                String path=chain.request().url().encodedPath();operations.add(path);
                Map<String,Object> value;
                if(path.contains("listDevices"))value=Map.of("resultCode",0,"devices",List.of(Map.of("deviceNumber","0123456789abcdef0123456789abcdef01234567")));
                else if(path.contains("listAllDevelopmentCerts"))value=Map.of("resultCode",0,"certificates",List.of());
                else if(path.contains("submitDevelopmentCSR"))value=Map.of("resultCode",7460);
                else throw new AssertionError("Unexpected account mutation: "+path);
                return new Response.Builder().request(chain.request()).protocol(Protocol.HTTP_1_1).code(200).message("Synthetic")
                    .body(ResponseBody.create(AppleAuthenticationPlist.encode(value),MediaType.get("text/x-xml-plist"))).build();
            }).build();
        var generator=KeyPairGenerator.getInstance("RSA");generator.initialize(2048);var identity=generator.generateKeyPair();
        try(var portal=new AppleDeveloperPortal("synthetic-account","synthetic-token".toCharArray(),System.currentTimeMillis()/1000+60,Map::of,http,()->System.currentTimeMillis()/1000)) {
            var failure=assertThrows(AppleDeveloperPortal.Failure.class,()->WatchAppProvisioning.provision(portal,"TESTTEAM01","0123456789abcdef0123456789abcdef01234567",
                "dev.example.probe",identity,UUID.randomUUID().toString(),()->attempted[0]=true,()->rejected[0]=true,stage->{}));
            assertEquals(Long.valueOf(7460),failure.appleCode);assertTrue(attempted[0]);assertTrue(rejected[0]);assertEquals(4,operations.size());
            assertTrue(operations.stream().noneMatch(path->path.contains("revoke")));
        }
    }
}
