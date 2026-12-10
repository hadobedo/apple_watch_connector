package dev.applewatchandroid.bridge;

import org.junit.Test;
import java.io.IOException;
import java.util.*;
import okhttp3.*;
import static org.junit.Assert.*;

public class AppleAuthenticationHttpsTest {
    private Map<String,Object> bag() {
        var urls=new LinkedHashMap<String,Object>();
        for(var e:AppleAuthenticationClient.Endpoint.values())urls.put(e.bagKey,"https://"+(e==AppleAuthenticationClient.Endpoint.VERIFY_CODE?"gsa":"gsd")+".apple.com"+e.path);
        return Map.of("urls",urls);
    }
    private Response response(Request request,int status,byte[] body) {
        return new Response.Builder().request(request).protocol(Protocol.HTTP_1_1).code(status).message("Synthetic")
                .body(ResponseBody.create(body,MediaType.get("text/x-xml-plist"))).build();
    }
    @Test public void currentAppleBagRoutesSrpAndCodeChecksUnderTheSameAndroidClaim() throws Exception {
        var requests=new ArrayList<Request>();
        var client=new OkHttpClient.Builder().addInterceptor(chain->{
            var request=chain.request();requests.add(request);
            return response(request,200,request.url().encodedPath().endsWith("/lookup")?AppleAuthenticationPlist.encode(bag()):new byte[0]);
        }).build();
        var http=new AppleAuthenticationHttps(client);
        var info=AppleAuthenticationProfile.clientInfo("OnePlus test","16","TEST");
        var headers=Map.of("User-Agent",AppleAuthenticationProfile.USER_AGENT,"X-MMe-Client-Info",info,
                "X-Apple-I-MD","synthetic-private-otp","Content-Type",AppleAuthenticationProfile.CONTENT_TYPE);
        try(var reply=http.execute(AppleAuthenticationClient.Endpoint.GSA,headers,AppleAuthenticationPlist.encode(Map.of("Request",Map.of("o","init"))))){assertEquals(200,reply.status);}
        try(var reply=http.execute(AppleAuthenticationClient.Endpoint.VERIFY_CODE,headers,null)){assertEquals(200,reply.status);}
        assertEquals(3,requests.size());assertEquals("GET",requests.get(0).method());assertNull(requests.get(0).header("X-Apple-I-MD"));
        assertEquals("gsd.apple.com",requests.get(1).url().host());assertEquals("POST",requests.get(1).method());
        assertEquals("text/xml",requests.get(1).body().contentType().toString());
        assertEquals("gsa.apple.com",requests.get(2).url().host());assertEquals("GET",requests.get(2).method());
        for(var request:requests){assertEquals(info,request.header("X-MMe-Client-Info"));assertEquals("close",request.header("Connection"));}
    }
    @SuppressWarnings("unchecked") @Test public void bagCannotRedirectCredentialsToOtherHostsOrPaths() throws Exception {
        for(String url:List.of("http://gsd.apple.com/grandslam/GsService2","https://example.invalid/grandslam/GsService2",
                "https://gsd.apple.com.example.invalid/grandslam/GsService2","https://user:pass@gsd.apple.com/grandslam/GsService2",
                "https://gsd.apple.com:444/grandslam/GsService2","https://gsd.apple.com/other","https://gsd.apple.com/grandslam/GsService2?query=1")) {
            var map=new LinkedHashMap<>((Map<String,Object>)bag().get("urls"));map.put("gsService",url);
            assertThrows(IOException.class,()->AppleAuthenticationHttps.endpointUrls(Map.of("urls",map)));
        }
        assertThrows(IOException.class,()->AppleAuthenticationHttps.endpointUrls(Map.of()));
    }
    @Test public void preparedAndroidBagIsReusedForDeveloperClaimWithoutAnotherLookup() throws Exception {
        var requests=new ArrayList<Request>();
        var client=new OkHttpClient.Builder().addInterceptor(chain->{
            var request=chain.request();requests.add(request);
            return response(request,200,request.url().encodedPath().endsWith("/lookup")?AppleAuthenticationPlist.encode(bag()):new byte[0]);
        }).build();
        var http=new AppleAuthenticationHttps(client);
        var androidInfo=AppleAuthenticationProfile.clientInfo("OnePlus test","16","TEST");
        var headers=Map.of("User-Agent",AppleAuthenticationProfile.USER_AGENT,"X-MMe-Client-Info",androidInfo,
                "X-Apple-I-MD","synthetic-private-otp");
        http.prepare(headers);
        assertEquals(1,requests.size());assertNull(requests.get(0).body());
        assertEquals(androidInfo,requests.get(0).header("X-MMe-Client-Info"));
        assertNull(requests.get(0).header("X-Apple-I-MD"));
        var developer=new LinkedHashMap<>(headers);developer.put("X-MMe-Client-Info",AppleDeveloperTokens.CLIENT_INFO);
        try(var reply=http.execute(AppleAuthenticationClient.Endpoint.GSA,developer,new byte[]{1})){assertEquals(200,reply.status);}
        assertEquals(2,requests.size());assertEquals("POST",requests.get(1).method());
        assertEquals("gsd.apple.com",requests.get(1).url().host());
        assertEquals(AppleDeveloperTokens.CLIENT_INFO,requests.get(1).header("X-MMe-Client-Info"));
        assertEquals(androidInfo,headers.get("X-MMe-Client-Info"));
    }
    @Test public void rejectedLookupCannotSendAnAuthenticationBody() throws Exception {
        var requests=new ArrayList<Request>();
        var client=new OkHttpClient.Builder().followRedirects(false).addInterceptor(chain->{requests.add(chain.request());return response(chain.request(),503,new byte[0]);}).build();
        var http=new AppleAuthenticationHttps(client);
        var failure=assertThrows(AppleAuthenticationClient.Failure.class,()->http.execute(AppleAuthenticationClient.Endpoint.GSA,
                Map.of("User-Agent",AppleAuthenticationProfile.USER_AGENT,"X-MMe-Client-Info",AppleAuthenticationProfile.clientInfo("Test","16","TEST")),new byte[]{1}));
        assertEquals(AppleAuthenticationClient.Operation.LOOKUP,failure.operation);assertEquals(503,failure.httpStatus);
        assertEquals(1,requests.size());assertEquals("GET",requests.get(0).method());assertNull(requests.get(0).body());
    }
}
