package dev.applewatchandroid.bridge;

import java.io.*;
import java.util.*;
import java.util.concurrent.TimeUnit;
import okhttp3.*;

/** System-verified Apple TLS. Resolves Apple's current URLs without redirects, retries or wire logs. */
final class AppleAuthenticationHttps implements AppleAuthenticationClient.Exchange {
    private static final int MAX=512*1024;
    private static final String LOOKUP="https://gsa.apple.com/grandslam/GsService2/lookup";
    private final OkHttpClient client;
    private Map<AppleAuthenticationClient.Endpoint,HttpUrl> urls;
    AppleAuthenticationHttps() {
        this(new OkHttpClient.Builder()
                .connectTimeout(10,TimeUnit.SECONDS).readTimeout(15,TimeUnit.SECONDS).callTimeout(20,TimeUnit.SECONDS)
                .followRedirects(false).followSslRedirects(false).retryOnConnectionFailure(false)
                .protocols(List.of(Protocol.HTTP_1_1)).connectionPool(new ConnectionPool(0,1,TimeUnit.SECONDS)).build());
    }
    AppleAuthenticationHttps(OkHttpClient client){this.client=client;}
    /** Resolve the URL bag using the original login profile before a service-specific claim. */
    synchronized void prepare(Map<String,String> headers) throws IOException {
        if(urls==null) {
            var lookup=new Request.Builder().url(LOOKUP).header("Connection","close")
                    .header("User-Agent",headers.get("User-Agent"))
                    .header("X-MMe-Client-Info",headers.get("X-MMe-Client-Info"))
                    .header("Content-Type",AppleAuthenticationProfile.CONTENT_TYPE).header("Accept","text/x-xml-plist");
            try(var reply=send(lookup.build())) {
                if(reply.status<200 || reply.status>=300)throw new AppleAuthenticationClient.Failure(reply.status,null,AppleAuthenticationClient.Operation.LOOKUP);
                urls=endpointUrls(AppleAuthenticationPlist.decode(reply.body()));
            }
        }
    }
    public synchronized AppleAuthenticationClient.Reply execute(AppleAuthenticationClient.Endpoint endpoint,
            Map<String,String> headers,byte[] body) throws IOException {
        prepare(headers);
        var request=new Request.Builder().url(urls.get(endpoint));headers.forEach(request::header);
        request.header("Connection","close");
        if(endpoint==AppleAuthenticationClient.Endpoint.GSA) {
            if(body==null || body.length>MAX)throw new IllegalArgumentException("Invalid Apple authentication request body");
            request.post(RequestBody.create(body,MediaType.get(AppleAuthenticationProfile.CONTENT_TYPE)));
        } else {
            if(body!=null)throw new IllegalArgumentException("Unexpected Apple verification request body");
            request.get();
        }
        return send(request.build());
    }
    static Map<AppleAuthenticationClient.Endpoint,HttpUrl> endpointUrls(Map<String,Object> envelope) throws IOException {
        if(!(envelope.get("urls") instanceof Map<?,?> bag))throw new IOException("Apple authentication URL bag is missing");
        var result=new EnumMap<AppleAuthenticationClient.Endpoint,HttpUrl>(AppleAuthenticationClient.Endpoint.class);
        for(var endpoint:AppleAuthenticationClient.Endpoint.values()) {
            if(!(bag.get(endpoint.bagKey) instanceof String value))throw new IOException("Apple authentication endpoint is missing");
            HttpUrl url=HttpUrl.parse(value);
            if(url==null || !url.isHttps() || !Set.of("gsa.apple.com","gsd.apple.com").contains(url.host())
                    || url.port()!=443 || !url.username().isEmpty() || !url.password().isEmpty()
                    || url.query()!=null || url.fragment()!=null || !endpoint.path.equals(url.encodedPath()))
                throw new IOException("Apple authentication endpoint is invalid");
            result.put(endpoint,url);
        }
        return result;
    }
    private AppleAuthenticationClient.Reply send(Request request) throws IOException {
        try(Response response=client.newCall(request).execute()) {
            if(response.body()==null)throw new IOException("Empty Apple authentication response");
            if(response.body().contentLength()>MAX)throw new IOException("Apple authentication response exceeded limit");
            try(InputStream input=response.body().byteStream();var output=new ByteArrayOutputStream()) {
                byte[] buffer=new byte[8192];int count;
                while((count=input.read(buffer))!=-1) {
                    if(output.size()+count>MAX)throw new IOException("Apple authentication response exceeded limit");
                    output.write(buffer,0,count);
                }
                return new AppleAuthenticationClient.Reply(response.code(),output.toByteArray());
            }
        }
    }
}
