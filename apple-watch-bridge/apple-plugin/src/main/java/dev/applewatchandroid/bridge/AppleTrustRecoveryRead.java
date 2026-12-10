package dev.applewatchandroid.bridge;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.TimeUnit;
import java.util.zip.GZIPOutputStream;
import okhttp3.*;

/** Read-only eligibility check. Does not recover keys, attempt passcodes, join or reset trust. */
final class AppleTrustRecoveryRead {
    private static final int MAX=2*1024*1024;
    private static final String CONTAINER="com.apple.security.keychain",BUNDLE="com.apple.security.cuttlefish";
    private static final String DELEGATE="https://setup.icloud.com/setup/iosbuddy/loginDelegates";
    private static final String INIT="https://gateway.icloud.com/setup/setup/ck/v1/ckAppInit?container="+CONTAINER;
    enum Stage { DELEGATE, CONTAINER, VIABLE_BOTTLES, ESCROW }
    enum Kind { REFUSED, IO, RESPONSE }
    record Result(int viableBottles,int partialBottles,int escrowRecords,int recoverableRecords,int unreadableRecords) { }
    static final class Failure extends IOException {
        final Stage stage;final int httpStatus;final Long serverCode;final boolean unauthorized;
        final Kind kind;final String field,exceptionClass,responseFormat,decodeIssue;final int responseBytes;
        Failure(Stage stage,int httpStatus,Long serverCode){this(stage,httpStatus,serverCode,false);}
        Failure(Stage stage,int httpStatus,Long serverCode,boolean unauthorized){
            this(stage,httpStatus,serverCode,unauthorized,Kind.REFUSED,null,null,"UNKNOWN",0,null);
        }
        Failure(Stage stage,int httpStatus,Long serverCode,boolean unauthorized,Kind kind,String field,String exceptionClass,String responseFormat,int responseBytes,String decodeIssue){
            super("Encrypted-data recovery check failed");this.stage=stage;this.httpStatus=httpStatus;this.serverCode=serverCode;this.unauthorized=unauthorized;
            this.kind=kind;this.field=field;this.exceptionClass=exceptionClass;this.responseFormat=responseFormat;this.responseBytes=responseBytes;this.decodeIssue=decodeIssue;
        }
    }
    interface Exchange { AppleAuthenticationClient.Reply post(String url,Map<String,String> headers,byte[] body)throws IOException; }
    static Exchange https() {
        var client=new OkHttpClient.Builder().connectTimeout(10,TimeUnit.SECONDS).readTimeout(15,TimeUnit.SECONDS)
                .callTimeout(20,TimeUnit.SECONDS).followRedirects(false).followSslRedirects(false)
                .retryOnConnectionFailure(false).connectionPool(new ConnectionPool(0,1,TimeUnit.SECONDS)).build();
        return (url,headers,body)->{
            var request=new Request.Builder().url(url);headers.forEach(request::header);
            request.header("Connection","close").post(RequestBody.create(body,MediaType.get(headers.get("Content-Type"))));
            try(var response=client.newCall(request.build()).execute()) {
                if(response.body()==null || response.body().contentLength()>MAX)throw new IOException("Invalid recovery response size");
                byte[] bytes=response.body().byteStream().readNBytes(MAX+1);
                if(bytes.length>MAX){Arrays.fill(bytes,(byte)0);throw new IOException("Invalid recovery response size");}
                return new AppleAuthenticationClient.Reply(response.code(),bytes);
            }
        };
    }
    static Result check(AppleAccountCredentials account,AppleAuthenticationClient.Anisette anisette,Exchange exchange)throws IOException {
        Map<String,Object> delegate=null,listing=null;byte[] body=null;Stage stage=Stage.DELEGATE;
        int[] responseStatus={0},responseBytes={0};String[] responseFormat={"NONE"};
        Exchange observed=(url,http,request)->{
            responseStatus[0]=0;responseBytes[0]=0;responseFormat[0]="NONE";
            var reply=exchange.post(url,http,request);responseStatus[0]=reply.status;
            responseBytes[0]=reply.body().length;responseFormat[0]=format(reply.body());return reply;
        };
        try {
            var headers=headers(anisette);String device=text(headers,"X-Mme-Device-Id");
            UUID id=UUID.fromString(device);if(!id.toString().equalsIgnoreCase(device))throw invalid();
            basic(headers,account.username(),account.passwordEquivalentToken());headers.put("X-Apple-ADSID",account.accountIdentifier());
            body=AppleAuthenticationPlist.encode(Map.of("apple-id",account.username(),"password",account.passwordEquivalentToken(),
                    "client-id",UUID.randomUUID().toString().toUpperCase(Locale.ROOT),"delegates",Map.of("com.apple.mobileme",Map.of())));
            delegate=plist(observed,Stage.DELEGATE,DELEGATE,headers,body);wipe(body);body=null;
            if(delegate.containsKey("localizedError") || nonzero(delegate.get("status")))throw new Failure(Stage.DELEGATE,200,number(delegate.get("status")),"UNAUTHORIZED".equals(delegate.get("localizedError")));
            Map<?,?> selected=map(map(delegate,"delegates"),"com.apple.mobileme");
            if(nonzero(selected.get("status")))throw new Failure(Stage.DELEGATE,200,number(selected.get("status")));
            Map<?,?> tokens=map(map(selected,"service-data"),"tokens");
            Object dsidValue=delegate.get("dsid");
            String dsid=dsidValue instanceof Long value && value>0?Long.toString(value):text(delegate,"dsid");
            String cloudToken=text(tokens,"cloudKitToken"),mmeToken=text(tokens,"mmeAuthToken");

            stage=Stage.CONTAINER;
            headers=cloudHeaders(anisette);basic(headers,dsid,mmeToken);headers.put("x-cloudkit-authtoken",cloudToken);
            Map<?,?> info;
            try(var response=observed.post(INIT,headers,new byte[0])) {
                requireSuccess(Stage.CONTAINER,response);
                if(!(BoundedJson.decode(response.body(),MAX) instanceof Map<?,?> value))throw invalid();info=value;
            }
            String user=text(info,"cloudKitUserId"),gateway=codeGateway(text(info,"cloudKitCodeGatewayUrl"));
            String partition=partition(text(info,"cloudKitDatabaseUrl"));
            stage=Stage.VIABLE_BOTTLES;
            headers=cloudHeaders(anisette);headers.put("x-cloudkit-userid",user);headers.put("x-cloudkit-authtoken",cloudToken);
            headers.put("Content-Type","application/x-protobuf; desc=\"https://gateway.icloud.com:443/static/protobuf/CloudDB/CloudDBClient.desc\"; messageType=RequestOperation; delimited=true");
            headers.put("Content-Encoding","gzip");
            byte[] request=viableRequest(device,text(headers,"X-MMe-Client-Info"));
            try(var gzip=new ByteArrayOutputStream()) {
                try(var compressed=new GZIPOutputStream(gzip)){compressed.write(request);}
                body=gzip.toByteArray();
            }finally{wipe(request);}
            Set<String> viable;int partial;
            try(var response=observed.post(gateway+"/api/client/code/invoke",headers,body)) {
                requireSuccess(Stage.VIABLE_BOTTLES,response);
                var decoded=viableResponse(response.body());viable=decoded.labels;partial=decoded.partial;
            }finally{wipe(body);body=null;}

            stage=Stage.ESCROW;
            headers=headers(anisette);basic(headers,account.username(),account.passwordEquivalentToken());
            headers.put("Content-Type","application/x-apple-plst");
            body=AppleAuthenticationPlist.encode(Map.of("command","GETRECORDS","label","com.apple.securebackup.record",
                    "transactionUUID",UUID.randomUUID().toString().toUpperCase(Locale.ROOT),"version",1L,
                    "userActionLabel","Apple Watch Bridge checking encrypted-data recovery options"));
            listing=plist(observed,Stage.ESCROW,"https://p"+partition+"-escrowproxy.icloud.com:443/escrowproxy/api/get_records",headers,body);
            return inventory(viable,partial,listing).result();
        }catch(Failure failure){throw failure;}
        catch(IOException|IllegalArgumentException failure){
            throw new Failure(stage,responseStatus[0],null,false,failure instanceof IOException?Kind.IO:Kind.RESPONSE,
                    failure instanceof SchemaError schema?schema.field:null,
                    failure instanceof SchemaError schema?schema.failureClass:failure.getClass().getSimpleName(),responseFormat[0],responseBytes[0],
                    failure instanceof SchemaError schema?schema.decodeIssue:null);
        }
        finally{wipe(body);IdsMessageProtectionIdentity.wipeValues(delegate);IdsMessageProtectionIdentity.wipeValues(listing);}
    }
    record Inventory(Result result,Map<String,Integer> diagnostics) { }
    static Inventory replay(byte[] viable,byte[] escrow)throws IOException {
        var bottles=viableResponse(viable);Map<String,Object> listing=AppleAuthenticationPlist.decodeBounded(escrow,MAX);
        try{return inventory(bottles.labels,bottles.partial,listing);}
        finally{IdsMessageProtectionIdentity.wipeValues(listing);}
    }
    private static Inventory inventory(Set<String> viable,int partial,Map<String,Object> listing)throws IOException {
        if(Boolean.FALSE.equals(listing.get("success")) || nonzero(listing.get("errorCode")))
            throw new Failure(Stage.ESCROW,200,number(listing.get("errorCode")));
        if(!(listing.get("metadataList") instanceof List<?> records) || records.size()>1024)throw invalid();
        int recoverable=0,unreadable=0;Set<String> seen=new HashSet<>();Map<String,Integer> diagnostics=new TreeMap<>();
        for(Object entry:records) {
            Map<String,Object> metadata=null;byte[] raw=null;String phase="RECORD",label=null;
            try {
                if(!(entry instanceof Map<?,?> record))throw invalid();
                phase="LABEL";label=text(record,"label");if(!seen.add(label))throw invalid();
                if(viable.contains(label))diagnostics.merge("metaMatchedLabels",1,Integer::sum);
                phase="BASE64";Object value=record.get("metadata");
                if(value instanceof byte[])diagnostics.merge("metaBytesValue",1,Integer::sum);
                else if(value instanceof String text) {
                    diagnostics.merge("metaStringValue",1,Integer::sum);
                    if(text.length()>32768)diagnostics.merge("metaLargeString",1,Integer::sum);
                    if(text.chars().anyMatch(c->c=='\r'||c=='\n'||c=='\t'||c==' '))diagnostics.merge("metaFoldedString",1,Integer::sum);
                }else diagnostics.merge("metaOtherValue",1,Integer::sum);
                raw=metadataValue(value);
                phase="SIZE";if(raw.length>256*1024)throw invalid();
                phase="PLIST";metadata=AppleAuthenticationPlist.decodeRecoveryMetadata(raw);
                if(metadata.get("bottleID") instanceof String bottle&&!bottle.isBlank()) {
                    diagnostics.merge("metaBottlePresent",1,Integer::sum);
                    if(viable.contains(label))recoverable++;
                }
            }catch(IllegalArgumentException malformed){
                unreadable++;String reason=phase;
                if("PLIST".equals(phase))reason+="_"+format(raw)+"_"+(malformed instanceof AppleAuthenticationPlist.DecodingException decoding?decoding.reason:"SHAPE");
                diagnostics.merge("metaFailure_"+reason,1,Integer::sum);
                if(label!=null&&viable.contains(label))diagnostics.merge("metaViableUnreadable",1,Integer::sum);
            }
            finally{wipe(raw);IdsMessageProtectionIdentity.wipeValues(metadata);}
        }
        return new Inventory(new Result(viable.size(),partial,records.size(),recoverable,unreadable),Map.copyOf(diagnostics));
    }
    static byte[] metadataValue(Object value) {
        if(value instanceof byte[] bytes)return bytes.clone();
        if(value instanceof String encoded&&!encoded.isBlank()&&encoded.length()<=4*((256*1024+2)/3))return Base64.getDecoder().decode(encoded);
        throw invalid();
    }
    static LinkedHashMap<String,String> headers(AppleAuthenticationClient.Anisette anisette)throws IOException {
        var result=new LinkedHashMap<String,String>(anisette.recoveryHeaders());
        for(var entry:result.entrySet())if(entry.getValue()==null || entry.getValue().length()>32768
                || entry.getValue().indexOf('\r')>=0 || entry.getValue().indexOf('\n')>=0)throw invalid();
        text(result,"X-MMe-Client-Info");text(result,"X-Mme-Device-Id");
        result.put("Content-Type",AppleAuthenticationProfile.CONTENT_TYPE);result.put("Accept","*/*");
        result.put("User-Agent",anisette.userAgent());return result;
    }
    static LinkedHashMap<String,String> cloudHeaders(AppleAuthenticationClient.Anisette anisette)throws IOException {
        var result=headers(anisette);result.put("x-cloudkit-containerid",CONTAINER);result.put("x-cloudkit-bundleid",BUNDLE);
        result.put("x-cloudkit-databasescope","PRIVATE");result.put("x-cloudkit-environment","Production");
        result.put("x-cloudkit-duetpreclearedmode","None");result.put("x-apple-c2-metric-triggers","0");
        for(String key:List.of("x-apple-operation-group-id","x-apple-operation-id","x-apple-request-uuid"))
            result.put(key,UUID.randomUUID().toString().toUpperCase(Locale.ROOT));
        return result;
    }
    static void basic(Map<String,String> headers,String user,String secret) {
        byte[] bytes=(user+":"+secret).getBytes(StandardCharsets.UTF_8);
        try{headers.put("Authorization","Basic "+Base64.getEncoder().encodeToString(bytes));}finally{wipe(bytes);}
    }
    private static Map<String,Object> plist(Exchange exchange,Stage stage,String url,Map<String,String> headers,byte[] body)throws IOException {
        try(var response=exchange.post(url,headers,body)) {
            requireSuccess(stage,response);
            try{return AppleAuthenticationPlist.decodeBounded(response.body(),MAX);}catch(IllegalArgumentException malformed){throw new SchemaError("plist",malformed);}
        }
    }
    private static void requireSuccess(Stage stage,AppleAuthenticationClient.Reply reply)throws Failure {
        if(reply.status<200 || reply.status>=300)throw new Failure(stage,reply.status,null);
    }
    static String codeGateway(String value) {
        HttpUrl url=HttpUrl.parse(value);if(!safe(url) || !Set.of("gateway.icloud.com").contains(url.host())
                && !url.host().matches("p[0-9]+-(ckdatabase|cuttlefish)\\.icloud\\.com"))throw invalid();
        return url.toString().replaceAll("/$","");
    }
    static String partition(String value) {
        HttpUrl url=HttpUrl.parse(value);
        if(!safe(url) || !url.host().matches("p[0-9]{1,3}-ckdatabase\\.icloud\\.com"))throw invalid();
        return url.host().substring(1,url.host().indexOf('-'));
    }
    private static boolean safe(HttpUrl url){return url!=null && url.isHttps() && url.port()==443
            && url.username().isEmpty() && url.password().isEmpty() && url.query()==null && url.fragment()==null;}
    static boolean nonzero(Object value){return value!=null && (!(value instanceof Number n) || n.longValue()!=0);}
    private static Long number(Object value){return value instanceof Number n?n.longValue():null;}
    static Map<?,?> map(Map<?,?> value,String key){if(!(value.get(key) instanceof Map<?,?> result))throw new SchemaError(key);return result;}
    static String text(Map<?,?> value,String key){if(!(value.get(key) instanceof String text) || text.isBlank() || text.length()>32768)throw new SchemaError(key);return text;}
    private static final class SchemaError extends IllegalArgumentException {
        final String field,failureClass,decodeIssue;
        SchemaError(String field){this(field,null);}
        SchemaError(String field,IllegalArgumentException failure){
            super("Invalid recovery response field");this.field=field;
            failureClass=failure instanceof AppleAuthenticationPlist.DecodingException decoding?decoding.failureClass:"SchemaError";
            decodeIssue=failure instanceof AppleAuthenticationPlist.DecodingException decoding?decoding.reason:null;
        }
    }
    private static String format(byte[] bytes) {
        if(bytes.length==0)return "EMPTY";
        if(bytes.length>=3 && bytes[0]==(byte)0xef && bytes[1]==(byte)0xbb && bytes[2]==(byte)0xbf)return "UTF8_BOM";
        if(bytes.length>=2 && (bytes[0]==(byte)0xff && bytes[1]==(byte)0xfe || bytes[0]==(byte)0xfe && bytes[1]==(byte)0xff))return "UTF16_BOM";
        if(bytes.length>=2 && bytes[0]==31 && bytes[1]==(byte)0x8b)return "GZIP";
        int offset=0;while(offset<bytes.length && (bytes[offset]==32 || bytes[offset]==9 || bytes[offset]==10 || bytes[offset]==13))offset++;
        if(offset==bytes.length)return "EMPTY";
        String prefix=new String(bytes,offset,Math.min(16,bytes.length-offset),StandardCharsets.US_ASCII).toLowerCase(Locale.ROOT);
        if(prefix.startsWith("bplist00"))return "BINARY_PLIST";
        if(prefix.startsWith("<html") || prefix.startsWith("<!doctype html"))return "HTML";
        if(bytes[offset]=='{' || bytes[offset]=='[')return "JSON";
        if(bytes[offset]=='<')return "XML";
        return "OTHER";
    }
    private static void wipe(byte[] bytes){if(bytes!=null)Arrays.fill(bytes,(byte)0);}
    private static IllegalArgumentException invalid(){return new IllegalArgumentException("Invalid encrypted-data recovery response");}

    // CKDPRequestOperation / CKDPFunctionInvokeRequest, independently serialized by iOS 17.1.1.
    static byte[] viableRequest(String device,String profile) {
        return functionRequest(device,profile,"fetchViableBottles",new byte[]{8,1,18,0});
    }
    static byte[] functionRequest(String device,String profile,String method,byte[] payload) {
        String[] groups=profile.split("[<>]");
        if(groups.length<4 || groups[1].isBlank())throw invalid();
        String[] os=groups[3].split(";");if(os.length<2 || os[1].isBlank())throw invalid();
        String group=UUID.randomUUID().toString().toUpperCase(Locale.ROOT);
        byte[] identifier=new AppleKeychainWire().text(1,device.toUpperCase(Locale.ROOT)).number(2,2).bytes();
        byte[] header=new AppleKeychainWire().text(2,CONTAINER).text(3,BUNDLE).data(7,identifier).text(8,os[1].strip()).text(9,groups[1])
                .text(10,"com.apple.cloudkit.CloudKitDaemon").text(11,"1970").text(18,"5.0").number(19,1)
                .text(21,"Apple Watch Bridge").text(22,device.replace("-","").toUpperCase(Locale.ROOT))
                .number(23,1).number(25,1).text(26,group).number(29,0).number(34,0).number(35,1).bytes();
        byte[] operation=new AppleKeychainWire().text(1,UUID.randomUUID().toString().toUpperCase(Locale.ROOT)).number(2,1101).number(3,0).number(4,1).bytes();
        byte[] function=new AppleKeychainWire().text(1,"Cuttlefish").text(2,method).data(3,payload).bytes();
        byte[] message=new AppleKeychainWire().data(1,header).data(2,operation).data(1101,function).bytes();
        var framed=new ByteArrayOutputStream();AppleKeychainWire.varint(framed,message.length);framed.writeBytes(message);return framed.toByteArray();
    }
    private record Viable(Set<String> labels,int partial) { }
    static Result responseCounts(byte[] response){var result=viableResponse(response);return new Result(result.labels.size(),result.partial,0,0,0);}
    private static Viable viableResponse(byte[] response) {
        var viable=AppleKeychainWire.fields(functionResponse(response));
        Set<String> labels=new HashSet<>();
        for(Object entry:viable.getOrDefault(1,List.of())) {
            if(!(entry instanceof byte[] bytes))throw invalid();
            byte[] label=AppleKeychainWire.data(AppleKeychainWire.fields(bytes),1);
            if(label.length==0 || label.length>1024)throw invalid();
            String text=new String(label,StandardCharsets.UTF_8);if(!labels.add(text))throw invalid();
        }
        List<Object> partial=viable.getOrDefault(3,List.of());for(Object entry:partial)if(!(entry instanceof byte[]))throw invalid();
        return new Viable(labels,partial.size());
    }
    static byte[] functionResponse(byte[] response) {
        var frame=new AppleKeychainWire(response);long size=frame.varint();if(size!=response.length-frame.offset)throw invalid();
        var decoded=AppleKeychainWire.fields(Arrays.copyOfRange(response,frame.offset,response.length));
        var result=AppleKeychainWire.fields(AppleKeychainWire.data(decoded,3));long code=AppleKeychainWire.number(result,1);
        if(code!=1)throw invalid(); // Partial/indeterminate is not a trustworthy eligibility inventory.
        var operation=AppleKeychainWire.fields(AppleKeychainWire.data(decoded,2));if(AppleKeychainWire.number(operation,2)!=1101)throw invalid();
        var function=AppleKeychainWire.fields(AppleKeychainWire.data(decoded,1101));return AppleKeychainWire.data(function,1);
    }
}
