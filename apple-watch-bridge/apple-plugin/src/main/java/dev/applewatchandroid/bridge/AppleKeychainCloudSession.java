package dev.applewatchandroid.bridge;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.function.LongSupplier;
import java.util.zip.GZIPOutputStream;

/** Short-lived fresh-account access for read-only recovery. Never joins, resets, enrolls or deletes. */
final class AppleKeychainCloudSession implements AutoCloseable {
    enum Stage { DELEGATE, CONTAINER, VIABLE_BOTTLES, PEERS, RECORDS, SRP_INIT, RECOVER }
    static final class Failure extends IOException {
        final Stage stage;final int httpStatus;final Long serverCode;
        Failure(Stage stage,int httpStatus,Long serverCode){super("Apple recovery request failed during "+stage.name());this.stage=stage;this.httpStatus=httpStatus;this.serverCode=serverCode;}
    }
    private final AppleAccountCredentials account;
    private final AppleAuthenticationClient.Anisette proof;
    private final AppleTrustRecoveryRead.Exchange exchange;
    private final LongSupplier elapsed;
    private final long deadline;
    private String dsid,cloudToken,mmeToken,user,gateway,partition;
    private boolean closed;
    AppleKeychainCloudSession(AppleAccountCredentials account,AppleAuthenticationClient.Anisette proof,
            AppleTrustRecoveryRead.Exchange exchange,LongSupplier elapsed)throws IOException {
        this.account=Objects.requireNonNull(account);this.proof=Objects.requireNonNull(proof);this.exchange=Objects.requireNonNull(exchange);this.elapsed=Objects.requireNonNull(elapsed);deadline=elapsed.getAsLong()+240_000;
        Map<String,Object> delegate=null;byte[] body=null;
        try {
            var http=AppleTrustRecoveryRead.headers(proof);AppleTrustRecoveryRead.basic(http,account.username(),account.passwordEquivalentToken());http.put("X-Apple-ADSID",account.accountIdentifier());
            body=AppleAuthenticationPlist.encode(Map.of("apple-id",account.username(),"password",account.passwordEquivalentToken(),"client-id",UUID.randomUUID().toString().toUpperCase(Locale.ROOT),"delegates",Map.of("com.apple.mobileme",Map.of())));
            delegate=plist(Stage.DELEGATE,"https://setup.icloud.com/setup/iosbuddy/loginDelegates",http,body);
            if(AppleTrustRecoveryRead.nonzero(delegate.get("status"))||delegate.containsKey("localizedError"))throw new Failure(Stage.DELEGATE,200,code(delegate.get("status")));
            Map<?,?> selected=AppleTrustRecoveryRead.map(AppleTrustRecoveryRead.map(delegate,"delegates"),"com.apple.mobileme");
            if(AppleTrustRecoveryRead.nonzero(selected.get("status")))throw new Failure(Stage.DELEGATE,200,code(selected.get("status")));
            Map<?,?> tokens=AppleTrustRecoveryRead.map(AppleTrustRecoveryRead.map(selected,"service-data"),"tokens");
            dsid=delegate.get("dsid") instanceof Number n&&n.longValue()>0?Long.toString(n.longValue()):AppleTrustRecoveryRead.text(delegate,"dsid");
            cloudToken=AppleTrustRecoveryRead.text(tokens,"cloudKitToken");mmeToken=AppleTrustRecoveryRead.text(tokens,"mmeAuthToken");
            http=AppleTrustRecoveryRead.cloudHeaders(proof);AppleTrustRecoveryRead.basic(http,dsid,mmeToken);http.put("x-cloudkit-authtoken",cloudToken);
            try(var reply=post(Stage.CONTAINER,"https://gateway.icloud.com/setup/setup/ck/v1/ckAppInit?container=com.apple.security.keychain",http,new byte[0])) {
                if(!(BoundedJson.decode(reply.body(),2*1024*1024) instanceof Map<?,?> info))throw invalid();
                user=AppleTrustRecoveryRead.text(info,"cloudKitUserId");gateway=AppleTrustRecoveryRead.codeGateway(AppleTrustRecoveryRead.text(info,"cloudKitCodeGatewayUrl"));partition=AppleTrustRecoveryRead.partition(AppleTrustRecoveryRead.text(info,"cloudKitDatabaseUrl"));
            }
        }catch(IOException|RuntimeException failure){close();throw failure;}
        finally{wipe(body);IdsMessageProtectionIdentity.wipeValues(delegate);}
    }
    boolean expired(){return closed||elapsed.getAsLong()>=deadline;}
    List<String> accountSalts(){requireOpen();return List.of(account.accountIdentifier(),dsid);}
    byte[] viable()throws IOException {return invokeWire(Stage.VIABLE_BOTTLES,"fetchViableBottles",new byte[]{8,1,18,0});}
    byte[] peers(String token)throws IOException {
        byte[] request=token==null?new byte[0]:new AppleKeychainWire().text(1,token).bytes();byte[] response=null;
        try{response=invokeWire(Stage.PEERS,"fetchChanges",request);return AppleTrustRecoveryRead.functionResponse(response);}
        finally{wipe(request);wipe(response);}
    }
    ApplePeerDirectory directory()throws IOException {
        var directory=new ApplePeerDirectory();String token=null;boolean complete=false;
        try {
            for(int page=0;page<50;page++) {
                byte[] reply=peers(token);
                try {
                    var parsed=directory.apply(reply,token);token=parsed.token();
                    if(parsed.changes()==0){directory.markComplete();complete=true;return directory;}
                }finally{wipe(reply);}
            }
            throw new IOException("Peer inventory did not finish");
        }finally{if(!complete)directory.close();}
    }
    byte[] records()throws IOException {return command(Stage.RECORDS,"get_records","GETRECORDS","com.apple.securebackup.record",Map.of(),UUID.randomUUID().toString().toUpperCase(Locale.ROOT));}
    Map<String,Object> srpInit(String label,byte[] publicValue,String transaction)throws IOException {
        return commandPlist(Stage.SRP_INIT,"srp_init","SRP_INIT",label,certs(Map.of("blob",Base64.getEncoder().encodeToString(publicValue))),transaction);
    }
    Map<String,Object> recover(String label,byte[] proof,String transaction,String identity)throws IOException {
        return commandPlist(Stage.RECOVER,"recover","RECOVER",label,certs(Map.of("blob",Base64.getEncoder().encodeToString(proof),"dsid",identity)),transaction);
    }
    private static Map<String,Object> certs(Map<String,Object> fields) {
        var result=new LinkedHashMap<String,Object>(fields);result.put("baseRootCertVersions",List.of(101L,102L,103L,500L));result.put("trustedRootCertVersions",List.of(101L,102L,103L,500L));return result;
    }
    private Map<String,Object> commandPlist(Stage stage,String path,String command,String label,Map<String,Object> extra,String transaction)throws IOException {
        byte[] response=command(stage,path,command,label,extra,transaction);
        try{return AppleAuthenticationPlist.decodeBounded(response,2*1024*1024);}finally{wipe(response);}
    }
    private byte[] command(Stage stage,String path,String command,String label,Map<String,Object> extra,String transaction)throws IOException {
        requireOpen();if(label==null||label.isBlank()||label.length()>2048||transaction==null||!UUID.fromString(transaction).toString().equalsIgnoreCase(transaction))throw invalid();
        var http=new LinkedHashMap<String,String>(proof.escrowHeaders());http.put("Content-Type","application/x-apple-plst");http.put("User-Agent",proof.escrowUserAgent());http.put("Accept","*/*");http.put("Accept-Language","en-US,en;q=0.9");http.put("X-Apple-I-Locale","en_US");http.put("x-apple-i-device-type","1");AppleTrustRecoveryRead.basic(http,account.username(),account.passwordEquivalentToken());
        var fields=new LinkedHashMap<String,Object>();fields.put("command",command);fields.put("label",label);fields.put("transactionUUID",transaction);fields.put("userActionLabel","Apple Watch Bridge setting up encrypted Find Items access");fields.put("version",1L);fields.putAll(extra);
        byte[] body=AppleAuthenticationPlist.encode(fields);Map<String,Object> parsed=null;
        try(var reply=exchange.post("https://p"+partition+"-escrowproxy.icloud.com:443/escrowproxy/api/"+path,http,body)) {
            try{parsed=AppleAuthenticationPlist.decodeBounded(reply.body(),2*1024*1024);}catch(IllegalArgumentException failure){if(reply.status<200||reply.status>=300)throw new Failure(stage,reply.status,null);throw failure;}
            Object error=parsed.get("errorCode");
            if(reply.status<200||reply.status>=300||Boolean.FALSE.equals(parsed.get("success"))||error!=null&&(code(error)==null||code(error)!=0))
                throw new Failure(stage,reply.status,code(parsed.getOrDefault("errorCode",parsed.get("status"))));
            return reply.body().clone();
        }finally{wipe(body);IdsMessageProtectionIdentity.wipeValues(parsed);}
    }
    private byte[] invokeWire(Stage stage,String method,byte[] payload)throws IOException {
        requireOpen();var http=AppleTrustRecoveryRead.cloudHeaders(proof);http.put("x-cloudkit-userid",user);http.put("x-cloudkit-authtoken",cloudToken);
        http.put("Content-Type","application/x-protobuf; desc=\"https://gateway.icloud.com:443/static/protobuf/CloudDB/CloudDBClient.desc\"; messageType=RequestOperation; delimited=true");http.put("Content-Encoding","gzip");
        byte[] request=AppleTrustRecoveryRead.functionRequest(AppleTrustRecoveryRead.text(http,"X-Mme-Device-Id"),AppleTrustRecoveryRead.text(http,"X-MMe-Client-Info"),method,payload),body=null;
        try(var output=new ByteArrayOutputStream()) {
            try(var gzip=new GZIPOutputStream(output)){gzip.write(request);}body=output.toByteArray();
            try(var reply=post(stage,gateway+"/api/client/code/invoke",http,body)){return reply.body().clone();}
        }finally{wipe(request);wipe(body);}
    }
    private Map<String,Object> plist(Stage stage,String url,Map<String,String> headers,byte[] body)throws IOException {
        try(var reply=post(stage,url,headers,body)){return AppleAuthenticationPlist.decodeBounded(reply.body(),2*1024*1024);}
    }
    private AppleAuthenticationClient.Reply post(Stage stage,String url,Map<String,String> headers,byte[] body)throws IOException {
        requireOpen();var reply=exchange.post(url,headers,body);
        if(reply.status<200||reply.status>=300){int status=reply.status;reply.close();throw new Failure(stage,status,null);}return reply;
    }
    private static Long code(Object value) {
        if(value instanceof Number n)return n.longValue();
        if(value instanceof String text&&text.matches("-?[0-9]{1,12}"))try{return Long.valueOf(text);}catch(NumberFormatException ignored){ }
        return null;
    }
    private void requireOpen(){if(expired())throw new IllegalStateException("Recovery authorization expired");}
    public void close(){closed=true;dsid=cloudToken=mmeToken=user=gateway=partition=null;}
    private static IllegalArgumentException invalid(){return new IllegalArgumentException("Invalid Apple recovery response");}
    private static void wipe(byte[] bytes){if(bytes!=null)Arrays.fill(bytes,(byte)0);}
}
