package dev.applewatchandroid.bridge;

import java.util.*;

/** Verified Android host credentials. Only explicit setup may derive a source AuthKit identity. Never loggable. */
final class AppleAccountCredentials implements AutoCloseable {
    static final int MAX_BYTES=64*1024;
    private Map<String,Object> values;
    private AppleAccountCredentials(Map<String,Object> values){this.values=values;}
    static AppleAccountCredentials verified(String username,String account,String pet,Map<String,Object> session) {
        var values=new LinkedHashMap<String,Object>();values.put("version",1L);values.put("username",username);
        values.put("accountId",account);values.put("pet",pet);
        if(session.get("GsIdmsToken") instanceof String token)values.put("idmsToken",token);
        for(String key:List.of("sk","c"))if(session.get(key) instanceof byte[] data)values.put(key,data.clone());
        validate(values);return new AppleAccountCredentials(values);
    }
    static AppleAccountCredentials decode(byte[] bytes) {
        if(bytes==null || bytes.length>MAX_BYTES)throw invalid();
        var values=AppleAuthenticationPlist.decode(bytes);
        try{validate(values);return new AppleAccountCredentials(values);}
        catch(RuntimeException error){IdsMessageProtectionIdentity.wipeValues(values);throw error;}
    }
    byte[] encode(){requireOpen();byte[] bytes=AppleBinaryPropertyList.encode(values);if(bytes.length>MAX_BYTES){AppleAuthenticationSrp.wipe(bytes);throw invalid();}return bytes;}
    String username(){requireOpen();return (String)values.get("username");}
    String accountIdentifier(){requireOpen();return (String)values.get("accountId");}
    String passwordEquivalentToken(){requireOpen();return (String)values.get("pet");}
    void retainRenewalDigest(byte[] digest){requireOpen();if(digest==null || digest.length!=32)throw invalid();values.put("renewalDigest",digest.clone());}
    byte[] renewalDigest(){requireOpen();return values.get("renewalDigest") instanceof byte[] bytes?bytes.clone():null;}
    void authProfile(String profile){requireOpen();if(!Set.of("ANDROID","MAC").contains(profile))throw invalid();values.put("authProfile",profile);}
    String authProfile(){requireOpen();return values.get("authProfile") instanceof String profile?profile:"ANDROID";}
    AppleAccountCredentials serviceSession() {
        byte[] encoded=encode();
        try {
            var session=decode(encoded);Object digest=session.values.remove("renewalDigest");
            if(digest instanceof byte[] bytes)Arrays.fill(bytes,(byte)0);
            session.values.remove("authProfile");return session;
        }finally{Arrays.fill(encoded,(byte)0);}
    }
    private static void validate(Map<String,Object> values) {
        if(!Long.valueOf(1).equals(values.get("version"))
                || !Set.of("version","username","accountId","pet","idmsToken","sk","c","renewalDigest","authProfile").containsAll(values.keySet()))throw invalid();
        if(values.containsKey("renewalDigest") && (!(values.get("renewalDigest") instanceof byte[] digest) || digest.length!=32))throw invalid();
        if(values.containsKey("authProfile") && !Set.of("ANDROID","MAC").contains(values.get("authProfile")))throw invalid();
        text(values,"username",320);text(values,"accountId",1024);text(values,"pet",32768);
        if(values.containsKey("idmsToken"))text(values,"idmsToken",32768);
        for(String key:List.of("sk","c"))if(values.containsKey(key)
                && (!(values.get(key) instanceof byte[] data) || data.length==0 || data.length>4096))throw invalid();
    }
    private static void text(Map<String,Object> values,String key,int max) {
        if(!(values.get(key) instanceof String value) || value.isBlank() || value.length()>max)throw invalid();
    }
    private void requireOpen(){if(values==null)throw new IllegalStateException("Apple host credentials closed");}
    private static IllegalArgumentException invalid(){return new IllegalArgumentException("Invalid Apple host credentials");}
    public void close(){IdsMessageProtectionIdentity.wipeValues(values);values=null;}
}
