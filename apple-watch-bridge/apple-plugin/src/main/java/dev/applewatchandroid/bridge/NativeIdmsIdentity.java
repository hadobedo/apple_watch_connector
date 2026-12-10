package dev.applewatchandroid.bridge;

import java.nio.charset.StandardCharsets;
import java.security.*;
import java.util.*;

/** Source AuthKit identity from a verified Android session; never a primary Watch account. */
final class NativeIdmsIdentity {
    record Scope(String digest) { @Override public String toString(){return "IdentityScope[redacted]";} }
    static Scope scope(String username,String altDsid) {
        if(username==null || username.isBlank() || username.length()>320 || altDsid==null || altDsid.isBlank() || altDsid.length()>1024)throw invalid();
        byte[] bytes=(username.strip().toLowerCase(Locale.ROOT)+"\0"+altDsid).getBytes(StandardCharsets.UTF_8);
        try{return new Scope(Base64.getEncoder().encodeToString(MessageDigest.getInstance("SHA-256").digest(bytes)));}
        catch(NoSuchAlgorithmException impossible){throw new IllegalStateException(impossible);}
        finally{Arrays.fill(bytes,(byte)0);}
    }
    static char[] masterToken(AppleAccountCredentials account) {
        byte[] saved=account.encode(),xml=null;Map<String,Object> values=null;
        try {
            values=AppleAuthenticationPlist.decode(saved);
            var master=new LinkedHashMap<String,Object>();
            master.put("u",account.username().strip());master.put("adsid",account.accountIdentifier());
            master.put("GsIdmsToken",values.get("idmsToken"));master.put("sk",values.get("sk"));master.put("c",values.get("c"));
            validate(master,account.username().strip(),account.accountIdentifier());
            xml=AppleAuthenticationPlist.encode(master);return new String(xml,StandardCharsets.UTF_8).toCharArray();
        }finally{Arrays.fill(saved,(byte)0);if(xml!=null)Arrays.fill(xml,(byte)0);IdsMessageProtectionIdentity.wipeValues(values);}
    }
    static void validate(String external,String username,String altDsid) {
        byte[] bytes=external.getBytes(StandardCharsets.UTF_8);Map<String,Object> values=null;
        try{values=AppleAuthenticationPlist.decode(bytes);validate(values,username,altDsid);}
        finally{Arrays.fill(bytes,(byte)0);IdsMessageProtectionIdentity.wipeValues(values);}
    }
    private static void validate(Map<String,Object> values,String username,String altDsid) {
        scope(username,altDsid);
        if(!values.keySet().equals(Set.of("u","adsid","GsIdmsToken","sk","c")) || !username.equals(values.get("u"))
                || !altDsid.equals(values.get("adsid")) || !(values.get("GsIdmsToken") instanceof String token)
                || token.isBlank() || token.length()>32768 || !(values.get("sk") instanceof byte[] key) || key.length!=32
                || !(values.get("c") instanceof byte[] context) || context.length==0 || context.length>4096)throw invalid();
    }
    private static IllegalArgumentException invalid(){return new IllegalArgumentException("Invalid source AuthKit identity");}
}
