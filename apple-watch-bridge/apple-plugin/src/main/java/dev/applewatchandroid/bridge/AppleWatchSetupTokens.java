package dev.applewatchandroid.bridge;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import org.bouncycastle.crypto.InvalidCipherTextException;
import org.bouncycastle.crypto.engines.AESEngine;
import org.bouncycastle.crypto.modes.GCMBlockCipher;
import org.bouncycastle.crypto.params.AEADParameters;
import org.bouncycastle.crypto.params.KeyParameter;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.*;

/** Checks issuance of the two native Watch setup services. Never substitutes the host PET. */
final class AppleWatchSetupTokens {
    static final List<String> SERVICES=List.of("com.apple.gs.idms.plt","com.apple.gs.idmsdata");
    static void verifyAvailable(AppleAccountCredentials account,AppleAuthenticationClient.Anisette anisette,
            AppleAuthenticationClient.Exchange exchange,long nowSeconds) throws IOException {
        for(String service:SERVICES) {
            char[] token=fetch(service,account,anisette,exchange,nowSeconds);Arrays.fill(token,'\0');
        }
    }
    static char[] passwordless(AppleAccountCredentials account,AppleAuthenticationClient.Anisette anisette,
            AppleAuthenticationClient.Exchange exchange,long nowSeconds) throws IOException {
        return fetch(SERVICES.get(0),account,anisette,exchange,nowSeconds);
    }
    static char[] passwordless(AppleAccountCredentials account,AppleAuthenticationClient.Anisette anisette,NativeWatchBuddyContext watchBuddy,
            AppleAuthenticationClient.Exchange exchange,long nowSeconds,long elapsed) throws IOException {
        return fetch(SERVICES.get(0),account,anisette,exchange,nowSeconds,watchBuddy,elapsed);
    }
    private static char[] fetch(String service,AppleAccountCredentials account,AppleAuthenticationClient.Anisette anisette,
            AppleAuthenticationClient.Exchange exchange,long nowSeconds) throws IOException {
        return fetch(service,account,anisette,exchange,nowSeconds,null,0);
    }
    private static char[] fetch(String service,AppleAccountCredentials account,AppleAuthenticationClient.Anisette anisette,
            AppleAuthenticationClient.Exchange exchange,long nowSeconds,NativeWatchBuddyContext watchBuddy,long elapsed) throws IOException {
        byte[] stored=account.encode();Map<String,Object> credentials=null;
        try {
            credentials=AppleAuthenticationPlist.decode(stored);
            if(!(credentials.get("sk") instanceof byte[] key) || key.length!=32
                    || !(credentials.get("c") instanceof byte[] context) || context.length==0
                    || !(credentials.get("idmsToken") instanceof String token) || token.isBlank())
                throw new IOException("Saved authentication session cannot request setup tokens");
            Map<String,String> headers=anisette.headers();if(watchBuddy!=null)headers=watchBuddy.headers(headers,elapsed);
            return verify(service,account.accountIdentifier(),token,key,context,headers,exchange,nowSeconds,watchBuddy,elapsed);
        } finally{Arrays.fill(stored,(byte)0);IdsMessageProtectionIdentity.wipeValues(credentials);}
    }
    private static char[] verify(String service,String account,String token,byte[] key,byte[] context,
            Map<String,String> deviceHeaders,AppleAuthenticationClient.Exchange exchange,long nowSeconds,NativeWatchBuddyContext watchBuddy,long elapsed) throws IOException {
        byte[] checksum=null,body=null,plain=null;Map<String,Object> envelope=null,issued=null;
        try {
            Mac mac=Mac.getInstance("HmacSHA256");mac.init(new SecretKeySpec(key,"HmacSHA256"));
            mac.update("apptokens".getBytes(StandardCharsets.UTF_8));mac.update(account.getBytes(StandardCharsets.UTF_8));
            checksum=mac.doFinal(service.getBytes(StandardCharsets.UTF_8));
            var cpd=new LinkedHashMap<String,Object>();cpd.put("icscrec",true);
            cpd.put("pbe",false);cpd.put("prkgen",true);cpd.put("svct","iCloud");cpd.putAll(deviceHeaders);
            if(watchBuddy!=null)watchBuddy.clientData(cpd,elapsed);
            var request=Map.of("app",List.of(service),"c",context,"checksum",checksum,"cpd",cpd,"o","apptokens","u",account,"t",token);
            body=AppleAuthenticationPlist.encode(Map.of("Header",Map.of("Version","1.0.1"),"Request",request));
            var headers=new LinkedHashMap<>(deviceHeaders);headers.put("Content-Type",watchBuddy==null?AppleAuthenticationProfile.CONTENT_TYPE:"text/x-xml-plist");
            headers.put("Accept","*/*");headers.put("User-Agent",AppleAuthenticationProfile.USER_AGENT);
            try(var reply=exchange.execute(AppleAuthenticationClient.Endpoint.GSA,headers,body)) {
                try{envelope=AppleAuthenticationPlist.decode(reply.body());}
                catch(IllegalArgumentException malformed){throw new AppleAuthenticationClient.Failure(reply.status,null,AppleAuthenticationClient.Operation.APP_TOKENS);}
                if(!(envelope.get("Response") instanceof Map<?,?> response) || !(response.get("Status") instanceof Map<?,?> status)
                        || !(status.get("ec") instanceof Number code))throw new IOException("Invalid setup-token response");
                if(code.longValue()!=0 || reply.status<200 || reply.status>=300)
                    throw new AppleAuthenticationClient.Failure(reply.status,code.longValue(),AppleAuthenticationClient.Operation.APP_TOKENS);
                if(!(response.get("et") instanceof byte[] encrypted))throw new IOException("Encrypted setup token unavailable");
                plain=decrypt(encrypted,key);issued=AppleAuthenticationPlist.decode(plain);
                if(!(issued.get("status-code") instanceof Number success) || success.longValue()!=200
                        || !(issued.get("t") instanceof Map<?,?> tokens) || !(tokens.get(service) instanceof Map<?,?> selected)
                        || !(selected.get("token") instanceof String value) || value.isBlank() || value.length()>32768
                        || !(selected.get("expiry") instanceof Number expiry) || expiry.longValue()<=nowSeconds)
                    throw new IOException("Requested setup token not issued");
                return value.toCharArray();
            }
        } catch(GeneralSecurityException invalid){throw new IOException("Setup-token authentication failed",invalid);}
        finally {
            for(byte[] value:new byte[][]{checksum,body,plain})if(value!=null)Arrays.fill(value,(byte)0);
            IdsMessageProtectionIdentity.wipeValues(envelope);IdsMessageProtectionIdentity.wipeValues(issued);
        }
    }
    private static byte[] decrypt(byte[] value,byte[] key) throws IOException {
        if(value.length<35 || value.length>64*1024 || value[0]!='X' || value[1]!='Y' || value[2]!='Z')throw new IOException("Invalid setup-token ciphertext");
        byte[] iv=Arrays.copyOfRange(value,3,19),plain=new byte[value.length-35];boolean verified=false;
        try {
            // Apple's format has a 16-byte IV; Android's default GCM provider can require 12.
            GCMBlockCipher cipher=new GCMBlockCipher(AESEngine.newInstance());
            cipher.init(false,new AEADParameters(new KeyParameter(key),128,iv,new byte[]{'X','Y','Z'}));
            int written=cipher.processBytes(value,19,value.length-19,plain,0);
            written+=cipher.doFinal(plain,written);if(written!=plain.length)throw new IOException("Invalid setup-token length");
            verified=true;return plain;
        } catch(InvalidCipherTextException invalid){throw new IOException("Setup-token authentication failed",invalid);}
        finally{Arrays.fill(iv,(byte)0);if(!verified)Arrays.fill(plain,(byte)0);}
    }
}
