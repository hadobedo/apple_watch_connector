package dev.applewatchandroid.bridge.appleauth;

import android.content.Context;
import dev.applewatchandroid.bridge.AppleAuthenticationProfile;
import android.os.Build;
import android.util.Base64;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.util.*;

/** Stable, per-installation Android identity. Independent of Watch pairing and phone hardware IDs. */
public final class AdiDeviceIdentity {
    private final String device,adi,localUser;
    private final Hardware hardware=new Hardware();
    private AdiDeviceIdentity(String device,String adi,String localUser) {
        this.device=device;this.adi=adi;this.localUser=localUser;
    }
    public static AdiDeviceIdentity load(Context context) {
        var prefs=context.getSharedPreferences("apple_auth_identity",Context.MODE_PRIVATE);
        synchronized(AdiDeviceIdentity.class) {
            String device=prefs.getString("device",null),adi=prefs.getString("adi",null),local=prefs.getString("local",null);
            if(device==null || adi==null || local==null) {
                byte[] bytes=new byte[8];new SecureRandom().nextBytes(bytes);StringBuilder hex=new StringBuilder();
                for(byte b:bytes)hex.append(String.format(Locale.ROOT,"%02x",b&255));
                device=UUID.randomUUID().toString().toUpperCase(Locale.ROOT);adi=hex.toString();local=UUID.randomUUID().toString().toUpperCase(Locale.ROOT);
                if(!prefs.edit().putString("device",device).putString("adi",adi).putString("local",local).commit())
                    throw new IllegalStateException("Cannot persist local Apple authentication identity");
            }
            UUID.fromString(device);UUID.fromString(local);
            if(!adi.matches("[0-9a-f]{16}"))throw new IllegalStateException("Invalid local Apple authentication identity");
            return new AdiDeviceIdentity(device,adi,local);
        }
    }
    public String uniqueDeviceIdentifier(){return device;}
    public String adiIdentifier(){return adi;}
    public String localUserUuid(){return localUser;}
    public Hardware hardware(){return hardware;}
    public static final class Hardware {
        public String clientInfo(){
            return AppleAuthenticationProfile.clientInfo(Build.MODEL,Build.VERSION.RELEASE,Build.ID);
        }
        public String userAgent(){return AppleAuthenticationProfile.USER_AGENT;}
        public String localUserHeader(String localUser) {
            return Base64.encodeToString(localUser.getBytes(StandardCharsets.UTF_8),Base64.NO_WRAP);
        }
    }
}
