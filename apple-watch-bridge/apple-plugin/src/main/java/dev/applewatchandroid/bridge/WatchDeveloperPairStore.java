package dev.applewatchandroid.bridge;

import android.content.Context;
import android.security.keystore.*;
import android.util.AtomicFile;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.util.*;
import javax.crypto.*;
import javax.crypto.spec.GCMParameterSpec;

/** Developer-host credentials encrypted separately from phone pairing and app signing. */
final class WatchDeveloperPairStore {
    private static final String ALIAS="apple-watch-bridge.watch-developer-host.v1";
    private final AtomicFile file;
    private final byte[] scope;
    WatchDeveloperPairStore(Context context,String pair,String device) throws Exception {
        scope=("AWC/WatchDeveloper/v1/"+pair+"/"+device).getBytes(StandardCharsets.UTF_8);
        String name=Base64.getUrlEncoder().withoutPadding().encodeToString(MessageDigest.getInstance("SHA-256").digest(scope));
        file=new AtomicFile(new File(context.getNoBackupFilesDir(),"watch-developer/"+name+".aesgcm"));
    }
    Map<String,Object> load() throws Exception {
        byte[] sealed=null,plain=null;
        try {
            try(var input=file.openRead()){sealed=input.readNBytes(65537);}catch(FileNotFoundException absent){return null;}
            if(sealed.length<29 || sealed.length>65536)throw new IOException("Invalid developer host record");
            var cipher=Cipher.getInstance("AES/GCM/NoPadding");cipher.init(Cipher.DECRYPT_MODE,key(false),new GCMParameterSpec(128,sealed,0,12));cipher.updateAAD(scope);
            plain=cipher.doFinal(sealed,12,sealed.length-12);return AppleAuthenticationPlist.decodeBounded(plain,65536);
        }finally{wipe(sealed);wipe(plain);}
    }
    void save(Map<String,Object> value) {
        byte[] plain=null,sealed=null;FileOutputStream output=null;
        try {
            plain=AppleAuthenticationPlist.encode(value);
            var cipher=Cipher.getInstance("AES/GCM/NoPadding");cipher.init(Cipher.ENCRYPT_MODE,key(true));cipher.updateAAD(scope);sealed=cipher.doFinal(plain);
            File parent=file.getBaseFile().getParentFile();if(!parent.isDirectory()&&!parent.mkdirs())throw new IOException("Developer host directory unavailable");
            output=file.startWrite();android.system.Os.fchmod(output.getFD(),0600);output.write(cipher.getIV());output.write(sealed);file.finishWrite(output);output=null;
        }catch(Exception failure){throw new IllegalStateException("Developer host record could not be saved");}
        finally{if(output!=null)file.failWrite(output);wipe(plain);wipe(sealed);}
    }
    private static SecretKey key(boolean create) throws Exception {
        var keys=KeyStore.getInstance("AndroidKeyStore");keys.load(null);if(keys.getKey(ALIAS,null) instanceof SecretKey value)return value;
        if(!create)throw new GeneralSecurityException("Developer host wrapping key missing");
        var generator=KeyGenerator.getInstance("AES","AndroidKeyStore");
        generator.init(new KeyGenParameterSpec.Builder(ALIAS,KeyProperties.PURPOSE_ENCRYPT|KeyProperties.PURPOSE_DECRYPT).setKeySize(256)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM).setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE).build());return generator.generateKey();
    }
    private static void wipe(byte[] bytes){if(bytes!=null)Arrays.fill(bytes,(byte)0);}
}
