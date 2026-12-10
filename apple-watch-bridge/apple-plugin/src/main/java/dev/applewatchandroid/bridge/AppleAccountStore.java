package dev.applewatchandroid.bridge;

import android.content.Context;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.AtomicFile;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.util.Arrays;
import javax.crypto.*;
import javax.crypto.spec.GCMParameterSpec;

/** Private, backup-excluded host-account vault. Only used by the authentication worker. */
final class AppleAccountStore implements AppleAccountSessions.Store {
    private static final byte[] MAGIC={'A','W','A','C',1};
    private final AtomicFile file;private final String alias;private final byte[] scope;
    AppleAccountStore(Context context) {
        this(new File(context.getNoBackupFilesDir(),"apple-auth/host-account.v1.aesgcm"),
                "apple-watch-bridge.apple-account.v1",
                dev.applewatchandroid.bridge.appleauth.AdiDeviceIdentity.load(context).uniqueDeviceIdentifier());
    }
    AppleAccountStore(File path,String alias,String identity) {
        file=new AtomicFile(path);this.alias=alias;
        scope=("AppleWatchBridge/AndroidHostAccount/v1/"+identity).getBytes(StandardCharsets.UTF_8);
    }
    public AppleAccountCredentials load() throws Exception {
        byte[] sealed=null,plain=null;
        try {
            try(var input=file.openRead()){sealed=input.readNBytes(AppleAccountCredentials.MAX_BYTES+34);}
            catch(FileNotFoundException absent){return null;}
            if(sealed.length<33 || sealed.length>AppleAccountCredentials.MAX_BYTES+33)throw new GeneralSecurityException("Invalid Apple account container");
            for(int i=0;i<MAGIC.length;i++)if(sealed[i]!=MAGIC[i])throw new GeneralSecurityException("Invalid Apple account version");
            var cipher=Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE,key(false),new GCMParameterSpec(128,sealed,MAGIC.length,12));
            cipher.updateAAD(MAGIC);cipher.updateAAD(scope);
            plain=cipher.doFinal(sealed,MAGIC.length+12,sealed.length-MAGIC.length-12);
            return AppleAccountCredentials.decode(plain);
        } finally {wipe(sealed);wipe(plain);}
    }
    public void save(AppleAccountCredentials credentials) throws Exception {
        byte[] plain=credentials.encode(),sealed=null,encrypted=null;FileOutputStream output=null;
        try {
            var cipher=Cipher.getInstance("AES/GCM/NoPadding");cipher.init(Cipher.ENCRYPT_MODE,key(!file.getBaseFile().exists()));
            cipher.updateAAD(MAGIC);cipher.updateAAD(scope);byte[] iv=cipher.getIV();
            if(iv.length!=12)throw new GeneralSecurityException("Invalid Apple account nonce");
            encrypted=cipher.doFinal(plain);sealed=new byte[MAGIC.length+iv.length+encrypted.length];
            System.arraycopy(MAGIC,0,sealed,0,MAGIC.length);System.arraycopy(iv,0,sealed,MAGIC.length,iv.length);
            System.arraycopy(encrypted,0,sealed,MAGIC.length+iv.length,encrypted.length);
            File parent=file.getBaseFile().getParentFile();if(!parent.isDirectory() && !parent.mkdirs())throw new IOException("Apple account directory unavailable");
            output=file.startWrite();android.system.Os.fchmod(output.getFD(),0600);output.write(sealed);file.finishWrite(output);output=null;
        } finally {if(output!=null)file.failWrite(output);wipe(plain);wipe(sealed);wipe(encrypted);}
    }
    public void clear() throws Exception {
        file.delete();var keys=KeyStore.getInstance("AndroidKeyStore");keys.load(null);keys.deleteEntry(alias);
        if(file.getBaseFile().exists())throw new IOException("Apple account removal failed");
    }
    private SecretKey key(boolean create) throws Exception {
        var keys=KeyStore.getInstance("AndroidKeyStore");keys.load(null);
        if(keys.getKey(alias,null) instanceof SecretKey existing)return existing;
        if(!create)throw new GeneralSecurityException("Apple account key unavailable");
        var generator=KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES,"AndroidKeyStore");
        generator.init(new KeyGenParameterSpec.Builder(alias,KeyProperties.PURPOSE_ENCRYPT|KeyProperties.PURPOSE_DECRYPT)
                .setKeySize(256).setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE).setRandomizedEncryptionRequired(true).build());
        return generator.generateKey();
    }
    private static void wipe(byte[] bytes){if(bytes!=null)Arrays.fill(bytes,(byte)0);}
}
