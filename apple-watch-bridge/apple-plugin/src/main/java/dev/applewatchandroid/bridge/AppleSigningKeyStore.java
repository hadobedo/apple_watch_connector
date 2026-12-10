package dev.applewatchandroid.bridge;

import android.content.Context;
import android.security.keystore.*;
import android.util.AtomicFile;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.security.interfaces.RSAPrivateCrtKey;
import java.security.spec.*;
import java.util.*;
import javax.crypto.*;
import javax.crypto.spec.GCMParameterSpec;

/** Software signing identity encrypted with a nonexportable Android Keystore wrapping key. */
final class AppleSigningKeyStore {
    private static final String ALIAS="apple-watch-bridge.signing-identities.v1";
    private final AtomicFile file;private final byte[] scope;
    private KeyPair identity;private String machine;private long lastCsr;
    AppleSigningKeyStore(Context context,String account,String team) throws Exception {
        scope=("AWC/SigningIdentity/v1/"+account+"/"+team).getBytes(StandardCharsets.UTF_8);
        String name=Base64.getUrlEncoder().withoutPadding().encodeToString(MessageDigest.getInstance("SHA-256").digest(scope));
        file=new AtomicFile(new File(context.getNoBackupFilesDir(),"apple-signing/"+name+".aesgcm"));
        byte[] sealed=null,plain=null;
        try {
            if(file.getBaseFile().exists() || new File(file.getBaseFile()+".bak").exists()) {
                try(var input=file.openRead()){sealed=input.readNBytes(16385);}
                if(sealed.length<29 || sealed.length>16384)throw new GeneralSecurityException("Invalid signing identity");
                var cipher=Cipher.getInstance("AES/GCM/NoPadding");cipher.init(Cipher.DECRYPT_MODE,key(false),new GCMParameterSpec(128,sealed,0,12));cipher.updateAAD(scope);
                plain=cipher.doFinal(sealed,12,sealed.length-12);var value=AppleBinaryPropertyList.decode(plain);
                if(!(value instanceof Map<?,?> values) || !(values.get("key") instanceof byte[] der)
                        || !(values.get("machine") instanceof String id) || !(values.get("lastCsr") instanceof Long last))throw new GeneralSecurityException("Invalid signing identity");
                var privateKey=(RSAPrivateCrtKey)KeyFactory.getInstance("RSA").generatePrivate(new PKCS8EncodedKeySpec(der));
                var publicKey=KeyFactory.getInstance("RSA").generatePublic(new RSAPublicKeySpec(privateKey.getModulus(),privateKey.getPublicExponent()));
                identity=new KeyPair(publicKey,privateKey);machine=UUID.fromString(id).toString().toUpperCase(Locale.ROOT);lastCsr=last;
                Arrays.fill(der,(byte)0);
            } else {
                var generator=KeyPairGenerator.getInstance("RSA");generator.initialize(2048);identity=generator.generateKeyPair();
                machine=UUID.randomUUID().toString().toUpperCase(Locale.ROOT);save();
            }
        }finally{wipe(sealed);wipe(plain);}
    }
    KeyPair identity(){return identity;}
    String machine(){return machine;}
    void beforeCsr() {
        lastCsr=System.currentTimeMillis();try{save();}catch(Exception failure){throw new IllegalStateException("Signing identity could not be saved");}
    }
    void rejectedCsr(){lastCsr=0;try{save();}catch(Exception failure){throw new IllegalStateException("Signing identity could not be saved");}}
    private void save() throws Exception {
        byte[] der=identity.getPrivate().getEncoded(),plain=null,encrypted=null;FileOutputStream output=null;
        try {
            plain=AppleBinaryPropertyList.encode(Map.of("key",der,"machine",machine,"lastCsr",lastCsr));
            var cipher=Cipher.getInstance("AES/GCM/NoPadding");cipher.init(Cipher.ENCRYPT_MODE,key(true));cipher.updateAAD(scope);encrypted=cipher.doFinal(plain);
            File parent=file.getBaseFile().getParentFile();if(!parent.isDirectory()&&!parent.mkdirs())throw new IOException("Signing directory unavailable");
            output=file.startWrite();android.system.Os.fchmod(output.getFD(),0600);output.write(cipher.getIV());output.write(encrypted);file.finishWrite(output);output=null;
        }finally{if(output!=null)file.failWrite(output);wipe(der);wipe(plain);wipe(encrypted);}
    }
    private static SecretKey key(boolean create) throws Exception {
        var keys=KeyStore.getInstance("AndroidKeyStore");keys.load(null);if(keys.getKey(ALIAS,null) instanceof SecretKey value)return value;
        if(!create)throw new GeneralSecurityException("Signing wrapping key missing");
        var generator=KeyGenerator.getInstance("AES","AndroidKeyStore");
        generator.init(new KeyGenParameterSpec.Builder(ALIAS,KeyProperties.PURPOSE_ENCRYPT|KeyProperties.PURPOSE_DECRYPT).setKeySize(256)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM).setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE).build());return generator.generateKey();
    }
    private static void wipe(byte[] bytes){if(bytes!=null)Arrays.fill(bytes,(byte)0);}
}
