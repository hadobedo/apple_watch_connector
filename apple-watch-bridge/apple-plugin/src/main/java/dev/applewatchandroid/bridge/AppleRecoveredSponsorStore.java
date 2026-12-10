package dev.applewatchandroid.bridge;

import android.content.Context;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.AtomicFile;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.util.*;
import javax.crypto.*;
import javax.crypto.spec.GCMParameterSpec;

/** Temporary encrypted recovery material, not a passcode or a declaration of Watch enrollment. */
final class AppleRecoveredSponsorStore {
    private static final String ALIAS="apple-watch-bridge.finditems-recovery.v1";
    private static final int MAX=2*1024*1024;
    private final AtomicFile file;private final byte[] scope;
    AppleRecoveredSponsorStore(Context context,String account){file=file(context);scope=("AppleWatchBridge/FindItemsRecovery/v1/"+account).getBytes(StandardCharsets.UTF_8);}
    boolean exists(){return file.getBaseFile().exists();}
    void save(byte[] material,AppleRecoveryOptions.Option option,ApplePeerDirectory.Anchor anchor,List<String> salts)throws Exception {
        byte[] plain=null,sealed=null,minimal=null;Map<String,Object> decoded=null;
        try(var bytes=new ByteArrayOutputStream();var out=new DataOutputStream(bytes)) {
            decoded=AppleAuthenticationPlist.decodeRecoveryMetadata(material);
            if(!(decoded.get("BottledPeerEntropy") instanceof byte[] entropy)||entropy.length<1||entropy.length>1024)throw new IOException("Recovered entropy unavailable");
            // Store only the required entropy field; never retain unknown fields from decrypted material.
            minimal=AppleAuthenticationPlist.encode(Map.of("BottledPeerEntropy",entropy));
            out.writeInt(1);out.writeLong(System.currentTimeMillis());out.writeUTF(option.bottleId);out.writeInt(salts.size());for(String salt:salts)out.writeUTF(salt);
            for(byte[] part:new byte[][]{minimal,option.bottle,anchor.wire}){if(part.length<1||part.length>512*1024)throw new IOException("Invalid recovery material size");out.writeInt(part.length);out.write(part);}
            plain=bytes.toByteArray();Cipher cipher=Cipher.getInstance("AES/GCM/NoPadding");cipher.init(Cipher.ENCRYPT_MODE,key(true));cipher.updateAAD(scope);sealed=cipher.doFinal(plain);
            File parent=file.getBaseFile().getParentFile();if(!parent.isDirectory()&&!parent.mkdirs())throw new IOException("Recovery directory unavailable");
            FileOutputStream stream=file.startWrite();try{android.system.Os.fchmod(stream.getFD(),0600);stream.write(cipher.getIV());stream.write(sealed);file.finishWrite(stream);}catch(Exception failure){file.failWrite(stream);throw failure;}
        }finally{wipe(plain);wipe(sealed);wipe(minimal);IdsMessageProtectionIdentity.wipeValues(decoded);}
    }
    AppleEscrowBottle.RecoveredPeer loadVerified()throws Exception {
        var verified=loadVerifiedContext();return verified==null?null:verified.peer();
    }
    record Verified(AppleEscrowBottle.RecoveredPeer peer,long epoch) implements AutoCloseable { public void close(){peer.close();} }
    Verified loadVerifiedContext()throws Exception {
        byte[] sealed=null,plain=null,material=null,bottle=null,anchor=null;
        try {
            try(var input=file.openRead()){sealed=input.readNBytes(MAX+1);}catch(FileNotFoundException absent){return null;}
            if(sealed.length<44||sealed.length>MAX)throw new IOException("Invalid recovery envelope");
            Cipher cipher=Cipher.getInstance("AES/GCM/NoPadding");cipher.init(Cipher.DECRYPT_MODE,key(false),new GCMParameterSpec(128,sealed,0,12));cipher.updateAAD(scope);plain=cipher.doFinal(sealed,12,sealed.length-12);
            try(var input=new DataInputStream(new ByteArrayInputStream(plain))) {
                if(input.readInt()!=1)throw new IOException("Invalid recovery version");long age=System.currentTimeMillis()-input.readLong();
                if(age< -60000||age>24*60*60*1000L){file.delete();return null;}
                String bottleId=input.readUTF();int count=input.readInt();if(count<1||count>4||bottleId.length()>128)throw new IOException("Invalid recovery context");
                List<String> salts=new ArrayList<>();for(int i=0;i<count;i++){String salt=input.readUTF();if(salt.length()>320)throw new IOException("Invalid recovery scope");salts.add(salt);}
                material=part(input);bottle=part(input);anchor=part(input);if(input.available()!=0)throw new IOException("Invalid recovery trailing data");
                var peer=AppleRecoveredSponsor.verify(material,bottle,bottleId,anchor,salts);
                try(var parsed=ApplePeerDirectory.parse(anchor)) {
                    if(parsed==null||parsed.epoch<1)throw new IOException("Recovery epoch unavailable");
                    return new Verified(peer,parsed.epoch);
                }catch(Exception failure){peer.close();throw failure;}
            }
        }finally{for(byte[] bytes:new byte[][]{sealed,plain,material,bottle,anchor})wipe(bytes);}
    }
    private static byte[] part(DataInputStream input)throws IOException {int length=input.readInt();if(length<1||length>512*1024||length>input.available())throw new IOException("Invalid recovery part");return input.readNBytes(length);}
    private static SecretKey key(boolean create)throws Exception {
        KeyStore keys=KeyStore.getInstance("AndroidKeyStore");keys.load(null);if(keys.getKey(ALIAS,null) instanceof SecretKey key)return key;
        if(!create)throw new IOException("Recovery key unavailable");KeyGenerator generator=KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES,"AndroidKeyStore");
        generator.init(new KeyGenParameterSpec.Builder(ALIAS,KeyProperties.PURPOSE_ENCRYPT|KeyProperties.PURPOSE_DECRYPT).setKeySize(256).setBlockModes(KeyProperties.BLOCK_MODE_GCM).setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE).build());return generator.generateKey();
    }
    private static AtomicFile file(Context context){return new AtomicFile(new File(context.getNoBackupFilesDir(),"apple-auth/finditems-recovery.v1.aesgcm"));}
    static void clear(Context context)throws Exception {file(context).delete();KeyStore keys=KeyStore.getInstance("AndroidKeyStore");keys.load(null);keys.deleteEntry(ALIAS);}
    private static void wipe(byte[] bytes){if(bytes!=null)Arrays.fill(bytes,(byte)0);}
}
