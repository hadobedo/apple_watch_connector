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

/** One account-bound, encrypted, read-only diagnostic snapshot. Never a source of trust credentials. */
final class AppleTrustReadSnapshot implements AppleTrustRecoveryRead.Exchange,AutoCloseable {
    private static final int MAX=2*1024*1024;
    private static final long LIFETIME=24*60*60*1000L;
    private static final String ALIAS="apple-watch-bridge.trust-read-snapshot.v1";
    private final AtomicFile file;
    private final byte[] scope;
    private final AppleTrustRecoveryRead.Exchange network;
    private byte[] viable;
    private boolean saved;
    AppleTrustReadSnapshot(Context context,String account,AppleTrustRecoveryRead.Exchange network) {
        file=file(context);scope=("AppleWatchBridge/TrustReadSnapshot/v1/"+account).getBytes(StandardCharsets.UTF_8);this.network=network;
    }
    public AppleAuthenticationClient.Reply post(String url,java.util.Map<String,String> headers,byte[] body)throws IOException {
        if(network==null)throw new IOException("Snapshot replay cannot use the network");
        var reply=network.post(url,headers,body);
        if(reply.status==200) {
            if(url.endsWith("/api/client/code/invoke")){wipe(viable);viable=reply.body().clone();}
            else if(url.endsWith("/escrowproxy/api/get_records")&&viable!=null) {
                try{save(viable,reply.body());saved=true;}catch(Exception ignored){saved=false;}
                finally{wipe(viable);viable=null;}
            }
        }
        return reply;
    }
    boolean saved(){return saved;}
    private void save(byte[] bottles,byte[] escrow)throws Exception {
        if(bottles.length<1||bottles.length>MAX||escrow.length<1||escrow.length>MAX)throw new IOException("Invalid snapshot size");
        byte[] plain=null,sealed=null;
        try(var bytes=new ByteArrayOutputStream();var output=new DataOutputStream(bytes)) {
            output.writeLong(System.currentTimeMillis());output.writeInt(bottles.length);output.write(bottles);output.writeInt(escrow.length);output.write(escrow);plain=bytes.toByteArray();
            Cipher cipher=Cipher.getInstance("AES/GCM/NoPadding");cipher.init(Cipher.ENCRYPT_MODE,key(true));cipher.updateAAD(scope);sealed=cipher.doFinal(plain);
            File parent=file.getBaseFile().getParentFile();if(!parent.isDirectory()&&!parent.mkdirs())throw new IOException("Snapshot directory unavailable");
            FileOutputStream stream=file.startWrite();
            try{android.system.Os.fchmod(stream.getFD(),0600);stream.write(cipher.getIV());stream.write(sealed);file.finishWrite(stream);}
            catch(Exception failure){file.failWrite(stream);throw failure;}
        }finally{wipe(plain);wipe(sealed);}
    }
    Data load()throws Exception {
        byte[] sealed=null,plain=null,bottles=null,escrow=null;
        try {
            try(var input=file.openRead()){sealed=input.readNBytes(2*MAX+65);}
            catch(FileNotFoundException absent){return null;}
            if(sealed.length<44||sealed.length>2*MAX+64)throw new IOException("Invalid snapshot envelope");
            Cipher cipher=Cipher.getInstance("AES/GCM/NoPadding");cipher.init(Cipher.DECRYPT_MODE,key(false),new GCMParameterSpec(128,sealed,0,12));cipher.updateAAD(scope);
            plain=cipher.doFinal(sealed,12,sealed.length-12);
            try(var input=new DataInputStream(new ByteArrayInputStream(plain))) {
                long age=System.currentTimeMillis()-input.readLong();
                if(age< -60000||age>LIFETIME){file.delete();return null;}
                bottles=part(input);escrow=part(input);if(input.available()!=0)throw new IOException("Invalid snapshot trailing data");
                Data data=new Data(bottles,escrow);bottles=null;escrow=null;return data;
            }
        }finally{wipe(sealed);wipe(plain);wipe(bottles);wipe(escrow);}
    }
    private static byte[] part(DataInputStream input)throws IOException {
        int length=input.readInt();if(length<1||length>MAX||length>input.available())throw new IOException("Invalid snapshot part");return input.readNBytes(length);
    }
    private static SecretKey key(boolean create)throws Exception {
        KeyStore keys=KeyStore.getInstance("AndroidKeyStore");keys.load(null);
        if(keys.getKey(ALIAS,null) instanceof SecretKey key)return key;
        if(!create)throw new IOException("Snapshot key unavailable");
        KeyGenerator generator=KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES,"AndroidKeyStore");
        generator.init(new KeyGenParameterSpec.Builder(ALIAS,KeyProperties.PURPOSE_ENCRYPT|KeyProperties.PURPOSE_DECRYPT)
                .setKeySize(256).setBlockModes(KeyProperties.BLOCK_MODE_GCM).setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE).build());return generator.generateKey();
    }
    private static AtomicFile file(Context context){return new AtomicFile(new File(context.getNoBackupFilesDir(),"apple-auth/trust-read-snapshot.v1.aesgcm"));}
    static void clear(Context context)throws Exception {file(context).delete();KeyStore keys=KeyStore.getInstance("AndroidKeyStore");keys.load(null);keys.deleteEntry(ALIAS);}
    static final class Data implements AutoCloseable {
        final byte[] viable,escrow;
        Data(byte[] viable,byte[] escrow){this.viable=viable;this.escrow=escrow;}
        public void close(){wipe(viable);wipe(escrow);}
    }
    public void close(){wipe(viable);viable=null;wipe(scope);}
    private static void wipe(byte[] bytes){if(bytes!=null)Arrays.fill(bytes,(byte)0);}
}
