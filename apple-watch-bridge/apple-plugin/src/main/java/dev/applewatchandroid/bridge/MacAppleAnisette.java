package dev.applewatchandroid.bridge;

import android.content.Context;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.AtomicFile;
import com.sacca.openfinder.adi.CoreAdi;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.*;
import javax.crypto.*;
import javax.crypto.spec.GCMParameterSpec;

/** Local Mac-provenance proof for temporary CloudKit authorization. Independent of Android sign-in. */
final class MacAppleAnisette implements AppleAuthenticationClient.Anisette,AutoCloseable {
    static final String PROFILE="<MacBookPro13,2> <macOS;13.1;22C65> ";
    static final String AGENT="akd/1.0 CFNetwork/1404.0.5 Darwin/22.3.0";
    private static final String KEY="apple-auth-mac-proof-v1";
    private static final int MAX=1024*1024;
    static final int IMAGE_LENGTH = 1_676_560;
    private static final byte[] IMAGE_SHA256 = Base64.getDecoder().decode(
            "Lq/Dx5x/Qaivv76q8j7l2rWtW9pV7I5U28Dd8dIM5jA=");
    private final Context context;
    private CoreAdi library;
    private byte[] host;
    private String device,local;
    MacAppleAnisette(Context context){this.context=context.getApplicationContext();}
    public String userAgent(){return AGENT;}
    public String escrowUserAgent(){return "com.apple.sbd/638.100.48 CFNetwork/1404.0.5 Darwin/22.3.0";}
    public synchronized Map<String,String> escrowHeaders()throws IOException {
        var headers=headers();headers.put("X-MMe-Client-Info",PROFILE+"<com.apple.AuthKit/1 (com.apple.sbd/638.100.48)>");return headers;
    }
    public synchronized Map<String,String> recoveryHeaders()throws IOException {
        var headers=headers();headers.put("X-MMe-Client-Info",PROFILE+"<com.apple.AOSKit/282 (com.apple.accountsd/113)>");return headers;
    }
    public synchronized Map<String,String> headers()throws IOException {
        prepare();
        try {
            CoreAdi.Headers proof=library.headers();
            try {
                persist();
                var headers=new LinkedHashMap<String,String>();
                headers.put("X-Apple-I-MD",Base64.getEncoder().encodeToString(proof.otp));
                headers.put("X-Apple-I-MD-M",Base64.getEncoder().encodeToString(proof.mid));
                headers.put("X-Apple-I-MD-RINFO",Long.toUnsignedString(proof.routing));
                headers.put("X-Apple-I-MD-LU",Base64.getEncoder().encodeToString(local.getBytes(StandardCharsets.UTF_8)));
                headers.put("X-Mme-Device-Id",device);headers.put("X-MMe-Client-Info",PROFILE+"<com.apple.AuthKit/1 (com.apple.akd/1.0)>");
                headers.put("X-Apple-I-Client-Time",Instant.now().truncatedTo(ChronoUnit.SECONDS).toString());
                headers.put("X-Apple-I-TimeZone",TimeZone.getDefault().getID());headers.put("X-Apple-Locale",Locale.getDefault().toString());
                return headers;
            }finally{Arrays.fill(proof.mid,(byte)0);Arrays.fill(proof.otp,(byte)0);}
        }catch(Exception failure){close();throw new IOException("Local Mac proof unavailable");}
    }
    synchronized void prepare()throws IOException {
        if(library!=null)return;
        if(!android.app.Application.getProcessName().endsWith(":apple_auth"))throw new IOException("Mac proof requires the authentication worker");
        byte[] image=null,state=null;
        try {
            File directory=directory();
            image=read(new File(directory,"CoreADI"),IMAGE_LENGTH);
            requireImage(image);
            library=CoreAdi.open(image);File file=new File(directory,"machine.v1.aesgcm");
            if(file.exists()||new File(file.getPath()+".bak").exists()) {
                try(var input=new AtomicFile(file).openRead()){state=decrypt(read(input,MAX));}
                try(var input=new DataInputStream(new ByteArrayInputStream(state))) {
                    if(input.readInt()!=1)throw new IOException("Invalid Mac proof version");
                    host=input.readNBytes(16);device=input.readUTF();local=input.readUTF();UUID.fromString(device);UUID.fromString(local);
                    int length=input.readInt();if(host.length!=16 || length<1 || length>MAX || length!=input.available())throw new IOException("Invalid Mac proof store");
                    byte[] store=input.readNBytes(length);
                    try{library.setHostUuid(host);library.importStore(store);}finally{Arrays.fill(store,(byte)0);}
                }
            } else {
                host=new byte[16];new SecureRandom().nextBytes(host);device=UUID.randomUUID().toString().toUpperCase(Locale.ROOT);local=UUID.randomUUID().toString().toUpperCase(Locale.ROOT);
                library.setHostUuid(host);provision();persist();
                // The upstream importer omits legacy adi.pb, which can mask the per-user store.
                byte[] store=library.exportStore();library.close();library=CoreAdi.open(image);
                try{library.setHostUuid(host);library.importStore(store);}finally{Arrays.fill(store,(byte)0);}
            }
        }catch(Exception|LinkageError failure){close();throw new IOException("Local Mac proof preparation failed");}
        finally{if(image!=null)Arrays.fill(image,(byte)0);if(state!=null)Arrays.fill(state,(byte)0);}
    }
    static void requireImage(byte[] image) throws Exception {
        if (image.length != IMAGE_LENGTH || !MessageDigest.isEqual(IMAGE_SHA256,
                MessageDigest.getInstance("SHA-256").digest(image)))
            throw new IOException("Mac proof image mismatch");
    }

    private File directory() throws IOException { return directory(context); }

    static File directory(Context context) throws IOException {
        File directory=new File(context.getNoBackupFilesDir(),"apple-auth/mac-proof");
        if(!directory.isDirectory()&&!directory.mkdirs())throw new IOException("Mac proof directory unavailable");
        try{android.system.Os.chmod(directory.getAbsolutePath(),0700);}catch(android.system.ErrnoException failure){throw new IOException("Mac proof permissions unavailable");}
        return directory;
    }
    private void provision()throws Exception {
        Map<String,Object> bag=null,start=null,finish=null;byte[] spim=null,ptm=null,tk=null;CoreAdi.Provisioning pending=null;
        try {
            bag=request("https://gsa.apple.com/grandslam/GsService2/lookup",null);
            Map<?,?> urls=map(bag,"urls");
            start=request(text(urls,"midStartProvisioning"),Map.of());
            spim=Base64.getDecoder().decode(text(map(start,"Response"),"spim"));pending=library.provisioningBegin(spim);
            finish=request(text(urls,"midFinishProvisioning"),Map.of("cpim",Base64.getEncoder().encodeToString(pending.cpim)));
            Map<?,?> response=map(finish,"Response");ptm=Base64.getDecoder().decode(text(response,"ptm"));tk=Base64.getDecoder().decode(text(response,"tk"));
            Object routing=response.get("X-Apple-I-MD-RINFO");
            long value=routing instanceof Number n?n.longValue():Long.parseUnsignedLong(text(response,"X-Apple-I-MD-RINFO"));
            library.provisioningFinish(pending.session,ptm,tk,value);
        }finally{
            for(byte[] bytes:new byte[][]{spim,ptm,tk,pending==null?null:pending.cpim})if(bytes!=null)Arrays.fill(bytes,(byte)0);
            IdsMessageProtectionIdentity.wipeValues(bag);IdsMessageProtectionIdentity.wipeValues(start);IdsMessageProtectionIdentity.wipeValues(finish);
        }
    }
    private Map<String,Object> request(String url,Map<String,Object> parameters)throws Exception {
        URI endpoint=URI.create(url);
        if(!"https".equals(endpoint.getScheme()) || !Set.of("gsa.apple.com","gsd.apple.com").contains(endpoint.getHost())
                || endpoint.getUserInfo()!=null || (endpoint.getPort()!=-1&&endpoint.getPort()!=443) || endpoint.getFragment()!=null)throw new IOException("Invalid Mac provisioning endpoint");
        HttpURLConnection connection=(HttpURLConnection)endpoint.toURL().openConnection();byte[] body=null,reply=null;
        try {
            connection.setConnectTimeout(10000);connection.setReadTimeout(15000);connection.setInstanceFollowRedirects(false);
            connection.setRequestProperty("Connection","close");connection.setRequestProperty("User-Agent",AGENT);connection.setRequestProperty("X-MMe-Client-Info",PROFILE+"<com.apple.AuthKit/1 (com.apple.akd/1.0)>");
            connection.setRequestProperty("X-Mme-Device-Id",device);connection.setRequestProperty("X-Apple-I-MD-LU",local);connection.setRequestProperty("X-Apple-Client-App-Name","Setup");
            if(parameters!=null) {
                body=AppleAuthenticationPlist.encode(Map.of("Header",Map.of(),"Request",parameters));
                connection.setRequestProperty("X-Apple-I-Client-Time",Instant.now().truncatedTo(ChronoUnit.SECONDS).toString());
                connection.setRequestMethod("POST");connection.setRequestProperty("Content-Type","application/x-www-form-urlencoded");connection.setDoOutput(true);
                try(var output=connection.getOutputStream()){output.write(body);}
            }
            if(connection.getResponseCode()!=200)throw new IOException("Mac provisioning refused");
            try(var input=connection.getInputStream()){reply=input.readNBytes(512*1024+1);return AppleAuthenticationPlist.decode(reply);}
        }finally{connection.disconnect();if(body!=null)Arrays.fill(body,(byte)0);if(reply!=null)Arrays.fill(reply,(byte)0);}
    }
    private void persist()throws Exception {
        byte[] exported=library.exportStore(),state=null,sealed=null;
        try(var bytes=new ByteArrayOutputStream();var output=new DataOutputStream(bytes)) {
            output.writeInt(1);output.write(host);output.writeUTF(device);output.writeUTF(local);output.writeInt(exported.length);output.write(exported);state=bytes.toByteArray();
            if(state.length>MAX-64)throw new IOException("Mac proof store too large");
            Cipher cipher=Cipher.getInstance("AES/GCM/NoPadding");cipher.init(Cipher.ENCRYPT_MODE,key(true));sealed=cipher.doFinal(state);
            File file=new File(directory(),"machine.v1.aesgcm");AtomicFile atomic=new AtomicFile(file);FileOutputStream stream=atomic.startWrite();
            try{android.system.Os.fchmod(stream.getFD(),0600);stream.write(cipher.getIV());stream.write(sealed);atomic.finishWrite(stream);}
            catch(Exception failure){atomic.failWrite(stream);throw failure;}
        }finally{Arrays.fill(exported,(byte)0);if(state!=null)Arrays.fill(state,(byte)0);if(sealed!=null)Arrays.fill(sealed,(byte)0);}
    }
    private byte[] decrypt(byte[] sealed)throws Exception {
        try {
            if(sealed.length<28)throw new IOException("Invalid Mac proof envelope");
            Cipher cipher=Cipher.getInstance("AES/GCM/NoPadding");cipher.init(Cipher.DECRYPT_MODE,key(false),new GCMParameterSpec(128,sealed,0,12));
            return cipher.doFinal(sealed,12,sealed.length-12);
        }finally{Arrays.fill(sealed,(byte)0);}
    }
    private SecretKey key(boolean create)throws Exception {
        KeyStore keys=KeyStore.getInstance("AndroidKeyStore");keys.load(null);
        if(create&&!keys.containsAlias(KEY)) {
            KeyGenerator generator=KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES,"AndroidKeyStore");
            generator.init(new KeyGenParameterSpec.Builder(KEY,KeyProperties.PURPOSE_ENCRYPT|KeyProperties.PURPOSE_DECRYPT)
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM).setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE).build());generator.generateKey();
        }
        if(!(keys.getKey(KEY,null) instanceof SecretKey key))throw new IOException("Mac proof key unavailable");return key;
    }
    private static byte[] read(File file,int max)throws IOException {
        try(var input=new FileInputStream(file)){return read(input,max);}
    }
    private static byte[] read(InputStream input,int max)throws IOException {byte[] bytes=input.readNBytes(max+1);if(bytes.length>max){Arrays.fill(bytes,(byte)0);throw new IOException("Mac proof file too large");}return bytes;}
    private static Map<?,?> map(Map<?,?> parent,String key)throws IOException {if(parent.get(key) instanceof Map<?,?> value)return value;throw new IOException("Mac provisioning dictionary missing");}
    private static String text(Map<?,?> parent,String key)throws IOException {if(parent.get(key) instanceof String value&&!value.isBlank())return value;throw new IOException("Mac provisioning field missing");}
    public synchronized void close(){if(library!=null)library.close();library=null;if(host!=null)Arrays.fill(host,(byte)0);host=null;device=null;local=null;}
}
