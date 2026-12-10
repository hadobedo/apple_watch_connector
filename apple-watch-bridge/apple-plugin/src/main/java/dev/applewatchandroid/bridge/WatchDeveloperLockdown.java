package dev.applewatchandroid.bridge;

import java.io.*;
import java.math.BigInteger;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.security.cert.X509Certificate;
import java.security.spec.PKCS8EncodedKeySpec;
import java.time.Instant;
import java.util.*;
import java.util.function.*;
import javax.net.ssl.*;
import org.bouncycastle.asn1.x500.*;
import org.bouncycastle.asn1.x509.*;
import org.bouncycastle.cert.jcajce.*;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.openssl.*;
import org.bouncycastle.openssl.jcajce.*;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

/** Developer-host trust is separate from the retained Watch/phone pairing. */
final class WatchDeveloperLockdown implements AutoCloseable {
    interface Connector { Socket open(int port,String service) throws Exception; }
    static final class Failure extends IOException {
        final String code;
        Failure(String code){super("Watch developer service: "+code);this.code=code;}
    }
    private final Connector connector;
    private final Map<String,Object> pairing;
    private final SSLContext tls;
    private Socket lockdown;
    private String session;

    WatchDeveloperLockdown(Connector connector,String expectedDevice,Map<String,Object> saved,
            Consumer<Map<String,Object>> save,Consumer<String> stage,BooleanSupplier cancelled) throws Exception {
        this.connector=connector;Socket initial=connector.open(62078,WatchDeveloperService.LOCKDOWN);lockdown=initial;
        try {
            if(!"com.apple.mobile.lockdown".equals(request("QueryType",Map.of()).get("Type")))throw new Failure("INVALID_LOCKDOWN_TYPE");
            Object identity=value("UniqueDeviceID");if(!(identity instanceof String device) || !expectedDevice.equalsIgnoreCase(device))throw new Failure("WATCH_IDENTITY_MISMATCH");
            if(saved==null) {
                Object key=value("DevicePublicKey");if(!(key instanceof byte[] pem))throw new Failure("MISSING_DEVICE_PUBLIC_KEY");
                pairing=createPairing(expectedDevice,pem);save.accept(pairing);
            }else {
                if(!expectedDevice.equals(saved.get("deviceId")))throw new Failure("WATCH_IDENTITY_MISMATCH");
                pairing=new LinkedHashMap<>(saved);
            }
            tls=tls(pairing);
            Map<String,Object> start=Boolean.TRUE.equals(pairing.get("trusted"))
                    ?request("StartSession",Map.of("HostID",pairing.get("HostID"),"SystemBUID",pairing.get("SystemBUID")))
                    :Map.of("Error","InvalidHostID");
            if(start.containsKey("Error")) {
                if(!Set.of("InvalidHostID","MissingPairRecord").contains(start.get("Error")))throw nativeFailure(start);
                stage.accept("TRUST_REQUIRED");long deadline=System.nanoTime()+120_000_000_000L;
                var publicRecord=new LinkedHashMap<String,Object>();
                for(String field:List.of("DeviceCertificate","HostCertificate","RootCertificate","HostID","SystemBUID"))publicRecord.put(field,pairing.get(field));
                while(true) {
                    if(cancelled.getAsBoolean())throw new Failure("CANCELLED");
                    Map<String,Object> reply=request("Pair",Map.of("HostName","AWC Android","PairRecord",publicRecord,"ProtocolVersion","2",
                            "PairingOptions",Map.of("ExtendedPairingErrors",true)));
                    if(!reply.containsKey("Error")){pairing.put("trusted",true);save.accept(pairing);break;}
                    if(!"PairingDialogResponsePending".equals(reply.get("Error")))throw nativeFailure(reply);
                    if(System.nanoTime()>=deadline)throw new Failure("TRUST_TIMEOUT");Thread.sleep(1000);
                }
                start=request("StartSession",Map.of("HostID",pairing.get("HostID"),"SystemBUID",pairing.get("SystemBUID")));
            }
            requireSuccess(start);if(!(start.get("SessionID") instanceof String id))throw new Failure("MISSING_SESSION_ID");session=id;
            if(!Boolean.TRUE.equals(start.get("EnableSessionSSL")))throw new Failure("SESSION_TLS_REQUIRED");
            lockdown=secure(initial);stage.accept("DEVELOPER_CONNECTED");
        }catch(Exception failure){initial.close();throw failure;}
    }
    Socket service(String name) throws Exception {
        if(!Set.of(WatchDeveloperService.INSTALLER,WatchDeveloperService.INVENTORY).contains(name))throw new Failure("UNSUPPORTED_SERVICE");
        Map<String,Object> reply=request("StartService",Map.of("Service",name));requireSuccess(reply);
        if(!(reply.get("Port") instanceof Number port) || port.longValue()<1024 || port.longValue()>65535)throw new Failure("INVALID_SERVICE_PORT");
        Socket connection=connector.open(port.intValue(),name);
        try{return Boolean.TRUE.equals(reply.get("EnableServiceSSL"))?secure(connection):connection;}
        catch(Exception failure){connection.close();throw failure;}
    }
    private Socket secure(Socket socket) throws IOException {
        var secured=(SSLSocket)tls.getSocketFactory().createSocket(socket,"watch",socket.getPort(),true);
        secured.setEnabledProtocols(new String[]{"TLSv1.2"});secured.setSoTimeout(20000);secured.startHandshake();return secured;
    }
    private Object value(String key) throws IOException {var reply=request("GetValue",Map.of("Key",key));requireSuccess(reply);return reply.get("Value");}
    private Map<String,Object> request(String request,Map<String,Object> arguments) throws IOException {
        var value=new LinkedHashMap<String,Object>(arguments);value.put("Request",request);value.put("Label","AWC Android");
        write(lockdown.getOutputStream(),value);return read(lockdown.getInputStream());
    }
    static void write(OutputStream stream,Map<String,Object> value) throws IOException {
        byte[] bytes=AppleAuthenticationPlist.encode(value);
        // Android DataOutputStream.writeInt emits four individual socket writes.
        // Submit the complete prefix and plist together, as the native sender does.
        byte[] frame=java.nio.ByteBuffer.allocate(4+bytes.length).putInt(bytes.length).put(bytes).array();stream.write(frame);stream.flush();
    }
    static Map<String,Object> read(InputStream stream) throws IOException {
        return readUntil(stream,0,()->false);
    }
    static Map<String,Object> readUntil(InputStream stream,long deadline,BooleanSupplier cancelled) throws IOException {
        int size=java.nio.ByteBuffer.wrap(exact(stream,4,deadline,cancelled)).getInt();if(size<1 || size>2*1024*1024)throw new Failure("INVALID_PLIST_LENGTH");
        byte[] bytes=exact(stream,size,deadline,cancelled);
        try{return AppleAuthenticationPlist.decodeBounded(bytes,2*1024*1024);}catch(IllegalArgumentException invalid){throw new Failure("INVALID_PLIST");}
    }
    private static byte[] exact(InputStream stream,int size,long deadline,BooleanSupplier cancelled) throws IOException {
        byte[] bytes=new byte[size];int offset=0;
        while(offset<size) {
            if(cancelled.getAsBoolean())throw new Failure("CANCELLED");
            if(deadline!=0 && System.nanoTime()>=deadline)throw new java.net.SocketTimeoutException("Watch installation completion timed out");
            int count;
            try{count=stream.read(bytes,offset,size-offset);}
            catch(java.net.SocketTimeoutException pending){if(deadline==0)throw pending;continue;}
            if(count<0)throw new EOFException("Watch developer reply truncated");offset+=count;
        }
        return bytes;
    }
    static void requireSuccess(Map<String,Object> reply) throws Failure {if(reply.containsKey("Error"))throw nativeFailure(reply);}
    private static Failure nativeFailure(Map<String,Object> reply) {
        Object code=reply.get("Error");return new Failure(code instanceof String text && text.matches("[A-Za-z][A-Za-z0-9_]{0,127}")?text:"NATIVE_SERVICE_ERROR");
    }
    static Map<String,Object> createPairing(String device,byte[] publicKeyPem) throws Exception {
        Provider provider=new BouncyCastleProvider();PublicKey deviceKey;
        try(var parser=new PEMParser(new StringReader(new String(publicKeyPem,StandardCharsets.US_ASCII)))) {
            Object value=parser.readObject();if(!(value instanceof SubjectPublicKeyInfo info))throw new Failure("INVALID_DEVICE_PUBLIC_KEY");
            deviceKey=new JcaPEMKeyConverter().setProvider(provider).getPublicKey(info);
        }
        var generator=KeyPairGenerator.getInstance("RSA");generator.initialize(2048);KeyPair root=generator.generateKeyPair(),host=generator.generateKeyPair();
        var issuer=new X500Name("CN=AWC Android Root");Date before=Date.from(Instant.now().minusSeconds(60)),after=Date.from(Instant.now().plusSeconds(3650L*86400));
        var converter=new JcaX509CertificateConverter().setProvider(provider);
        var result=new LinkedHashMap<String,Object>();result.put("deviceId",device);result.put("HostID",UUID.randomUUID().toString().toUpperCase(Locale.ROOT));
        result.put("SystemBUID",UUID.randomUUID().toString().toUpperCase(Locale.ROOT));result.put("HostPrivateKey",host.getPrivate().getEncoded());
        for(var entry:Map.of("RootCertificate",root.getPublic(),"HostCertificate",host.getPublic(),"DeviceCertificate",deviceKey).entrySet()) {
            boolean ca="RootCertificate".equals(entry.getKey());
            var subject=ca?issuer:new X500Name("CN="+("HostCertificate".equals(entry.getKey())?"AWC Android Host":"Watch Developer Device"));
            var builder=new JcaX509v3CertificateBuilder(issuer,BigInteger.valueOf(ca?1:"HostCertificate".equals(entry.getKey())?2:3),before,after,subject,entry.getValue());
            builder.addExtension(org.bouncycastle.asn1.x509.Extension.basicConstraints,true,new BasicConstraints(ca));
            if(!ca)builder.addExtension(org.bouncycastle.asn1.x509.Extension.keyUsage,true,new KeyUsage(KeyUsage.digitalSignature|KeyUsage.keyEncipherment));
            if("DeviceCertificate".equals(entry.getKey()))builder.addExtension(org.bouncycastle.asn1.x509.Extension.subjectKeyIdentifier,false,
                    new JcaX509ExtensionUtils().createSubjectKeyIdentifier(deviceKey));
            X509Certificate certificate=converter.getCertificate(builder.build(new JcaContentSignerBuilder("SHA256withRSA").setProvider(provider).build(root.getPrivate())));
            var writer=new StringWriter();try(var pem=new JcaPEMWriter(writer)){pem.writeObject(certificate);}
            result.put(entry.getKey(),writer.toString().getBytes(StandardCharsets.US_ASCII));
        }
        return result;
    }
    private static SSLContext tls(Map<String,Object> pairing) throws Exception {
        PrivateKey key=KeyFactory.getInstance("RSA").generatePrivate(new PKCS8EncodedKeySpec((byte[])pairing.get("HostPrivateKey")));
        X509Certificate host=AppleProvisioningProfile.certificate((byte[])pairing.get("HostCertificate")),root=AppleProvisioningProfile.certificate((byte[])pairing.get("RootCertificate"));
        byte[] expected=AppleProvisioningProfile.certificate((byte[])pairing.get("DeviceCertificate")).getPublicKey().getEncoded();
        X509KeyManager manager=new X509KeyManager() {
            public String[] getClientAliases(String type,java.security.Principal[] issuers){return "RSA".equals(type)?new String[]{"host"}:null;}
            public String chooseClientAlias(String[] types,java.security.Principal[] issuers,Socket socket){return types!=null && Arrays.asList(types).contains("RSA")?"host":null;}
            public String[] getServerAliases(String type,java.security.Principal[] issuers){return null;}
            public String chooseServerAlias(String type,java.security.Principal[] issuers,Socket socket){return null;}
            public X509Certificate[] getCertificateChain(String alias){return "host".equals(alias)?new X509Certificate[]{host,root}:null;}
            public PrivateKey getPrivateKey(String alias){return "host".equals(alias)?key:null;}
        };
        X509TrustManager trust=new X509TrustManager() {
            public X509Certificate[] getAcceptedIssuers(){return new X509Certificate[]{root};}
            public void checkClientTrusted(X509Certificate[] chain,String type) throws java.security.cert.CertificateException {throw new java.security.cert.CertificateException("Client verification unsupported");}
            public void checkServerTrusted(X509Certificate[] chain,String type) throws java.security.cert.CertificateException {
                if(chain==null || chain.length<1 || !MessageDigest.isEqual(expected,chain[0].getPublicKey().getEncoded()))throw new java.security.cert.CertificateException("Watch developer identity mismatch");
            }
        };
        SSLContext context=SSLContext.getInstance("TLS");context.init(new KeyManager[]{manager},new TrustManager[]{trust},new SecureRandom());return context;
    }
    @Override public void close() throws IOException {
        try {if(session!=null)request("StopSession",Map.of("SessionID",session));}catch(IOException ignored){ }
        finally{lockdown.close();pairing.values().forEach(value->{if(value instanceof byte[] bytes)Arrays.fill(bytes,(byte)0);});}
    }
}
