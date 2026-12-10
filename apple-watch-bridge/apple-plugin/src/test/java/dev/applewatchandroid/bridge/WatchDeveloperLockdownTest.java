package dev.applewatchandroid.bridge;

import static org.junit.Assert.*;
import java.io.*;
import java.net.*;
import java.security.*;
import java.security.cert.X509Certificate;
import java.util.*;
import java.util.concurrent.*;
import javax.net.ssl.*;
import org.bouncycastle.openssl.jcajce.JcaPEMWriter;
import org.junit.Test;

public final class WatchDeveloperLockdownTest {
    @Test public void trustThenMutualTlsStartsOnlyRequestedDeveloperService() throws Exception {
        var generator=KeyPairGenerator.getInstance("RSA");generator.initialize(2048);var device=generator.generateKeyPair();
        var pem=new StringWriter();try(var writer=new JcaPEMWriter(pem)){writer.writeObject(device.getPublic());}
        try(var listener=new ServerSocket(0,1,InetAddress.getByName("127.0.0.1"))) {
            listener.setSoTimeout(5000);var server=CompletableFuture.runAsync(()->{
                try(var raw=listener.accept()) {
                    raw.setSoTimeout(5000);
                    assertEquals("QueryType",WatchDeveloperLockdown.read(raw.getInputStream()).get("Request"));
                    WatchDeveloperLockdown.write(raw.getOutputStream(),Map.of("Type","com.apple.mobile.lockdown"));
                    assertEquals("UniqueDeviceID",WatchDeveloperLockdown.read(raw.getInputStream()).get("Key"));
                    WatchDeveloperLockdown.write(raw.getOutputStream(),Map.of("Value","synthetic-device"));
                    assertEquals("DevicePublicKey",WatchDeveloperLockdown.read(raw.getInputStream()).get("Key"));
                    WatchDeveloperLockdown.write(raw.getOutputStream(),Map.of("Value",pem.toString().getBytes(java.nio.charset.StandardCharsets.US_ASCII)));
                    var request=WatchDeveloperLockdown.read(raw.getInputStream());assertEquals("Pair",request.get("Request"));
                    var record=(Map<?,?>)request.get("PairRecord");assertFalse(record.containsKey("HostPrivateKey"));assertFalse(record.containsKey("RootPrivateKey"));
                    WatchDeveloperLockdown.write(raw.getOutputStream(),Map.of("Result","Success"));
                    assertEquals("StartSession",WatchDeveloperLockdown.read(raw.getInputStream()).get("Request"));
                    WatchDeveloperLockdown.write(raw.getOutputStream(),Map.of("SessionID","synthetic-session","EnableSessionSSL",true));
                    var context=serverTls(device.getPrivate(),AppleProvisioningProfile.certificate((byte[])record.get("DeviceCertificate")),
                            AppleProvisioningProfile.certificate((byte[])record.get("HostCertificate")));
                    try(var tls=(SSLSocket)context.getSocketFactory().createSocket(raw,"watch",raw.getPort(),false)) {
                        tls.setUseClientMode(false);tls.setNeedClientAuth(true);tls.setEnabledProtocols(new String[]{"TLSv1.2"});tls.startHandshake();
                        request=WatchDeveloperLockdown.read(tls.getInputStream());assertEquals("StartService",request.get("Request"));assertEquals(WatchDeveloperService.INSTALLER,request.get("Service"));
                        WatchDeveloperLockdown.write(tls.getOutputStream(),Map.of("Port",12345L,"EnableServiceSSL",false));
                        assertEquals("StopSession",WatchDeveloperLockdown.read(tls.getInputStream()).get("Request"));
                        WatchDeveloperLockdown.write(tls.getOutputStream(),Map.of("Result","Success"));
                    }
                }catch(Exception failure){throw new CompletionException(failure);}
            });
            var stages=new ArrayList<String>();var saved=new ArrayList<byte[]>();
            WatchDeveloperLockdown.Connector connector=(port,name)->{
                if(port==62078){assertEquals(WatchDeveloperService.LOCKDOWN,name);return new Socket("127.0.0.1",listener.getLocalPort());}
                assertEquals(12345,port);assertEquals(WatchDeveloperService.INSTALLER,name);return new Socket();
            };
            try(var client=new WatchDeveloperLockdown(connector,"synthetic-device",null,value->saved.add(AppleAuthenticationPlist.encode(value)),stages::add,()->false)) {
                try(var service=client.service(WatchDeveloperService.INSTALLER)){assertNotNull(service);}
            }
            server.get(5,TimeUnit.SECONDS);assertEquals(List.of("TRUST_REQUIRED","DEVELOPER_CONNECTED"),stages);assertEquals(2,saved.size());
            assertFalse(Boolean.TRUE.equals(AppleAuthenticationPlist.decode(saved.get(0)).get("trusted")));
            assertEquals(true,AppleAuthenticationPlist.decode(saved.get(1)).get("trusted"));
        }
    }
    private static SSLContext serverTls(PrivateKey key,X509Certificate device,X509Certificate host) throws Exception {
        X509KeyManager manager=new X509KeyManager() {
            public String[] getClientAliases(String type,java.security.Principal[] issuers){return null;}
            public String chooseClientAlias(String[] types,java.security.Principal[] issuers,Socket socket){return null;}
            public String[] getServerAliases(String type,java.security.Principal[] issuers){return "RSA".equals(type)?new String[]{"device"}:null;}
            public String chooseServerAlias(String type,java.security.Principal[] issuers,Socket socket){return "RSA".equals(type)?"device":null;}
            public X509Certificate[] getCertificateChain(String alias){return new X509Certificate[]{device};}
            public PrivateKey getPrivateKey(String alias){return key;}
        };
        X509TrustManager trust=new X509TrustManager() {
            public X509Certificate[] getAcceptedIssuers(){return new X509Certificate[0];}
            public void checkClientTrusted(X509Certificate[] chain,String type)throws java.security.cert.CertificateException {
                if(chain.length<1 || !Arrays.equals(host.getPublicKey().getEncoded(),chain[0].getPublicKey().getEncoded()))throw new java.security.cert.CertificateException("Unexpected client");
            }
            public void checkServerTrusted(X509Certificate[] chain,String type)throws java.security.cert.CertificateException {throw new java.security.cert.CertificateException("Server verification unsupported");}
        };
        var context=SSLContext.getInstance("TLS");context.init(new KeyManager[]{manager},new TrustManager[]{trust},new SecureRandom());return context;
    }
    @Test public void pendingSavedIdentityPairsBeforeSessionAndTrustDenialIsFinal() throws Exception {
        var generator=KeyPairGenerator.getInstance("RSA");generator.initialize(2048);var device=generator.generateKeyPair();
        var pem=new StringWriter();try(var writer=new JcaPEMWriter(pem)){writer.writeObject(device.getPublic());}
        var pending=WatchDeveloperLockdown.createPairing("synthetic-device",pem.toString().getBytes(java.nio.charset.StandardCharsets.US_ASCII));
        try(var listener=new ServerSocket(0,1,InetAddress.getByName("127.0.0.1"))) {
            listener.setSoTimeout(5000);
            var server=CompletableFuture.runAsync(()->{
                try(var socket=listener.accept()) {
                    socket.setSoTimeout(5000);assertEquals("QueryType",WatchDeveloperLockdown.read(socket.getInputStream()).get("Request"));
                    WatchDeveloperLockdown.write(socket.getOutputStream(),Map.of("Type","com.apple.mobile.lockdown"));
                    assertEquals("UniqueDeviceID",WatchDeveloperLockdown.read(socket.getInputStream()).get("Key"));
                    WatchDeveloperLockdown.write(socket.getOutputStream(),Map.of("Value","synthetic-device"));
                    var request=WatchDeveloperLockdown.read(socket.getInputStream());assertEquals("Pair",request.get("Request"));
                    assertEquals(pending.get("HostID"),((Map<?,?>)request.get("PairRecord")).get("HostID"));
                    WatchDeveloperLockdown.write(socket.getOutputStream(),Map.of("Error","UserDeniedPairing"));
                }catch(Exception failure){throw new CompletionException(failure);}
            });
            var failure=assertThrows(WatchDeveloperLockdown.Failure.class,()->new WatchDeveloperLockdown((port,name)->new Socket("127.0.0.1",listener.getLocalPort()),
                    "synthetic-device",pending,value->fail("Denied trust must not mark the identity trusted"),stage->{},()->false));
            assertEquals("UserDeniedPairing",failure.code);server.get(5,TimeUnit.SECONDS);
        }
    }
    @Test public void developerCertificatesBindDeviceKeyAndHostIdentity() throws Exception {
        var generator=KeyPairGenerator.getInstance("RSA");generator.initialize(2048);var device=generator.generateKeyPair();
        var text=new StringWriter();try(var pem=new JcaPEMWriter(text)){pem.writeObject(device.getPublic());}
        var pairing=WatchDeveloperLockdown.createPairing("synthetic-device",text.toString().getBytes(java.nio.charset.StandardCharsets.US_ASCII));
        var root=AppleProvisioningProfile.certificate((byte[])pairing.get("RootCertificate"));
        var host=AppleProvisioningProfile.certificate((byte[])pairing.get("HostCertificate"));
        var certificate=AppleProvisioningProfile.certificate((byte[])pairing.get("DeviceCertificate"));
        host.verify(root.getPublicKey());certificate.verify(root.getPublicKey());
        assertArrayEquals(device.getPublic().getEncoded(),certificate.getPublicKey().getEncoded());
        assertNotEquals(host.getPublicKey(),certificate.getPublicKey());
        assertEquals("synthetic-device",pairing.get("deviceId"));assertTrue(pairing.get("HostPrivateKey") instanceof byte[]);
        assertFalse(pairing.containsKey("RootPrivateKey"));
        UUID.fromString((String)pairing.get("HostID"));UUID.fromString((String)pairing.get("SystemBUID"));
    }
    @Test public void malformedRepliesAndNativeFailuresNeverLookLikeSuccess() throws Exception {
        assertThrows(IOException.class,()->WatchDeveloperLockdown.read(new ByteArrayInputStream(new byte[]{127,-1,-1,-1})));
        assertThrows(IOException.class,()->WatchDeveloperLockdown.read(new ByteArrayInputStream(new byte[]{0,0,0,2,1})));
        var failure=assertThrows(WatchDeveloperLockdown.Failure.class,()->WatchDeveloperLockdown.requireSuccess(Map.of("Error","ApplicationVerificationFailed","ErrorDescription","private device text")));
        assertEquals("ApplicationVerificationFailed",failure.code);assertFalse(failure.getMessage().contains("private"));
        var output=new ByteArrayOutputStream();WatchDeveloperLockdown.write(output,Map.of("Status","DataComplete"));
        assertEquals(Map.of("Status","DataComplete"),WatchDeveloperLockdown.read(new ByteArrayInputStream(output.toByteArray())));
    }
    @Test public void lengthAndPlistAreSubmittedAsOneLocalTunnelWrite() throws Exception {
        class CountingOutput extends ByteArrayOutputStream {
            int calls;
            @Override public synchronized void write(int value){calls++;super.write(value);}
            @Override public synchronized void write(byte[] bytes,int offset,int count){calls++;super.write(bytes,offset,count);}
        }
        var output=new CountingOutput();WatchDeveloperLockdown.write(output,Map.of("Request","QueryType"));
        assertEquals(1,output.calls);
        assertEquals(Map.of("Request","QueryType"),WatchDeveloperLockdown.read(new ByteArrayInputStream(output.toByteArray())));
    }
    @Test public void completionWaitRetainsPartialFramesAcrossReadTimeoutsAndHonorsCancellation() throws Exception {
        var output=new ByteArrayOutputStream();WatchDeveloperLockdown.write(output,Map.of("Status","DataComplete"));
        var input=new ByteArrayInputStream(output.toByteArray());
        InputStream delayed=new InputStream() {
            boolean timeout=true;
            @Override public int read()throws IOException {throw new UnsupportedOperationException();}
            @Override public int read(byte[] bytes,int offset,int count)throws IOException {
                timeout=!timeout;if(!timeout)throw new SocketTimeoutException("synthetic delayed chunk");
                return input.read(bytes,offset,Math.min(count,2));
            }
        };
        assertEquals(Map.of("Status","DataComplete"),WatchDeveloperLockdown.readUntil(delayed,System.nanoTime()+2_000_000_000L,()->false));
        assertThrows(SocketTimeoutException.class,()->WatchDeveloperLockdown.readUntil(new ByteArrayInputStream(output.toByteArray()),System.nanoTime()-1,()->false));
        var cancelled=assertThrows(WatchDeveloperLockdown.Failure.class,()->WatchDeveloperLockdown.readUntil(new ByteArrayInputStream(output.toByteArray()),System.nanoTime()+1_000_000_000L,()->true));
        assertEquals("CANCELLED",cancelled.code);
    }
}
