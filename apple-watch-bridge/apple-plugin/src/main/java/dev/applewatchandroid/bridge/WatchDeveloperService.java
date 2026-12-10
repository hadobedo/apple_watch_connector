package dev.applewatchandroid.bridge;

import java.io.*;
import java.net.*;
import java.nio.file.*;
import java.security.MessageDigest;
import java.util.*;
import java.util.concurrent.*;

/** A private, pair/epoch-bound byte stream through watchOS 10's CPXIDSRelayGizmo. */
final class WatchDeveloperService implements AutoCloseable {
    static final String TOPIC="com.apple.private.alloy.companionproxy";
    static final String COMMAND="OPEN_WATCH_DEVELOPER_SERVICE:";
    static final String LOCKDOWN="com.apple.mobile.lockdownd";
    static final String INSTALLER="com.apple.streaming_zip_conduit";
    static final String INVENTORY="com.apple.mobile.installation_proxy";
    private final UUID id;
    private final UUID epoch;
    private final Semaphore delivery = new Semaphore(0);
    private final int remotePort;
    private final String service;
    private final Path directory;
    private final byte[] token;
    private final long deadline;
    private final ServerSocket listener;
    private final BlockingQueue<byte[]> outgoing=new ArrayBlockingQueue<>(8),incoming=new ArrayBlockingQueue<>(8);
    private final CountDownLatch ready=new CountDownLatch(1);
    private volatile Socket local;
    private volatile boolean closed,eof;

    static WatchDeveloperService open(Path files,UUID id,String pair,UUID epoch) throws IOException {
        Path directory=files.resolve("watch-developer-services").resolve(id.toString()),request=directory.resolve("request.bplist");
        if(Files.isSymbolicLink(request) || Files.size(request)>4096)throw new IOException("Invalid developer service request");
        Object decoded=AppleBinaryPropertyList.decodeBounded(Files.readAllBytes(request),4096);
        if(!(decoded instanceof Map<?,?> value) || !id.toString().equals(value.get("id"))
                || !pair.equals(value.get("pair")) || !epoch.toString().equals(value.get("epoch"))
                || !(value.get("expiresAt") instanceof Long expiry) || expiry<=System.currentTimeMillis() || expiry-System.currentTimeMillis()>600_000
                || !(value.get("port") instanceof Long port) || port<1024 || port>65535
                || !(value.get("service") instanceof String service) || !Set.of(LOCKDOWN,INSTALLER,INVENTORY).contains(service)
                || (LOCKDOWN.equals(service) && port!=62078) || (!LOCKDOWN.equals(service) && port==62078)
                || !(value.get("token") instanceof byte[] token) || token.length!=32)throw new IOException("Invalid developer service scope");
        return new WatchDeveloperService(directory,id,epoch,port.intValue(),service,token,expiry);
    }
    private WatchDeveloperService(Path directory,UUID id,UUID epoch,int port,String service,byte[] token,long expiry) throws IOException {
        this.directory=directory;this.id=id;this.epoch=epoch;remotePort=port;this.service=service;this.token=token.clone();deadline=expiry;
        listener=new ServerSocket();listener.setReceiveBufferSize(32768);listener.bind(new InetSocketAddress(InetAddress.getByName("127.0.0.1"),0),1);listener.setSoTimeout(1000);
        save("CONNECTING");thread("watch-developer-local",this::accept);
    }
    UUID id(){return id;}
    UUID epoch(){return epoch;}
    void acknowledge(){delivery.release();}
    void startPump() {
        thread("watch-stream-pump", () -> {
            try {
                while (!finished() && epoch.equals(PluginWatchLink.readyEpoch())) {
                    byte[] chunk = outgoing.poll(500, TimeUnit.MILLISECONDS);
                    if (chunk == null) continue;
                    if (!PluginWatchLink.sendStream(this, IdsExtensionFrame.RAW_DATA, chunk)
                            || !delivery.tryAcquire(20, TimeUnit.SECONDS)) break;
                }
            } catch (InterruptedException stopped) {
                Thread.currentThread().interrupt();
            } finally { close(); }
        });
    }
    byte[] bootstrap(){return AppleBinaryPropertyList.encode(Map.of("Type",1L,"UUID",id.toString().toUpperCase(Locale.ROOT),"Port",(long)remotePort,"ServiceName",service));}
    static IdsServiceConnectorName connector(UUID id){return IdsServiceConnectorName.of("account",TOPIC,"_"+id.toString().toUpperCase(Locale.ROOT));}
    static UUID stream(IdsServiceConnectorName name) {
        if(name==null || !"account".equals(name.account) || !TOPIC.equals(name.service) || !name.name.startsWith("_"))return null;
        try{UUID id=UUID.fromString(name.name.substring(1));return connector(id).equals(name)?id:null;}
        catch(IllegalArgumentException invalid){return null;}
    }
    void ready(){if(!closed){save("READY");ready.countDown();}}
    boolean finished(){return closed || Files.exists(directory.resolve("cancel")) || System.currentTimeMillis()>=deadline || (eof && outgoing.isEmpty());}
    byte[] next(){return outgoing.poll();}
    void receive(byte[] bytes){if(!closed && !incoming.offer(bytes.clone()))close();}
    private void accept() {
        try {
            while(!closed && System.currentTimeMillis()<deadline) {
                Socket candidate;
                try{candidate=listener.accept();}catch(SocketTimeoutException pending){continue;}
                candidate.setSoTimeout(5000);candidate.setTcpNoDelay(true);
                byte[] supplied;
                try{supplied=candidate.getInputStream().readNBytes(32);}catch(IOException invalid){candidate.close();continue;}
                boolean authorized=MessageDigest.isEqual(token,supplied);Arrays.fill(supplied,(byte)0);
                if(!authorized){candidate.close();continue;}
                local=candidate;listener.close();
                if(!ready.await(Math.max(1,deadline-System.currentTimeMillis()),TimeUnit.MILLISECONDS))break;
                if(closed)break;
                candidate.setSoTimeout(1000);candidate.getOutputStream().write(1);
                thread("watch-developer-receive",this::writeLocal);
                while(!closed && System.currentTimeMillis()<deadline) {
                    byte[] buffer=new byte[16384];int count;
                    try{count=candidate.getInputStream().read(buffer);}catch(SocketTimeoutException pending){continue;}
                    if(count<0){eof=true;return;}
                    if(count>0) {
                        byte[] chunk=Arrays.copyOf(buffer,count);boolean queued=false;
                        while(!closed && System.currentTimeMillis()<deadline && !(queued=outgoing.offer(chunk,1,TimeUnit.SECONDS))){ }
                        if(!queued){Arrays.fill(chunk,(byte)0);break;}
                    }
                }
                break;
            }
        }catch(IOException | InterruptedException failure){if(failure instanceof InterruptedException)Thread.currentThread().interrupt();}
        close();
    }
    private void writeLocal() {
        try {
            while(!closed && System.currentTimeMillis()<deadline) {
                byte[] bytes=incoming.poll(1,TimeUnit.SECONDS);if(bytes==null)continue;
                try{local.getOutputStream().write(bytes);}finally{Arrays.fill(bytes,(byte)0);}
            }
        }catch(IOException | InterruptedException failure){if(failure instanceof InterruptedException)Thread.currentThread().interrupt();}
        close();
    }
    private static void thread(String name,Runnable action){Thread thread=new Thread(action,name);thread.setDaemon(true);thread.start();}
    private synchronized void save(String state) {
        Path temp=null;
        try {
            temp=Files.createTempFile(directory,"endpoint-",".bplist");
            Files.write(temp,AppleBinaryPropertyList.encode(Map.of("status",state,"port",(long)listener.getLocalPort())));
            Files.setOwner(temp,Files.getOwner(directory));
            Files.move(temp,directory.resolve("endpoint.bplist"),StandardCopyOption.ATOMIC_MOVE,StandardCopyOption.REPLACE_EXISTING);
        }catch(IOException ignored){ }finally{if(temp!=null)try{Files.deleteIfExists(temp);}catch(IOException ignored){ }}
    }
    @Override public synchronized void close() {
        if(closed)return;closed=true;ready.countDown();delivery.release();
        PluginWatchLink.closeStream(this);
        try{listener.close();}catch(IOException ignored){ }
        if(local!=null)try{local.close();}catch(IOException ignored){ }
        outgoing.forEach(bytes->Arrays.fill(bytes,(byte)0));outgoing.clear();
        incoming.forEach(bytes->Arrays.fill(bytes,(byte)0));incoming.clear();Arrays.fill(token,(byte)0);save("CLOSED");
    }
}
