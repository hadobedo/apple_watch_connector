package dev.applewatchandroid.bridge;

import android.content.Context;
import java.io.*;
import java.net.*;
import java.nio.file.*;
import java.security.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicBoolean;

/** Installs the already-signed private job through developer lockdown, without account operations. */
final class WatchDeveloperInstaller {
    private static final ExecutorService WORKER=Executors.newSingleThreadExecutor();
    private static final AtomicBoolean ACTIVE=new AtomicBoolean();
    static boolean active(){return ACTIVE.get();}
    static boolean start(Context context,UUID job,String pair,UUID epoch,String device,boolean verifyOnly,Runnable completed) {
        if(!ACTIVE.compareAndSet(false,true))return false;
        Context application=context.getApplicationContext();
        WORKER.execute(()->{try{new WatchDeveloperInstaller(application,job,pair,epoch,device,verifyOnly).install();}finally{ACTIVE.set(false);completed.run();}});return true;
    }
    private final Context context;
    private final Path files,directory;
    private final String pair,device;
    private final UUID epoch;
    private final boolean verifyOnly;
    private final List<Path> services=new ArrayList<>();
    private final List<Socket> sockets=new ArrayList<>();
    private WatchDeveloperInstaller(Context context,UUID job,String pair,UUID epoch,String device,boolean verifyOnly) {
        this.context=context;files=context.getFilesDir().toPath();directory=files.resolve("watch-app-install").resolve(job.toString());this.pair=pair;this.epoch=epoch;this.device=device;
        this.verifyOnly=verifyOnly;
    }
    private void install() {
        try {
            check();Path descriptor=directory.resolve("install.bplist");
            if(Files.size(descriptor)>2*1024*1024)throw new IOException("Invalid signed job");
            Object decoded=AppleBinaryPropertyList.decodeBounded(Files.readAllBytes(descriptor),2*1024*1024);
            if(!(decoded instanceof Map<?,?> job) || !pair.equals(job.get("pair")) || !(job.get("bundle") instanceof String bundle)
                    || !bundle.matches("[A-Za-z0-9][A-Za-z0-9.-]{1,254}")
                    || (job.get("watchUdid") instanceof String expected && !expected.equals(device)))throw new WatchDeveloperLockdown.Failure("WATCH_IDENTITY_MISMATCH");
            Path app=directory.resolve("Application.app");
            var info=AppleAuthenticationPlist.decode(Files.readAllBytes(app.resolve("Info.plist")));
            if(!bundle.equals(info.get("CFBundleIdentifier")) || !(info.get("CFBundleExecutable") instanceof String executable))throw new IOException("Signed bundle changed");
            Object label=info.getOrDefault("CFBundleDisplayName",info.get("CFBundleName"));
            WatchAppInstallProgress.select(files,UUID.fromString(directory.getFileName().toString()),pair,label instanceof String name?name:bundle);
            var store=new WatchDeveloperPairStore(context,pair,device);status("CONNECTING_DEVELOPER",null);
            if(!verifyOnly) {
                Path archive=directory.resolve("developer.streamzip");Files.deleteIfExists(archive);WatchAppArchive.writeDeveloper(app,executable,archive);
                try(var lockdown=new WatchDeveloperLockdown(this::connect,device,store.load(),store::save,stage->status(stage,null),this::cancelled)) {
                    try(var installer=lockdown.service(WatchDeveloperService.INSTALLER)) {
                        WatchDeveloperLockdown.write(installer.getOutputStream(),Map.of("InstallTransferredDirectory",1L,"MediaSubdir","PublicStaging/Application.app.ipa",
                                "UserInitiatedTransfer",0L,"InstallOptionsDictionary",Map.of("DisableDeltaTransfer",1L,"InstallDeltaTypeKey","InstallDeltaTypeSparseIPAFiles",
                                "IsUserInitiated",1L,"PackageType","Customer","PreferWifi",1L)));
                        long total=Files.size(archive),sent=0,started=System.nanoTime(),nextProgress=started+500_000_000L;
                        transferProgress(sent,total,started);
                        try(var input=Files.newInputStream(archive)) {
                            byte[] buffer=new byte[16384];for(int count;(count=input.read(buffer))!=-1;){
                                check();installer.getOutputStream().write(buffer,0,count);sent+=count;
                                long now=System.nanoTime();
                                if(now>=nextProgress || sent==total){transferProgress(sent,total,started);nextProgress=now+500_000_000L;}
                            }
                        }
                        installer.getOutputStream().flush();installer.setSoTimeout(1000);
                        status("INSTALLING",null);boolean completed=false;long installDeadline=System.nanoTime()+180_000_000_000L;
                        for(int replyCount=0;replyCount<512;replyCount++) {
                            check();var reply=WatchDeveloperLockdown.readUntil(installer.getInputStream(),installDeadline,this::cancelled);WatchDeveloperLockdown.requireSuccess(reply);
                            if(reply.get("InstallProgressDict") instanceof Map<?,?> progress) {
                                var values=new LinkedHashMap<String,Object>();for(var entry:progress.entrySet())if(entry.getKey() instanceof String key)values.put(key,entry.getValue());
                                WatchDeveloperLockdown.requireSuccess(values);
                                WatchAppSigningJobs.status(directory,WatchAppInstallProgress.installation(progress));
                            }
                            if("DataComplete".equals(reply.get("Status"))){completed=true;break;}
                        }
                        if(!completed)throw new WatchDeveloperLockdown.Failure("MISSING_INSTALL_COMPLETION");
                    }
                }
            }
            // Watch may close an idle lockdown control socket during a long transfer.
            try(var lockdown=new WatchDeveloperLockdown(this::connect,device,store.load(),store::save,stage->status(stage,null),this::cancelled)) {
                status("VERIFYING_INSTALL",null);
                try(var inventory=lockdown.service(WatchDeveloperService.INVENTORY)) {
                    WatchDeveloperLockdown.write(inventory.getOutputStream(),Map.of("Command","Lookup","ClientOptions",Map.of("BundleIDs",List.of(bundle))));
                    var reply=WatchDeveloperLockdown.read(inventory.getInputStream());WatchDeveloperLockdown.requireSuccess(reply);
                    if(!(reply.get("LookupResult") instanceof Map<?,?> result) || !(result.get(bundle) instanceof Map<?,?> installed)
                            || !bundle.equals(installed.get("CFBundleIdentifier")) || !(installed.get("Path") instanceof String path) || !path.endsWith(".app")
                            || !Objects.equals(info.get("CFBundleVersion"),installed.get("CFBundleVersion"))
                            || Boolean.TRUE.equals(installed.get("IsPlaceholder")))throw new WatchDeveloperLockdown.Failure("INSTALL_VERIFICATION_FAILED");
                }
                check();status("INSTALLED",null);
            }
        }catch(Exception failure) {
            String code=failure instanceof WatchDeveloperLockdown.Failure known?known.code:"DEVELOPER_INSTALL_FAILED";
            status(cancelled()?"CANCELLED":"FAILED",code);
        }finally {
            for(Socket socket:sockets)try{socket.close();}catch(IOException ignored){ }
            for(Path service:services)try{Files.write(service.resolve("cancel"),new byte[0]);}catch(IOException ignored){ }
        }
    }
    private Socket connect(int port,String service) throws Exception {
        check();UUID id=UUID.randomUUID();byte[] token=new byte[32];new SecureRandom().nextBytes(token);
        Path request=files.resolve("watch-developer-services").resolve(id.toString());Files.createDirectories(request);services.add(request);
        Files.write(request.resolve("request.bplist"),AppleBinaryPropertyList.encode(Map.of("id",id.toString(),"pair",pair,"epoch",epoch.toString(),
                "expiresAt",System.currentTimeMillis()+600_000L,"port",(long)port,"service",service,"token",token)),StandardOpenOption.CREATE_NEW);
        var relay = WatchDeveloperService.open(files, id, pair, epoch);
        if (!PluginWatchLink.openStream(relay)) {
            relay.close();
            throw new WatchDeveloperLockdown.Failure("WATCH_DISCONNECTED");
        }
        relay.startPump();
        long deadline=System.nanoTime()+40_000_000_000L;Path endpoint=request.resolve("endpoint.bplist");
        while(!Files.exists(endpoint)){check();if(System.nanoTime()>=deadline)throw new WatchDeveloperLockdown.Failure("SERVICE_CONNECT_TIMEOUT");Thread.sleep(100);}
        if(Files.size(endpoint)>4096)throw new IOException("Invalid developer endpoint");
        Object decoded=AppleBinaryPropertyList.decodeBounded(Files.readAllBytes(endpoint),4096);
        if(!(decoded instanceof Map<?,?> value) || !(value.get("port") instanceof Long localPort) || localPort<1024 || localPort>65535
                || "CLOSED".equals(value.get("status")))throw new WatchDeveloperLockdown.Failure("SERVICE_CLOSED");
        Socket socket=new Socket();sockets.add(socket);socket.setSendBufferSize(32768);socket.connect(new InetSocketAddress("127.0.0.1",localPort.intValue()),5000);socket.setSoTimeout(35000);socket.setTcpNoDelay(true);
        try{socket.getOutputStream().write(token);if(socket.getInputStream().read()!=1)throw new WatchDeveloperLockdown.Failure("SERVICE_CLOSED");}
        finally{Arrays.fill(token,(byte)0);}
        socket.setSoTimeout(20000);return socket;
    }
    private boolean cancelled(){return Files.exists(directory.resolve("cancel"));}
    private void check() throws WatchDeveloperLockdown.Failure {
        if(cancelled())throw new WatchDeveloperLockdown.Failure("CANCELLED");
        if(!pair.equals(PluginWatchLink.currentPairing()) || !epoch.equals(PluginWatchLink.readyEpoch()))throw new WatchDeveloperLockdown.Failure("WATCH_DISCONNECTED");
    }
    private void status(String phase,String code){WatchAppSigningJobs.status(directory,phase,code);}
    private void transferProgress(long sent,long total,long started){WatchAppSigningJobs.status(directory,WatchAppInstallProgress.transfer(sent,total,(System.nanoTime()-started)/1_000_000L));}
}
