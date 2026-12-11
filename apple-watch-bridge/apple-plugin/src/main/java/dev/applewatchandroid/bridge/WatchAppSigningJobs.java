package dev.applewatchandroid.bridge;

import android.content.Context;
import dev.applewatchandroid.bridge.appleplugin.R;
import android.net.Uri;
import android.os.Bundle;
import java.io.*;
import java.nio.file.*;
import java.security.*;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.*;
import dev.applewatchandroid.bridge.signer.WatchAppSigner;

/** Private account-worker import/provision/sign jobs. No signing key or account token crosses IPC. */
final class WatchAppSigningJobs {
    private final Context context;
    WatchAppSigningJobs(Context context){this.context=context;}
    Bundle importApp(String source) {
        Bundle result=new Bundle();UUID id=UUID.randomUUID();Path directory=directory(id);
        try {
            Uri uri=Uri.parse(source);
            if(!"content".equals(uri.getScheme()))throw new IOException("Choose an IPA using Android's file picker");
            Files.createDirectories(directory);
            try(var input=context.getContentResolver().openInputStream(uri);
                var output=Files.newOutputStream(directory.resolve("source.ipa"),StandardOpenOption.CREATE_NEW)) {
                if(input==null)throw new IOException("Selected file is unavailable");
                byte[] buffer=new byte[65536];long bytes=0;
                for(int n;(n=input.read(buffer))!=-1;){bytes+=n;if(bytes>512L*1024*1024)throw new IOException("IPA exceeds size limit");output.write(buffer,0,n);}
            }
            var manifest=WatchAppPackageInspector.inspectForSigning(directory.resolve("source.ipa"),"10.255.255");
            if(!manifest.independent())throw new IOException("This app requires an iPhone companion");
            result.putString("status","APP_READY_FOR_SIGNING");result.putString("installJob",id.toString());
            result.putString("appName",manifest.name());result.putString("bundleIdentifier",manifest.bundleIdentifier());
            result.putString("minimumWatchOs",manifest.minimumWatchOs());
            Files.write(directory.resolve("summary.bplist"),AppleBinaryPropertyList.encode(Map.of("appName",manifest.name(),"bundleIdentifier",manifest.bundleIdentifier(),"minimumWatchOs",manifest.minimumWatchOs())));
            // This import replaces any earlier unsigned one; the current job and recent running jobs are kept.
            WatchAppJobCleanup.sweepJobs(context.getFilesDir().toPath(),id,0,System.currentTimeMillis());
        }catch(Exception failure){result.putString("status","APP_IMPORT_FAILED");result.putString("installError",safeError(failure));remove(directory);}
        return result;
    }
    Bundle sign(Bundle arguments,AppleDeveloperPortal portal,String account) {
        Bundle result=new Bundle();Path directory=null;byte[] key=null;
        try {
            UUID id=UUID.fromString(arguments.getString("installJob"));Path requested=directory(id);
            String team=arguments.getString("teamId"),pair=arguments.getString("watchContextPair"),epoch=arguments.getString("watchContextEpoch"),request=arguments.getString("watchContextTarget");
            // Leave an already-signed (possibly installing) job's status and files alone.
            if(Files.exists(requested.resolve("install.bplist")) || Files.exists(requested.resolve("Application.app")))throw new IOException("Import this app again before retrying signing");
            if(!Files.isRegularFile(requested.resolve("source.ipa")))throw new IOException("Import this app again before retrying signing");
            directory=requested;
            var target=target(context.getFilesDir().toPath(),pair,epoch,request);
            String device=(String)target.get("UDID"),version=(String)target.get("systemVersion");
            if(!(device instanceof String) || !device.matches("[A-Fa-f0-9-]{16,128}") || version==null)throw new IOException("Watch did not report its device identity");
            boolean ownTeam=WatchAppProvisioning.teams(portal).stream().anyMatch(value->value.id().equals(team));
            if(!ownTeam)throw new IOException("Choose one of your Apple development teams");
            var manifest=WatchAppPackageInspector.inspectForSigning(directory.resolve("source.ipa"),version);
            WatchAppInstallProgress.select(context.getFilesDir().toPath(),id,pair,manifest.name());
            var store=new AppleSigningKeyStore(context,account,team);
            Path jobDirectory=directory;
            var provisioned=WatchAppProvisioning.provision(portal,team,device,manifest.bundleIdentifier(),store.identity(),store.machine(),store::beforeCsr,store::rejectedCsr,
                    stage->status(jobDirectory,stage,null));
            status(directory,"VERIFYING_PROFILE",null);
            var roots=new ArrayList<X509Certificate>();
            for(int resource:new int[]{R.raw.apple_root_ca,R.raw.apple_root_ca_g3})try(var input=context.getResources().openRawResource(resource)){roots.add(AppleProvisioningProfile.certificate(input.readAllBytes()));}
            X509Certificate wwdr;
            try(var input=context.getResources().openRawResource(R.raw.apple_wwdr_g3)){wwdr=AppleProvisioningProfile.certificate(input.readAllBytes());}
            var verified=AppleProvisioningProfile.verify(provisioned.profile(),provisioned.certificate(),store.identity().getPrivate(),team,provisioned.bundleIdentifier(),device,roots,List.of(wwdr),Instant.now());
            Path app=WatchAppStaging.extract(directory.resolve("source.ipa"),manifest,directory);
            String executable=WatchAppStaging.prepare(app,provisioned.bundleIdentifier());
            status(directory,"SIGNING_APP",null);key=store.identity().getPrivate().getEncoded();
            int signed=WatchAppSigner.signBundle(app.toString(),key,provisioned.certificate(),provisioned.profile());
            if(signed!=0)throw new IOException("Native signer failed ("+signed+")");
            Path archive=directory.resolve("app.streamzip");WatchAppArchive.write(app,executable,archive);
            long expanded;
            try(var files=Files.walk(app)){expanded=files.filter(Files::isRegularFile).mapToLong(file->{try{return Files.size(file);}catch(IOException unavailable){throw new java.io.UncheckedIOException(unavailable);}}).sum();}
            var digest=MessageDigest.getInstance("SHA-256");
            try(var input=Files.newInputStream(archive)){byte[] buffer=new byte[65536];for(int n;(n=input.read(buffer))!=-1;)digest.update(buffer,0,n);}
            var descriptor=new LinkedHashMap<String,Object>();descriptor.put("version",1L);descriptor.put("job",id.toString());descriptor.put("pair",pair);descriptor.put("epoch",epoch);
            descriptor.put("expiresAt",System.currentTimeMillis()+600_000L);descriptor.put("bundle",provisioned.bundleIdentifier());
            descriptor.put("watchUdid",device);
            descriptor.put("profileName",verified.uuid()+".mobileprovision");descriptor.put("profile",provisioned.profile());
            descriptor.put("expandedBytes",expanded);descriptor.put("archiveBytes",Files.size(archive));descriptor.put("archiveSha256",digest.digest());
            Files.write(directory.resolve("install.bplist"),AppleBinaryPropertyList.encode(descriptor),StandardOpenOption.CREATE_NEW);
            status(directory,"SIGNED_READY",null);result.putString("status","SIGNED_READY");result.putString("installJob",id.toString());result.putString("appExpiresAt",verified.expiry().toString());
            result.putString("bundleIdentifier",provisioned.bundleIdentifier());
        }catch(Exception | LinkageError failure){
            result.putString("status","APP_SIGNING_FAILED");result.putString("installError",safeError(failure));
            if(directory!=null)status(directory,"FAILED",safeError(failure));
            if(failure instanceof AppleDeveloperPortal.Failure apple){result.putInt("httpStatus",apple.httpStatus);if(apple.appleCode!=null)result.putLong("serverCode",apple.appleCode);}
        }finally{if(key!=null)Arrays.fill(key,(byte)0);}
        return result;
    }
    static Map<String,Object> target(Path files,String pair,String epoch,String request) throws IOException {
        Path path=files.resolve("apple-watch-auth-target.bplist");
        if(Files.size(path)>65536)throw new IOException("Invalid Watch identity read");
        Object decoded=AppleBinaryPropertyList.decode(Files.readAllBytes(path));
        if(!(decoded instanceof Map<?,?> data) || pair==null || epoch==null || request==null || !pair.equals(data.get("pair")) || !epoch.equals(data.get("epoch")) || !request.equals(data.get("request"))
                || !(data.get("expiresAt") instanceof Long expiry) || expiry<=System.currentTimeMillis() || expiry-System.currentTimeMillis()>120_000
                || !(data.get("fields") instanceof Map<?,?> fields))throw new IOException("Watch identity read expired");
        var result=new LinkedHashMap<String,Object>();for(var entry:fields.entrySet())if(entry.getKey() instanceof String name)result.put(name,entry.getValue());
        if(data.get("software") instanceof Map<?,?> software)for(String key:List.of("systemVersion","buildVersion"))if(software.get(key) instanceof String value)result.put(key,value);
        return result;
    }
    private Path directory(UUID id){return context.getFilesDir().toPath().resolve("watch-app-install").resolve(id.toString());}
    static void status(Path directory,String status,String error) {
        var value=new LinkedHashMap<String,Object>();value.put("status",status);if(error!=null)value.put("code",error);
        status(directory,value);
    }
    static void status(Path directory,Map<String,?> value) {
        try {
            var stamped=new LinkedHashMap<String,Object>(value);stamped.put("updatedAt",System.currentTimeMillis());
            Path temp=Files.createTempFile(directory,"status-",".bplist");Files.write(temp,AppleBinaryPropertyList.encode(stamped));Files.move(temp,directory.resolve("status.bplist"),StandardCopyOption.ATOMIC_MOVE,StandardCopyOption.REPLACE_EXISTING);
            // A finished job never needs its IPA, bundle or archives again; retrying starts from a fresh import.
            if(WatchAppInstallProgress.terminal(stamped.get("status") instanceof String phase?phase:null))WatchAppJobCleanup.releaseArtifacts(directory);
        }catch(IOException ignored){ }
    }
    private static String safeError(Throwable failure){
        if(failure instanceof AppleDeveloperPortal.Failure apple && Long.valueOf(7460).equals(apple.appleCode))return "Apple development-certificate limit reached (7460). Review signing certificates before retrying.";
        if(failure instanceof AppleDeveloperPortal.Failure apple)return "Apple refused "+(apple.operation==null?"the developer request":switch(apple.operation){case TEAMS->"team lookup";case DEVICES,ADD_DEVICE->"Watch registration";case CERTIFICATES,SUBMIT_CSR->"certificate setup";case APP_IDS,ADD_APP_ID->"app registration";case PROFILE->"provisioning";case REVOKE_CERTIFICATE->"certificate revocation";})+" (HTTP "+apple.httpStatus+(apple.appleCode==null?"":", code "+apple.appleCode)+").";
        return failure.getClass().getSimpleName();
    }
    private static void remove(Path path){WatchAppJobCleanup.remove(path);}
}
