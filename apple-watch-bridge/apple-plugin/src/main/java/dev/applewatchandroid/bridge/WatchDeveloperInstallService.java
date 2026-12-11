package dev.applewatchandroid.bridge;

import android.app.Service;
import android.content.Intent;
import android.os.*;
import java.util.UUID;
import java.nio.file.*;
import java.util.*;

/** Keeps developer installation independent of the review Activity's lifetime. Not exported. */
public final class WatchDeveloperInstallService extends Service {
    private final Handler main=new Handler(Looper.getMainLooper());
    private static volatile boolean busy,queued;
    private AppleAuthenticationBroker authentication;
    /** Whether this process is queuing, signing or installing a job; statuses without one are abandoned. */
    static boolean active(){return busy || queued || WatchDeveloperInstaller.active();}
    static synchronized boolean queueSigning(android.content.Context context,UUID job,String team) {
        if(busy || queued)return false;queued=true;
        try {
            String pair=PluginWatchLink.currentPairing();if(pair==null)throw new IllegalStateException("Watch disconnected");
            var directory=context.getFilesDir().toPath().resolve("watch-app-install").resolve(job.toString());
            Path summary=directory.resolve("summary.bplist");if(Files.size(summary)>65536)throw new IllegalArgumentException("Invalid app summary");
            var decoded=AppleAuthenticationPlist.decode(Files.readAllBytes(summary));
            WatchAppInstallProgress.select(context.getFilesDir().toPath(),job,pair,(String)decoded.get("appName"));
            WatchAppSigningJobs.status(directory,"CHECKING_WATCH",null);
            context.startService(new Intent(context,WatchDeveloperInstallService.class).putExtra("job",job.toString()).putExtra("teamId",team).putExtra("pair",pair));return true;
        }catch(Exception failure){queued=false;throw new IllegalStateException("Install could not be queued",failure);}
    }
    @Override public android.os.IBinder onBind(Intent intent){return null;}
    @Override public int onStartCommand(Intent intent,int flags,int startId) {
        if(busy)return START_NOT_STICKY;
        queued=false;
        UUID job;
        try{job=UUID.fromString(intent.getStringExtra("job"));}catch(Exception invalid){stopSelf(startId);return START_NOT_STICKY;}
        var directory=getFilesDir().toPath().resolve("watch-app-install").resolve(job.toString());
        WatchAppJobCleanup.sweepAsync(this,job);
        String team=intent.getStringExtra("teamId");
        String pair=PluginWatchLink.currentPairing();UUID epoch=PluginWatchLink.readyEpoch(),request=UUID.randomUUID();
        if(pair==null || epoch==null || (intent.hasExtra("pair") && !pair.equals(intent.getStringExtra("pair"))) || !PluginWatchLink.sendCommand("REQUEST_REGISTRY",request,epoch)) {
            WatchAppSigningJobs.status(directory,"FAILED","WATCH_DISCONNECTED");stopSelf(startId);return START_NOT_STICKY;
        }
        busy=true;WatchAppSigningJobs.status(directory,team!=null?"CHECKING_WATCH":"CONNECTING_DEVELOPER",null);long deadline=SystemClock.elapsedRealtime()+60_000;
        main.post(new Runnable(){public void run(){
            if(!pair.equals(PluginWatchLink.currentPairing()) || !epoch.equals(PluginWatchLink.readyEpoch())) {
                fail("WATCH_DISCONNECTED");return;
            }
            String device;
            try {
                device=(String)WatchAppSigningJobs.target(getFilesDir().toPath(),pair,epoch.toString(),request.toString()).get("UDID");
                if(device==null || !device.matches("[A-Fa-f0-9-]{16,128}"))throw new IllegalArgumentException();
            }catch(Exception pending){
                if(SystemClock.elapsedRealtime()<deadline){main.postDelayed(this,250);return;}fail("WATCH_IDENTITY_TIMEOUT");return;
            }
            if(team!=null) {
                var arguments=new Bundle();arguments.putString("installJob",job.toString());arguments.putString("teamId",team);
                arguments.putString("watchContextPair",pair);arguments.putString("watchContextEpoch",epoch.toString());arguments.putString("watchContextTarget",request.toString());
                authentication=new AppleAuthenticationBroker(WatchDeveloperInstallService.this);
                authentication.request(UUID.randomUUID().toString(),"watchAppSign",arguments,reply->{
                    if(!"SIGNED_READY".equals(reply.getString("status"))) {
                        var failure=new LinkedHashMap<String,Object>();failure.put("status","FAILED");failure.put("code",reply.getString("status","APP_SIGNING_FAILED"));
                        if(reply.containsKey("serverCode"))failure.put("serverCode",reply.getLong("serverCode"));
                        WatchAppSigningJobs.status(directory,failure);busy=false;stopSelf();return;
                    }
                    startInstaller(device);
                });
            }else startInstaller(device);
        }
        private void startInstaller(String device) {
            if(!WatchDeveloperInstaller.start(WatchDeveloperInstallService.this,job,pair,epoch,device,intent.getBooleanExtra("verifyOnly",false),()->main.post(()->{busy=false;stopSelf();})))fail("INSTALLER_BUSY");
        }
        private void fail(String code){WatchAppSigningJobs.status(directory,"FAILED",code);busy=false;stopSelf();}});
        return START_NOT_STICKY;
    }
    @Override public void onDestroy(){busy=false;queued=false;if(authentication!=null)authentication.close();main.removeCallbacksAndMessages(null);super.onDestroy();}
}
