package dev.applewatchandroid.bridge;

import android.content.*;
import android.os.*;
import java.util.*;
import java.util.function.Consumer;

/** Forwards signature-authorized Companion requests to the separate, private authentication process. */
final class AppleAuthenticationBroker implements AutoCloseable {
    private final Context context;private final Handler main=new Handler(Looper.getMainLooper());
    private final Map<String,Consumer<Bundle>> pending=new HashMap<>();
    private final ArrayDeque<Message> waiting=new ArrayDeque<>();
    private Messenger remote;private boolean bound,closed;
    private final Messenger replies=new Messenger(new Handler(Looper.getMainLooper()) {
        @Override public void handleMessage(Message message) {
            if(message.sendingUid!=android.os.Process.myUid())return;
            Bundle data=message.getData();String id=data.getString("requestId");var callback=pending.remove(id);
            Bundle result=new Bundle();byte[] proof=data.getByteArray("watchAnisetteProof");
            byte[] octagon=data.getByteArray("nativeOctagonFrame");
            char[] token=data.getCharArray("watchPasswordlessToken"),password=data.getCharArray("watchVerifiedPassword"),identity=data.getCharArray("watchIdentityToken");
            try{if(callback!=null){result.putString("status",data.getString("status","UNAVAILABLE"));
                for(String key:List.of("watchCompanionClientInfo","watchCompanionDeviceId","watchAccountName","watchAltDsid","recoveryOptions","stage","developerTeams","installJob","appName","bundleIdentifier","minimumWatchOs","appExpiresAt","installError","developerCertificates")){String value=data.getString(key);if(value!=null)result.putString(key,value);}
                if(data.containsKey("serverCode"))result.putLong("serverCode",data.getLong("serverCode"));
                if(data.containsKey("httpStatus"))result.putInt("httpStatus",data.getInt("httpStatus"));
                if(data.getBoolean("watchAccountForgotten"))result.putBoolean("watchAccountForgotten",true);
                if(proof!=null)result.putByteArray("watchAnisetteProof",proof);
                if(octagon!=null)result.putByteArray("nativeOctagonFrame",octagon);
                if(token!=null)result.putCharArray("watchPasswordlessToken",token);
                if(password!=null)result.putCharArray("watchVerifiedPassword",password);
                if(identity!=null)result.putCharArray("watchIdentityToken",identity);
                callback.accept(result);
            }}finally{if(octagon!=null)Arrays.fill(octagon,(byte)0);if(proof!=null)Arrays.fill(proof,(byte)0);if(token!=null)Arrays.fill(token,'\0');if(password!=null)Arrays.fill(password,'\0');if(identity!=null)Arrays.fill(identity,'\0');data.clear();result.clear();}
        }
    });
    private final ServiceConnection connection=new ServiceConnection() {
        public void onServiceConnected(ComponentName name,IBinder binder) {
            remote=new Messenger(binder);while(!waiting.isEmpty())send(waiting.remove());
        }
        public void onServiceDisconnected(ComponentName name){remote=null;failAll();if(bound){context.unbindService(this);bound=false;}}
        public void onBindingDied(ComponentName name){remote=null;failAll();if(bound){context.unbindService(this);bound=false;}}
    };
    AppleAuthenticationBroker(Context context){this.context=context;}
    static boolean handles(String method){return method!=null && Set.of("watchAppImport","watchAppSign","watchAppCertificates","appleAuthStatus","appleAuthDeveloperStatus","appleAuthDeveloperTeams","appleAuthPrepare","appleAuthDeveloperPrepare","appleAuthDeveloperCheck","appleAuthMacProofCheck","appleAuthDeveloperCancel","appleAuthLogin","appleAuthRequestCode","appleAuthVerifyCode","appleAuthCancel","appleAuthSignOut","appleAuthTrustStart","appleAuthTrustVerifyCode","appleAuthTrustRequestCode","appleAuthTrustCancel","appleAuthRecoveryStart","appleAuthRecoveryVerifyCode","appleAuthRecoveryRequestCode","appleAuthRecoveryVerifyDevice","appleAuthRecoveryStatus","appleAuthRecoveryClose","appleAuthRecoveryCancel").contains(method);}
    void request(String id,String method,Bundle args,Consumer<Bundle> callback) {
        if(closed || pending.size()>=8){callback.accept(status("UNAVAILABLE"));return;}
        Bundle data=new Bundle();data.putString("requestId",id);data.putString("method",method);
        byte[] octagon=args.getByteArray("nativeOctagonFrame");if(octagon!=null)data.putByteArray("nativeOctagonFrame",octagon.clone());args.remove("nativeOctagonFrame");
        for(String key:List.of("appleId","password","verificationCode","devicePasscode","recoveryOption","watchContextPair","watchContextEpoch","watchContextTarget","watchContextProof","contentUri","installJob","teamId","certificateRef")){String value=args.getString(key);if(value!=null)data.putString(key,value);args.remove(key);}
        Message message=Message.obtain(null,1);message.setData(data);message.replyTo=replies;pending.put(id,callback);
        if(!bound) {
            bound=context.bindService(new Intent(context,AppleAuthenticationService.class),connection,Context.BIND_AUTO_CREATE);
            if(!bound){message.getData().clear();failAll();return;}
        }
        if(remote==null)waiting.add(message);else send(message);
        main.postDelayed(()->{
            var expired=pending.remove(id);
            if(expired!=null){
                waiting.removeIf(queued->{if(id.equals(queued.getData().getString("requestId"))){queued.getData().clear();return true;}return false;});
                expired.accept(status("TIMEOUT"));
            }
        },method.equals("watchAppSign")||method.startsWith("appleAuthTrust")||method.startsWith("appleAuthRecovery")||method.startsWith("appleAuthWatchEnroll")?240_000:120_000);
    }
    private void send(Message message) {
        try{remote.send(message);}catch(RemoteException invalid){failAll();}
        finally{message.getData().clear();}
    }
    private static Bundle status(String status){Bundle data=new Bundle();data.putString("status",status);return data;}
    private void failAll(){for(Message m:waiting)m.getData().clear();waiting.clear();var callbacks=new ArrayList<>(pending.values());pending.clear();for(var callback:callbacks)callback.accept(status("AUTH_PROCESS_UNAVAILABLE"));}
    public void close(){closed=true;failAll();if(bound){context.unbindService(connection);bound=false;}main.removeCallbacksAndMessages(null);}
}
