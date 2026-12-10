package dev.applewatchandroid.bridge;

import android.content.Context;
import android.os.*;
import java.util.*;
import java.util.function.Consumer;

/** One explicitly armed native preflight. No background retry, voucher or enrollment assertion. */
final class WatchOctagonSetup implements AutoCloseable {
    private static volatile WatchOctagonSetup active;
    private static final InitialInbox INITIALS=new InitialInbox();
    /** One verified paired initial packet, including its real reply UUID; never a synthetic correlation. */
    static final class InitialInbox implements AutoCloseable {
        private byte[] pending;private UUID pair,epoch;private long received;
        synchronized boolean offer(byte[] bytes,UUID expectedPair,UUID expectedEpoch,long now) {
            try(var frame=NativeOctagonWire.decode(bytes);var packet=NativeOctagonPacket.envelope(frame.payload())) {
                if(!frame.pair().equals(expectedPair)||!frame.epoch().equals(expectedEpoch)||frame.responseTo()!=null||!frame.expectsReply()
                        ||packet.type()!=1||!NativeOctagonPacket.initial(packet.packet(),NativeLzfse::decode))return false;
                close();pending=bytes.clone();pair=frame.pair();epoch=frame.epoch();received=now;return true;
            }catch(IllegalArgumentException invalid){return false;}
        }
        synchronized byte[] take(UUID expectedPair,UUID expectedEpoch,long now) {
            if(pending==null)return null;byte[] bytes=pending;pending=null;
            if(!pair.equals(expectedPair)||!epoch.equals(expectedEpoch)||now<received||now-received>=120000){Arrays.fill(bytes,(byte)0);return null;}
            return bytes;
        }
        public synchronized void close(){if(pending!=null)Arrays.fill(pending,(byte)0);pending=null;pair=epoch=null;}
    }
    private final Handler main=new Handler(Looper.getMainLooper());
    private final AppleAuthenticationBroker authentication;
    private final String pair;private final UUID epoch;
    private final boolean enrolling;
    private final Consumer<String> completion;private boolean closed,prepared;
    private WatchOctagonSetup(Context context,String pair,UUID epoch,Consumer<String> completion,boolean enrolling) {
        this.pair=pair;this.epoch=epoch;this.completion=completion;this.enrolling=enrolling;authentication=new AppleAuthenticationBroker(context.getApplicationContext());
    }
    static void startReadOnly(Context context,Consumer<String> completion) {
        start(context,completion,false);
    }
    static void startEnrollment(Context context,Consumer<String> completion) { start(context,completion,true); }
    static void cancelEnrollment(){if(active!=null&&active.enrolling)active.finish("WATCH_ENROLL_CLOSED");}
    private static void start(Context context,Consumer<String> completion,boolean enrolling) {
        if(Looper.myLooper()!=Looper.getMainLooper())throw new IllegalStateException("Main looper required");
        if(active!=null){completion.accept("BUSY");return;}
        String pair=PluginWatchLink.currentPairing();UUID epoch=PluginWatchLink.readyEpoch();
        if(pair==null||epoch==null||!pair.equals(context.getSharedPreferences("watch_apple_account",Context.MODE_PRIVATE).getString("savedPair",null))){completion.accept("WATCH_NOT_CONNECTED");return;}
        var setup=new WatchOctagonSetup(context,pair,epoch,completion,enrolling);active=setup;
        Bundle args=new Bundle();args.putString("watchContextPair",pair);args.putString("watchContextEpoch",epoch.toString());
        setup.authentication.request(UUID.randomUUID().toString(),enrolling?"appleAuthWatchEnrollNativePrepare":"appleAuthOctagonPrepare",args,setup::result);
        setup.main.postDelayed(()->setup.finish("WATCH_TRUST_PREFLIGHT_TIMEOUT"),125000);
    }
    private boolean current(){return !closed&&pair.equals(PluginWatchLink.currentPairing())&&epoch.equals(PluginWatchLink.readyEpoch());}
    static void receive(byte[] bytes) {
        WatchOctagonSetup setup=active;
        if(setup==null) {
            String pair=PluginWatchLink.currentPairing();UUID epoch=PluginWatchLink.readyEpoch();
            if(pair!=null&&epoch!=null)INITIALS.offer(bytes,UUID.fromString(pair),epoch,SystemClock.elapsedRealtime());
            return;
        }
        byte[] copy=bytes.clone();
        setup.main.post(()->{
            try {
                if(!setup.current()){setup.finish("WATCH_NOT_CONNECTED");return;}
                if(!setup.prepared)INITIALS.offer(copy,UUID.fromString(setup.pair),setup.epoch,SystemClock.elapsedRealtime());
                else setup.packet(copy);
            }finally{Arrays.fill(copy,(byte)0);}
        });
    }
    private void packet(byte[] bytes) {
        Bundle args=new Bundle();args.putByteArray("nativeOctagonFrame",bytes);
        authentication.request(UUID.randomUUID().toString(),enrolling?"appleAuthWatchEnrollNativePacket":"appleAuthOctagonPacket",args,this::result);
    }
    private void result(Bundle result) {
        if(!current()){finish("WATCH_NOT_CONNECTED");return;}
        String status=result.getString("status","WATCH_TRUST_PREFLIGHT_FAILED");byte[] bytes=result.getByteArray("nativeOctagonFrame");
        if(!prepared&&"WATCH_TRUST_WAITING".equals(status)) {
            prepared=true;byte[] initial=INITIALS.take(UUID.fromString(pair),epoch,SystemClock.elapsedRealtime());
            if(initial!=null)try{packet(initial);return;}finally{Arrays.fill(initial,(byte)0);}
        }
        if(bytes!=null)try(var frame=NativeOctagonWire.decode(bytes)) {
            if(!pair.equals(frame.pair().toString())||!epoch.equals(frame.epoch())||!PluginWatchLink.send(epoch, NativeOctagonPacket.TOPIC,
                    IdsSocketPairCodec.COMMAND_DICTIONARY, -1, frame.message(), frame.responseTo(),
                    frame.expectsReply(), 0, 2, frame.payload())){finish("WATCH_NOT_CONNECTED");return;}
        }catch(IllegalArgumentException invalid){finish("WATCH_TRUST_PREFLIGHT_FAILED");return;}
        if(!"WATCH_TRUST_WAITING".equals(status))finish(status);
    }
    private void finish(String status){if(closed)return;close();completion.accept(status);}
    public void close(){if(closed)return;closed=true;main.removeCallbacksAndMessages(null);authentication.close();if(active==this)active=null;}
}
