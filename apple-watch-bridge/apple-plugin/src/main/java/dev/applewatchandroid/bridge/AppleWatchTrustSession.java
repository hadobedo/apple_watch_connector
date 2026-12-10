package dev.applewatchandroid.bridge;

import android.content.Context;
import android.os.*;
import java.io.*;
import java.util.*;

/** Native exchange: preflight stops at the applicant; an explicitly supplied signer can issue one voucher. */
final class AppleWatchTrustSession implements AutoCloseable {
    private final Context context;private final UUID pair,transport;
    private final long epoch,deadline;
    private final AppleOctagonSponsor sponsor;
    private String applicantPeer;
    private UUID session,expectedReply;private String stage="WAIT_INITIAL";private boolean closed;
    AppleWatchTrustSession(Context context,String pair,String transport)throws Exception {
        this(context,pair,transport,null);
    }
    AppleWatchTrustSession(Context context,String pair,String transport,AppleOctagonSponsor sponsor)throws Exception {
        this.context=context.getApplicationContext();this.pair=UUID.fromString(pair);this.transport=UUID.fromString(transport);deadline=SystemClock.elapsedRealtime()+120000;
        this.sponsor=sponsor;
        try(var account=new AppleAccountStore(context).load();var verified=account==null?null:new AppleRecoveredSponsorStore(context,account.accountIdentifier()).loadVerifiedContext()) {
            if(verified==null)throw new IOException("Verified recovery required");epoch=verified.epoch();
            if(sponsor!=null&&sponsor.epoch()!=epoch)throw new SecurityException("Signer epoch changed");
        }
    }
    Bundle begin(){return reply("WATCH_TRUST_WAITING",outgoing(null,false,NativeOctagonPacket.poke()));}
    Bundle receive(byte[] bytes) {
        try(var frame=NativeOctagonWire.decode(bytes);var packet=NativeOctagonPacket.envelope(frame.payload())) {
            if(closed||SystemClock.elapsedRealtime()>=deadline||!pair.equals(frame.pair())||!transport.equals(frame.epoch()))throw new SecurityException("Watch trust session changed");
            if(packet.type()==2){close();return reply("WATCH_TRUST_REMOTE_REFUSED",null);}
            if(packet.type()!=1||!frame.expectsReply())throw new IllegalArgumentException("Watch trust reply request unavailable");
            if("WAIT_INITIAL".equals(stage)) {
                if(frame.responseTo()!=null||!NativeOctagonPacket.initial(packet.packet(),NativeLzfse::decode))throw new IllegalArgumentException("Watch trust initial packet rejected");
                session=packet.session();stage="WAIT_APPLICANT";
                return reply("WATCH_TRUST_WAITING",outgoing(frame.message(),true,NativeOctagonPacket.epoch(session,epoch)));
            }
            if(!"WAIT_APPLICANT".equals(stage)||!session.equals(packet.session())||!expectedReply.equals(frame.responseTo()))throw new SecurityException("Watch trust reply correlation failed");
            // The authenticated paired IDS channel is the native hardware binding. Verify its signed Watch identity.
            try(var applicant=NativeOctagonPacket.applicant(packet.packet(),NativeLzfse::decode,null,null,epoch)) {
                if(sponsor!=null) {
                    byte[] voucher=sponsor.vouch(session,applicant);
                    try {
                        applicantPeer=applicant.peerId;stage="VOUCHER_ISSUED";closed=true;
                        return reply("WATCH_ENROLL_VOUCHER_ISSUED",outgoing(frame.message(),true,voucher));
                    }finally{Arrays.fill(voucher,(byte)0);}
                }
                stage="APPLICANT_VERIFIED";closed=true;return reply("WATCH_TRUST_APPLICANT_VERIFIED",null);
            }
        }catch(Exception failure){closed=true;Bundle result=reply("WATCH_TRUST_PREFLIGHT_FAILED",null);result.putString("errorClass",failure.getClass().getSimpleName());save(result);return result;}
    }
    private byte[] outgoing(UUID responseTo,boolean expects,byte[] payload) {
        try(var frame=new NativeOctagonWire.Frame(pair,transport,UUID.randomUUID(),responseTo,expects,payload)) {
            if(expects)expectedReply=frame.message();return NativeOctagonWire.encode(frame);
        }finally{Arrays.fill(payload,(byte)0);}
    }
    private Bundle reply(String status,byte[] frame) {
        Bundle result=new Bundle();result.putString("status",status);result.putString("stage",stage);result.putBoolean("trustWritten",false);result.putBoolean("voucherIssued","VOUCHER_ISSUED".equals(stage));
        if(frame!=null)result.putByteArray("nativeOctagonFrame",frame);save(result);return result;
    }
    private void save(Bundle result) {
        try {
            var data=new org.json.JSONObject();for(String key:List.of("status","stage","errorClass","trustWritten","voucherIssued"))if(result.containsKey(key))data.put(key,result.get(key));
            try(var out=new FileOutputStream(new File(context.getNoBackupFilesDir(),"apple-watch-enrollment-status.json"))) {
                android.system.Os.fchmod(out.getFD(),0600);out.write(data.toString().getBytes(java.nio.charset.StandardCharsets.UTF_8));
            }
        }catch(Exception ignored){ }
    }
    public void close(){closed=true;session=expectedReply=null;}
    String applicantPeer(){return applicantPeer;}
}
