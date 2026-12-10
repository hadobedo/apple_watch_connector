package dev.applewatchandroid.bridge;

import android.content.Context;
import android.os.*;
import java.security.SecureRandom;
import java.util.*;

/** Explicit same-account authorization and one pair-bound native voucher; never resets or replaces accounts. */
final class AppleWatchEnrollment implements AutoCloseable {
    private final Context context;
    private final String accountId,username,pair,transport;
    private final AppleRecoveredSponsorStore recovery;
    private final MacAppleAnisette proof;
    private AppleAuthenticationClient login;
    private AppleAccountCredentials fresh;
    private AppleKeychainCloudSession cloud;
    private ApplePeerDirectory directory;
    private AppleRecoveredSponsorStore.Verified recovered;
    private AppleWatchTrustSession nativeSession;
    private String state="WATCH_ENROLL_AUTH_REQUIRED",stage="APPLE_AUTH",applicant;
    private boolean voucherIssued;
    private volatile boolean cancelled;

    AppleWatchEnrollment(Context context,AppleAccountCredentials saved,String pair,String transport)throws Exception {
        this.context=context.getApplicationContext();this.pair=UUID.fromString(pair).toString();this.transport=UUID.fromString(transport).toString();
        username=saved.username();accountId=saved.accountIdentifier();recovery=new AppleRecoveredSponsorStore(context,accountId);
        proof=new MacAppleAnisette(context);login=new AppleAuthenticationClient(proof,new AppleAuthenticationHttps(),SystemClock::elapsedRealtime,new SecureRandom());
    }
    void requestCancel(){cancelled=true;}
    boolean cloudPrepared(){return cloud!=null;}
    Bundle start(char[] password) {
        try {
            try(var cached=recovery.loadVerifiedContext()){if(cached==null)return response("WATCH_ENROLL_RECOVERY_REQUIRED");}
            return advance(login.login(username,password));
        }catch(Exception failure){return fail(failure);}
        finally{if(password!=null)Arrays.fill(password,'\0');}
    }
    Bundle verify(char[] code) {
        try{return advance(login.verifyTrustedDeviceCode(code));}catch(Exception failure){return fail(failure);}
        finally{if(code!=null)Arrays.fill(code,'\0');}
    }
    Bundle requestCode() {
        try{current();login.requestTrustedDeviceCode();return response("WATCH_ENROLL_CODE_REQUIRED");}
        catch(Exception failure){return fail(failure);}
    }
    private Bundle advance(AppleAuthenticationClient.State authenticated)throws Exception {
        current();if(authenticated==AppleAuthenticationClient.State.TWO_FACTOR_REQUIRED)return response("WATCH_ENROLL_CODE_REQUIRED");
        if(authenticated!=AppleAuthenticationClient.State.AUTHENTICATED||!accountId.equals(login.accountIdentifier()))throw new SecurityException("Enrollment account mismatch");
        byte[] encoded=login.accountForStorage();
        try{fresh=AppleAccountCredentials.decode(encoded);}finally{Arrays.fill(encoded,(byte)0);login.close();login=null;}
        stage="CLOUD_SESSION";cloud=new AppleKeychainCloudSession(fresh,proof,AppleTrustRecoveryRead.https(),SystemClock::elapsedRealtime);
        byte[] bottles=null,records=null;List<AppleRecoveryOptions.Option> choices=List.of();
        try {
            stage="CURRENT_RECOVERY";bottles=cloud.viable();records=cloud.records();choices=AppleRecoveryOptions.read(bottles,records);
            current();stage="CURRENT_DIRECTORY";directory=cloud.directory();
            try(var verified=recovery.loadVerifiedContext()) {
                if(verified==null)return response("WATCH_ENROLL_RECOVERY_REQUIRED");
                boolean viable=false;
                for(var choice:choices){var anchor=directory.forBottle(choice);if(anchor!=null&&anchor.id.equals(verified.peer().peerId()))viable=true;}
                if(!viable)throw new SecurityException("Recovered signer is no longer fully viable");
                new AppleOctagonSponsor(verified.peer(),directory,SystemClock::elapsedRealtime,SystemClock.elapsedRealtime()+30000);
            }
        }finally{if(bottles!=null)Arrays.fill(bottles,(byte)0);if(records!=null)Arrays.fill(records,(byte)0);choices.forEach(AppleRecoveryOptions.Option::close);}
        current();stage="AUTHORIZED";return response("WATCH_ENROLL_AUTHORIZED");
    }
    Bundle begin(String pair,String transport) {
        try {
            current();if(!"WATCH_ENROLL_AUTHORIZED".equals(state)||!this.pair.equals(pair)||!this.transport.equals(transport)||cloud==null||cloud.expired())throw new SecurityException("Enrollment scope or authorization changed");
            recovered=recovery.loadVerifiedContext();if(recovered==null)return response("WATCH_ENROLL_RECOVERY_REQUIRED");
            var sponsor=new AppleOctagonSponsor(recovered.peer(),directory,SystemClock::elapsedRealtime,SystemClock.elapsedRealtime()+120000);
            nativeSession=new AppleWatchTrustSession(context,pair,transport,sponsor);stage="NATIVE_EXCHANGE";state="WATCH_TRUST_WAITING";
            return nativeSession.begin();
        }catch(Exception failure){return fail(failure);}
    }
    Bundle receive(byte[] frame) {
        try {
            current();if(nativeSession==null||cloud==null||cloud.expired())throw new SecurityException("Enrollment session unavailable");
            Bundle result=nativeSession.receive(frame);String status=result.getString("status");
            if("WATCH_ENROLL_VOUCHER_ISSUED".equals(status)) {
                applicant=nativeSession.applicantPeer();voucherIssued=true;state=status;stage="WAITING_FOR_WATCH";
            }else if(!"WATCH_TRUST_WAITING".equals(status))state=status;
            save(result);
            return result;
        }catch(Exception failure){return fail(failure);}
    }
    Bundle status() {
        try {
            current();if(applicant==null)return response(state);
            if(cloud==null||cloud.expired())return response("WATCH_ENROLL_AUTH_EXPIRED");
            try(var latest=cloud.directory()) {
                var anchor=latest.anchor(applicant);
                if(anchor!=null&&AppleOctagonSponsor.selfIncluded(anchor)){stage="PEER_REGISTERED";return response("WATCH_ENROLL_PEER_REGISTERED");}
            }
            return response("WATCH_ENROLL_WAITING_FOR_WATCH");
        }catch(Exception failure){return fail(failure);}
    }
    private Bundle response(String status) {
        state=status;Bundle result=new Bundle();result.putString("status",status);result.putString("stage",stage);
        result.putBoolean("voucherIssued",voucherIssued);result.putBoolean("watchAccountWritten",false);
        result.putBoolean("watchPeerRegistered","WATCH_ENROLL_PEER_REGISTERED".equals(status));
        save(result);
        return result;
    }
    private Bundle fail(Exception failure) {
        Bundle result=response("WATCH_ENROLL_FAILED");result.putString("errorClass",failure.getClass().getSimpleName());
        if(failure instanceof AppleAuthenticationClient.Failure auth){result.putString("stage","APPLE_AUTH");result.putInt("httpStatus",auth.httpStatus);if(auth.appleCode!=null)result.putLong("serverCode",auth.appleCode);}
        if(failure instanceof AppleKeychainCloudSession.Failure request){result.putString("stage",request.stage.name());result.putInt("httpStatus",request.httpStatus);if(request.serverCode!=null)result.putLong("serverCode",request.serverCode);}
        save(result);release();return result;
    }
    private void save(Bundle result) {
        try {
            var data=new org.json.JSONObject();
            for(String key:List.of("status","stage","voucherIssued","watchPeerRegistered","httpStatus","serverCode","errorClass"))if(result.containsKey(key))data.put(key,result.get(key));
            try(var output=new java.io.FileOutputStream(new java.io.File(context.getNoBackupFilesDir(),"apple-watch-enrollment-flow-status.json"))) {
                android.system.Os.fchmod(output.getFD(),0600);output.write(data.toString().getBytes(java.nio.charset.StandardCharsets.UTF_8));
            }
        }catch(Exception ignored){ }
    }
    private void current(){if(cancelled)throw new IllegalStateException("Enrollment cancelled");}
    private void release() {
        if(nativeSession!=null)nativeSession.close();nativeSession=null;
        if(recovered!=null)recovered.close();recovered=null;
        if(directory!=null)directory.close();directory=null;
        if(cloud!=null)cloud.close();cloud=null;
        if(fresh!=null)fresh.close();fresh=null;
        if(login!=null)login.close();login=null;proof.close();
    }
    public void close(){cancelled=true;release();}
}
