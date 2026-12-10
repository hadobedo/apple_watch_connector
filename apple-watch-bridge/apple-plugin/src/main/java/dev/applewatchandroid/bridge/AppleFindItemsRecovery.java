package dev.applewatchandroid.bridge;

import android.content.Context;
import android.os.*;
import java.io.*;
import java.security.SecureRandom;
import java.util.*;
import org.json.*;

/** Explicit, single-attempt device-code recovery. No Watch trust/account write or automatic retry. */
final class AppleFindItemsRecovery implements AutoCloseable {
    private final Context context;
    private final String username,accountId;
    private final AppleRecoveredSponsorStore store;
    private final MacAppleAnisette proof;
    private AppleAuthenticationClient login;
    private AppleAccountCredentials fresh;
    private AppleKeychainCloudSession cloud;
    private ApplePeerDirectory directory;
    private final Map<String,AppleRecoveryOptions.Option> choices=new LinkedHashMap<>();
    private List<AppleRecoveryOptions.Option> options=List.of();
    private String state="RECOVERY_AUTH_REQUIRED",stage="NOT_STARTED";
    private volatile boolean cancelled;
    private boolean passcodeAttempted;
    AppleFindItemsRecovery(Context context,AppleAccountCredentials saved) {
        this.context=context.getApplicationContext();username=saved.username();accountId=saved.accountIdentifier();store=new AppleRecoveredSponsorStore(context,accountId);
        proof=new MacAppleAnisette(context);login=new AppleAuthenticationClient(proof,new AppleAuthenticationHttps(),SystemClock::elapsedRealtime,new SecureRandom());
    }
    void requestCancel(){cancelled=true;}
    Bundle start(char[] password) {
        try{stage="APPLE_AUTH";return advance(login.login(username,password));}catch(Exception failure){return fail(failure);}
        finally{if(password!=null)Arrays.fill(password,'\0');}
    }
    Bundle verifyAppleCode(char[] code) {
        try{stage="APPLE_AUTH";return advance(login.verifyTrustedDeviceCode(code));}catch(Exception failure){return fail(failure);}
        finally{if(code!=null)Arrays.fill(code,'\0');}
    }
    Bundle requestAppleCode() {
        try{checkCancelled();login.requestTrustedDeviceCode();return response("RECOVERY_APPLE_CODE_REQUIRED");}catch(Exception failure){return fail(failure);}
    }
    private Bundle advance(AppleAuthenticationClient.State authenticated)throws Exception {
        checkCancelled();if(authenticated==AppleAuthenticationClient.State.TWO_FACTOR_REQUIRED)return response("RECOVERY_APPLE_CODE_REQUIRED");
        if(authenticated!=AppleAuthenticationClient.State.AUTHENTICATED||!accountId.equals(login.accountIdentifier()))throw new SecurityException("Recovery account mismatch");
        byte[] encoded=login.accountForStorage();try{fresh=AppleAccountCredentials.decode(encoded);}finally{Arrays.fill(encoded,(byte)0);login.close();login=null;}
        stage="CLOUD_ACCESS";cloud=new AppleKeychainCloudSession(fresh,proof,AppleTrustRecoveryRead.https(),SystemClock::elapsedRealtime);
        byte[] bottles=null,records=null;
        try{bottles=cloud.viable();records=cloud.records();options=AppleRecoveryOptions.read(bottles,records);}
        finally{if(bottles!=null)Arrays.fill(bottles,(byte)0);if(records!=null)Arrays.fill(records,(byte)0);}
        stage="PEER_ANCHORS";directory=cloud.directory();
        for(var option:options)if(directory.forBottle(option)!=null)choices.put(UUID.randomUUID().toString(),option);
        checkCancelled();if(choices.isEmpty())return response("RECOVERY_NO_VERIFIED_DEVICE");
        return deviceReply();
    }
    Bundle verifyDevice(String choice,char[] passcode) {
        byte[] publicValue=null,challengeBlob=null,request=null,responseBlob=null,material=null;Map<String,Object> challenge=null,reply=null;boolean stored=false;
        try {
            checkCancelled();
            if(cloud==null||cloud.expired()){release();return response("RECOVERY_AUTH_EXPIRED");}
            var option=choices.get(choice);if(option==null||passcode==null||passcode.length<1||passcode.length>1024)return deviceReply();
            var anchor=directory.forBottle(option);if(anchor==null)throw new SecurityException("Recovery anchor unavailable");
            // Consume this ready context before sending anything; even an error requires a new explicit authorization.
            choices.clear();stage="SRP_INIT";String transaction=UUID.randomUUID().toString().toUpperCase(Locale.ROOT);
            try(var protocol=new AppleEscrowRecoveryProtocol(new SecureRandom())) {
                publicValue=protocol.publicValue();challenge=cloud.srpInit(option.label,publicValue,transaction);checkCancelled();
                Object identity=challenge.get("dsid");String dsid=identity instanceof Number n?Long.toString(n.longValue()):identity instanceof String text?text:null;
                boolean club=challenge.get("clubTypeID") instanceof Number n&&n.longValue()==1;
                challengeBlob=AppleEscrowRecoveryProtocol.blob(challenge.get("respBlob"));request=protocol.respond(dsid,passcode,challengeBlob,club);
                stage="RECOVER";passcodeAttempted=true;reply=cloud.recover(option.label,request,transaction,dsid);checkCancelled();
                responseBlob=AppleEscrowRecoveryProtocol.blob(reply.get("respBlob"));stage="OPEN_REPLY";material=protocol.finish(responseBlob,passcode);
                checkCancelled();stage="SAVE_REPLY";store.save(material,option,anchor,cloud.accountSalts());stored=true;
                stage="VERIFY_BOTTLE";try(var peer=store.loadVerified()){if(peer==null)throw new SecurityException("Recovery material unavailable");}
            }
            release();return response("RECOVERY_VERIFIED");
        }catch(Exception failure){Bundle result=fail(failure);if(stored)result.putString("status",state="RECOVERY_REPLY_PENDING");return result;}
        finally{if(passcode!=null)Arrays.fill(passcode,'\0');for(byte[] bytes:new byte[][]{publicValue,challengeBlob,request,responseBlob,material})if(bytes!=null)Arrays.fill(bytes,(byte)0);IdsMessageProtectionIdentity.wipeValues(challenge);IdsMessageProtectionIdentity.wipeValues(reply);}
    }
    Bundle status() {
        if("RECOVERY_DEVICE_REQUIRED".equals(state)&&cloud!=null&&!cloud.expired())return deviceReply();
        if("RECOVERY_APPLE_CODE_REQUIRED".equals(state)&&login!=null&&login.state()==AppleAuthenticationClient.State.TWO_FACTOR_REQUIRED)return response(state);
        return cachedStatus(context,accountId);
    }
    static Bundle cachedStatus(Context context,String accountId) {
        var store=new AppleRecoveredSponsorStore(context,accountId);Bundle result=new Bundle();
        try(var peer=store.loadVerified()){result.putString("status",peer==null?"RECOVERY_AUTH_REQUIRED":"RECOVERY_VERIFIED");}
        catch(Exception failure){result.putString("status",store.exists()?"RECOVERY_REPLY_PENDING":"RECOVERY_AUTH_REQUIRED");result.putString("errorClass",failure.getClass().getSimpleName());}
        return result;
    }
    private Bundle deviceReply() {
        try {
            JSONArray display=new JSONArray();for(var choice:choices.entrySet())display.put(new JSONObject(choice.getValue().display(choice.getKey())));
            Bundle result=response("RECOVERY_DEVICE_REQUIRED");result.putString("recoveryOptions",display.toString());result.putInt("optionsCount",choices.size());return result;
        }catch(Exception failure){return fail(failure);}
    }
    private Bundle fail(Exception failure) {
        Bundle result=response("RECOVERY_FAILED");result.putString("stage",stage);result.putString("errorClass",failure.getClass().getSimpleName());
        if(failure instanceof AppleAuthenticationClient.Failure auth){result.putString("status",state="RECOVERY_AUTH_REFUSED");result.putInt("httpStatus",auth.httpStatus);if(auth.appleCode!=null)result.putLong("serverCode",auth.appleCode);}
        else if(failure instanceof AppleKeychainCloudSession.Failure cloud){result.putString("stage",cloud.stage.name());result.putInt("httpStatus",cloud.httpStatus);if(cloud.serverCode!=null)result.putLong("serverCode",cloud.serverCode);}
        else if(failure instanceof AppleEscrowBottle.Failure bottle)result.putString("stage","BOTTLE_"+bottle.stage.name());
        release();return result;
    }
    private Bundle response(String status){state=status;Bundle result=new Bundle();result.putString("status",status);result.putBoolean("passcodeAttempted",passcodeAttempted);result.putBoolean("trustWritten",false);result.putBoolean("watchAccountWritten",false);return result;}
    private void checkCancelled(){if(cancelled)throw new IllegalStateException("Recovery cancelled");}
    private void release(){if(login!=null)login.close();login=null;if(cloud!=null)cloud.close();cloud=null;if(fresh!=null)fresh.close();fresh=null;if(directory!=null)directory.close();directory=null;choices.clear();options.forEach(AppleRecoveryOptions.Option::close);options=List.of();proof.close();}
    public void close(){cancelled=true;release();}
}
