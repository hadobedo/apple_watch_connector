package dev.applewatchandroid.bridge;

import android.app.Service;
import android.content.Intent;
import android.os.*;
import java.io.*;
import java.security.SecureRandom;
import java.util.*;
import java.util.concurrent.*;

/** Private authentication worker. Apple native libraries never enter the Watch transport process. */
public final class AppleAuthenticationService extends Service {
    private final ExecutorService worker=Executors.newSingleThreadExecutor();
    private final Handler main=new Handler(Looper.getMainLooper());
    private AndroidAppleAnisette anisette;private AppleAuthenticationClient session;
    private AppleDeveloperTokens.Token developerToken;
    private boolean developerSession;
    private MacAppleAnisette developerAnisette;
    /** Watch sign-in uses the same Mac identity as the account login; Apple refuses new Android-library provisioning. */
    private static final String WATCH_PROFILE="MAC";
    private MacAppleAnisette watchProof;
    private AppleAccountStore developerAccountStore;
    private AppleAccountSessions accountSessions;
    private AppleAuthenticationClient watchBuddySession;private NativeWatchBuddyContext watchBuddyContext;
    private AppleTrustAuthorization trustAuthorization;
    private MacAppleAnisette trustAnisette;
    private AppleTrustReadSnapshot trustSnapshot;
    private volatile AppleFindItemsRecovery findItemsRecovery;
    private AppleWatchTrustSession watchTrustSession;
    private volatile AppleWatchEnrollment watchEnrollment;
    private static final Set<String> ENROLL_METHODS=Set.of("appleAuthWatchEnrollStart","appleAuthWatchEnrollVerifyCode","appleAuthWatchEnrollRequestCode","appleAuthWatchEnrollClose","appleAuthWatchEnrollStatus","appleAuthWatchEnrollNativePrepare","appleAuthWatchEnrollNativePacket");
    private static final Set<String> RECOVERY_METHODS=Set.of("appleAuthRecoveryStart","appleAuthRecoveryVerifyCode","appleAuthRecoveryRequestCode","appleAuthRecoveryVerifyDevice","appleAuthRecoveryClose","appleAuthRecoveryCancel");
    private String watchBuddyUsername,watchBuddyAltDsid;
    private int watchBuddyRequestCount;
    private AppleAccountStore accountStore;private boolean savedAccount;
    private static final String SAVED="ANDROID_AUTHENTICATED_WATCH_PENDING";
    private volatile String phase="NOT_PREPARED";private int jobs;
    private final Messenger endpoint=new Messenger(new Handler(Looper.getMainLooper()) {
        @Override public void handleMessage(Message message) {
            if(message.sendingUid!=android.os.Process.myUid() || message.replyTo==null)return;
            Bundle data=message.getData();String method=data.getString("method"),id=data.getString("requestId");
            if(id==null || !id.matches("[0-9a-fA-F-]{36}") || method==null)return;
            if("appleAuthStatus".equals(method)){
                Messenger recipient=message.replyTo;worker.execute(()->{String status=current();main.post(()->send(recipient,id,status));});return;
            }
            if("appleAuthDeveloperStatus".equals(method)){
                Messenger recipient=message.replyTo;worker.execute(()->{String status=developerCurrent();main.post(()->send(recipient,id,status));});return;
            }
            if("appleAuthRecoveryStatus".equals(method)){
                data.clear();Messenger recipient=message.replyTo;
                worker.execute(()->{Bundle result=recoveryStatus();main.post(()->send(recipient,id,result));});return;
            }
            boolean recoveryClose="appleAuthRecoveryClose".equals(method)||"appleAuthRecoveryCancel".equals(method)||"appleAuthWatchEnrollClose".equals(method);
            if(recoveryClose||"appleAuthCancel".equals(method)||"appleAuthSignOut".equals(method)) {
                if(!"appleAuthWatchEnrollClose".equals(method)){var pending=findItemsRecovery;if(pending!=null)pending.requestCancel();}
                if("appleAuthWatchEnrollClose".equals(method)||"appleAuthCancel".equals(method)||"appleAuthSignOut".equals(method)){var enrolling=watchEnrollment;if(enrolling!=null)enrolling.requestCancel();}
            }
            if(jobs>0 && !recoveryClose && !"appleAuthCancel".equals(method) && !"appleAuthDeveloperCancel".equals(method) && !"appleAuthSignOut".equals(method)){data.clear();send(message.replyTo,id,"BUSY");return;}
            if(Set.of("watchAppImport","watchAppSign","watchAppCertificates","watchAppRevokeCertificate").contains(method)) {
                Bundle arguments=new Bundle(data);data.clear();jobs++;Messenger recipient=message.replyTo;
                worker.execute(()->{Bundle result=watchAppJob(method,arguments);main.post(()->{jobs--;send(recipient,id,result);});});return;
            }
            if("appleAuthDeveloperTeams".equals(method)) {
                data.clear();jobs++;Messenger recipient=message.replyTo;
                worker.execute(()->{Bundle result=developerTeams();main.post(()->{jobs--;send(recipient,id,result);});});return;
            }
            if("appleAuthDeveloperCheck".equals(method)) {
                data.clear();jobs++;Messenger recipient=message.replyTo;
                worker.execute(()->{String result=developerCheck();main.post(()->{jobs--;send(recipient,id,result);});});return;
            }
            if("appleAuthDeveloperCancel".equals(method)) {
                data.clear();jobs++;Messenger recipient=message.replyTo;
                worker.execute(()->{
                    if(developerSession){if(session!=null)session.close();session=null;closeDeveloperProof();developerSession=false;phase=savedAccount?SAVED:"CANCELLED";}
                    String result=developerCurrent();main.post(()->{jobs--;send(recipient,id,result);});
                });return;
            }
            if(ENROLL_METHODS.contains(method)) {
                char[] password=chars(data,"password",16384),code=chars(data,"verificationCode",6);Bundle arguments=new Bundle(data);arguments.remove("password");arguments.remove("verificationCode");data.clear();
                jobs++;Messenger recipient=message.replyTo;
                worker.execute(()->{Bundle result=enrollmentStep(method,password,code,arguments);main.post(()->{jobs--;send(recipient,id,result);});});return;
            }
            if("appleAuthOctagonSponsorCheck".equals(method)) {
                data.clear();jobs++;Messenger recipient=message.replyTo;
                worker.execute(()->{Bundle result=octagonSponsorCheck();main.post(()->{jobs--;send(recipient,id,result);});});return;
            }
            if(Set.of("appleAuthOctagonPrepare","appleAuthOctagonPacket","appleAuthOctagonCancel").contains(method)) {
                Bundle arguments=new Bundle(data);data.clear();jobs++;Messenger recipient=message.replyTo;
                worker.execute(()->{Bundle result=octagonStep(method,arguments);main.post(()->{jobs--;send(recipient,id,result);});});return;
            }
            if(RECOVERY_METHODS.contains(method)) {
                char[] password=chars(data,"password",16384),code=chars(data,"verificationCode",6),deviceCode=chars(data,"devicePasscode",1024);
                String choice=data.getString("recoveryOption");data.clear();jobs++;Messenger recipient=message.replyTo;
                worker.execute(()->{Bundle result=recoveryStep(method,password,code,deviceCode,choice);main.post(()->{jobs--;send(recipient,id,result);});});return;
            }
            if("appleAuthMacProofCheck".equals(method)) {
                data.clear();jobs++;Messenger recipient=message.replyTo;
                worker.execute(()->{Bundle result=macProofCheck();main.post(()->{jobs--;send(recipient,id,result);});});return;
            }
            if(Set.of("appleAuthTrustStart","appleAuthTrustVerifyCode","appleAuthTrustRequestCode","appleAuthTrustCancel").contains(method)) {
                char[] password=chars(data,"password",16384),code=chars(data,"verificationCode",6);data.clear();
                jobs++;Messenger recipient=message.replyTo;
                worker.execute(()->{Bundle result=trustStep(method,password,code);main.post(()->{jobs--;send(recipient,id,result);});});return;
            }
            if("appleAuthTrustRecoveryCheck".equals(method)||"appleAuthTrustReplayMetadata".equals(method)) {
                data.clear();jobs++;Messenger recipient=message.replyTo;
                worker.execute(()->{Bundle result="appleAuthTrustReplayMetadata".equals(method)?trustMetadataReplay():trustRecoveryCheck();main.post(()->{jobs--;send(recipient,id,result);});});return;
            }
            if(Set.of("appleAuthWatchBuddyStart","appleAuthWatchBuddyVerifyCode","appleAuthWatchBuddyRequestCode","appleAuthWatchBuddyProbe").contains(method)) {
                Bundle arguments=new Bundle(data);data.clear();jobs++;Messenger recipient=message.replyTo;
                worker.execute(()->{Bundle result=watchBuddyStep(method,arguments);main.post(()->{jobs--;send(recipient,id,result);});});return;
            }
            if(!Set.of("appleAuthProbe","appleAuthPrepare","appleAuthDeveloperPrepare","appleAuthLogin","appleAuthRequestCode","appleAuthVerifyCode","appleAuthCancel","appleAuthSignOut","appleAuthCheckWatchInput","appleAuthWatchDeviceData","appleAuthWatchSetupTokens","appleAuthPrepareWatchSetup","appleAuthPrepareWatchPassword","appleAuthWatchPasswordlessCheck").contains(method))return;
            String username=data.getString("appleId");char[] password=chars(data,"password",16384),code=chars(data,"verificationCode",6);
            data.clear();jobs++;Messenger recipient=message.replyTo;
            if("appleAuthCheckWatchInput".equals(method)) {
                if(code!=null)Arrays.fill(code,'\0');
                worker.execute(()->{Bundle result=checkWatchInput(username,password);main.post(()->{jobs--;send(recipient,id,result);});});return;
            }
            if("appleAuthWatchDeviceData".equals(method) || "appleAuthWatchSetupTokens".equals(method) || "appleAuthPrepareWatchSetup".equals(method) || "appleAuthPrepareWatchPassword".equals(method) || "appleAuthWatchPasswordlessCheck".equals(method)) {
                if(password!=null)Arrays.fill(password,'\0');if(code!=null)Arrays.fill(code,'\0');
                worker.execute(()->{Bundle result="appleAuthWatchPasswordlessCheck".equals(method)?checkWatchPasswordless():"appleAuthWatchSetupTokens".equals(method)?watchSetupTokens():"appleAuthPrepareWatchSetup".equals(method)?prepareWatchSetup(true):"appleAuthPrepareWatchPassword".equals(method)?prepareWatchSetup(false):watchDeviceData();main.post(()->{jobs--;send(recipient,id,result);});});return;
            }
            worker.execute(()-> {
                String result;boolean forgotten=false;
                try {
                    if("appleAuthCancel".equals(method)) {
                        closeRecovery();closeEnrollment();
                        closeTrustAuthorization();
                        closeWatchBuddy();
                        if(session!=null)session.close();session=null;closeDeveloperProof();developerSession=false;result=savedAccount?SAVED:"CANCELLED";
                    } else if("appleAuthSignOut".equals(method)) {
                        closeDeveloperToken();
                        closeRecovery();closeEnrollment();AppleRecoveredSponsorStore.clear(AppleAuthenticationService.this);
                        closeTrustAuthorization();
                        closeWatchBuddy();closeWatchProof();
                        if(session!=null)session.close();session=null;closeDeveloperProof();developerSession=false;savedAccount=false;accountSessions.clear();AppleTrustReadSnapshot.clear(AppleAuthenticationService.this);result="CANCELLED";forgotten=true;
                    } else if("appleAuthPrepare".equals(method) || "appleAuthDeveloperPrepare".equals(method) || "appleAuthProbe".equals(method)) {
                        closeDeveloperProof();developerSession="appleAuthDeveloperPrepare".equals(method);
                        closeDeveloperToken();if(session!=null)session.close();session=null;
                        phase="PREPARING";saveMetadata(null,method);
                        developerAnisette=new MacAppleAnisette(AppleAuthenticationService.this);developerAnisette.prepare();
                        Map<String,String> headers=developerAnisette.headers();if(headers.isEmpty())throw new IOException("No local Apple headers");
                        result="appleAuthProbe".equals(method)
                                ?AppleAuthenticationClient.probeLocalDevice(developerAnisette,new AppleAuthenticationHttps()):"DEVICE_READY";
                    } else if("appleAuthLogin".equals(method)) {
                        AppleAuthenticationClient.Anisette loginProof=developerAnisette;
                        if(loginProof==null || !"DEVICE_READY".equals(phase))throw new IllegalStateException("Prepare local device data first");
                        if(session!=null)session.close();
                        closeDeveloperToken();
                        session=new AppleAuthenticationClient(loginProof,new AppleAuthenticationHttps(),SystemClock::elapsedRealtime,new SecureRandom());
                        result=label(session.login(username,password));
                        if("TWO_FACTOR_REQUIRED".equals(result)) {
                            // Ask Apple to push the code right away, as a native device does. A failed push
                            // keeps the login open so the owner can still enter a code or request again.
                            try{session.requestTrustedDeviceCode();}
                            catch(Exception pushFailed){saveMetadata(pushFailed,"appleAuthAutoRequestCode");}
                        }
                    } else if("appleAuthRequestCode".equals(method)) {
                        if(session==null)throw new IllegalStateException("No pending Apple login");
                        try{session.requestTrustedDeviceCode();}
                        catch(Exception pushFailed){saveMetadata(pushFailed,method);}
                        result="TWO_FACTOR_REQUIRED";
                    } else {
                        if(session==null)throw new IllegalStateException("No pending Apple login");
                        result=label(session.verifyTrustedDeviceCode(code));
                    }
                    if(session!=null && session.state()==AppleAuthenticationClient.State.AUTHENTICATED) {
                        byte[] encoded=session.accountForStorage();
                        try(var account=AppleAccountCredentials.decode(encoded)){
                            accountSessions.saveLogin(account,"MAC");savedAccount=true;result=developerSession?"DEVELOPER_AUTHENTICATED":SAVED;
                        }
                        finally{Arrays.fill(encoded,(byte)0);}
                    }
                    phase=result;saveMetadata(null,method);
                    if("appleAuthLogin".equals(method) && session!=null) {
                        AppleAuthenticationClient observed=session;
                        laterOnWorker(()->{
                            if(session==observed){observed.close();session=null;closeDeveloperProof();developerSession=false;phase=savedAccount?SAVED:"EXPIRED";saveMetadata(null);}
                        },300_000);
                    }
                } catch(Exception failure) {
                    if(failure instanceof AppleAuthenticationClient.Failure apple)result="APPLE_REFUSED"+(apple.appleCode==null?"_HTTP_"+apple.httpStatus:"_"+apple.appleCode);
                    else result="appleAuthPrepare".equals(method)||"appleAuthDeveloperPrepare".equals(method)?"LOCAL_DEVICE_DATA_FAILED":"AUTHENTICATION_FAILED";
                    phase=result;saveMetadata(failure,method);
                    if(session!=null)session.close();session=null;closeDeveloperProof();developerSession=false;
                } finally {if(password!=null)Arrays.fill(password,'\0');if(code!=null)Arrays.fill(code,'\0');}
                // The main process owns watch_apple_account; it clears savedPair when it sees this flag.
                Bundle completed=new Bundle();completed.putString("status",result);if(forgotten)completed.putBoolean("watchAccountForgotten",true);
                main.post(()->{jobs--;send(recipient,id,completed);});
            });
        }
    });
    private Bundle watchAppJob(String method,Bundle arguments) {
        var signing=new WatchAppSigningJobs(this);
        if("watchAppImport".equals(method))return signing.importApp(arguments.getString("contentUri"));
        Bundle result=new Bundle();
        try {
            String authorized=ensureDeveloperToken();if(!"DEVELOPER_TOKEN_AVAILABLE".equals(authorized)){result.putString("status",authorized);return result;}
            try(var account=accountSessions.load("MAC");var proof=new MacAppleAnisette(this)) {
            proof.prepare();
            char[] token=developerToken.copyToken();
            try(var portal=new AppleDeveloperPortal(account.accountIdentifier(),token,developerToken.expirySeconds(),proof)) {
                if("watchAppCertificates".equals(method) || "watchAppRevokeCertificate".equals(method))
                    return developerCertificates(portal,arguments,"watchAppRevokeCertificate".equals(method));
                return signing.sign(arguments,portal,account.accountIdentifier());
            }finally{Arrays.fill(token,'\0');}
            }
        }catch(AppleAccountSessions.SignInRequired required){result.putString("status","APPLE_SIGN_IN_REQUIRED");return result;}
        catch(AppleDeveloperPortal.Failure failure){result.putString("status","DEVELOPER_PORTAL_REFUSED");result.putInt("httpStatus",failure.httpStatus);if(failure.appleCode!=null)result.putLong("serverCode",failure.appleCode);return result;}
        catch(Exception unavailable){result.putString("status","APP_SIGNING_UNAVAILABLE");return result;}
        finally{arguments.clear();}
    }
    private Bundle developerCertificates(AppleDeveloperPortal portal,Bundle arguments,boolean revoke) throws Exception {
        Bundle result=new Bundle();String team=arguments.getString("teamId");
        if(WatchAppProvisioning.teams(portal).stream().noneMatch(value->value.id().equals(team)))throw new IOException("Unknown development team");
        var certificates=WatchAppProvisioning.list(portal.request(AppleDeveloperPortal.Operation.CERTIFICATES,Map.of("teamId",team)),"certificates");
        var choices=new org.json.JSONArray();
        for(var certificate:certificates) {
            if(!(certificate.get("certContent") instanceof byte[] der) || !(certificate.get("serialNumber") instanceof String serial)
                    || !serial.matches("[A-Fa-f0-9]{1,128}"))continue;
            var parsed=AppleProvisioningProfile.certificate(der);
            String ref=Base64.getUrlEncoder().withoutPadding().encodeToString(java.security.MessageDigest.getInstance("SHA-256").digest(der));
            if(revoke && ref.equals(arguments.getString("certificateRef"))) {
                portal.request(AppleDeveloperPortal.Operation.REVOKE_CERTIFICATE,Map.of("teamId",team,"serialNumber",serial));
                // Clear only our rejected CSR hold. Existing keys and accounts stay saved.
                try(var account=accountSessions.load("MAC")){if(account!=null)new AppleSigningKeyStore(this,account.accountIdentifier(),team).rejectedCsr();}
                result.putString("status","CERTIFICATE_REVOKED");return result;
            }
            String name=certificate.get("machineName") instanceof String value && !value.isBlank()?value:
                    certificate.get("name") instanceof String value && !value.isBlank()?value:"Development certificate";
            if(name.length()>255)name="Development certificate";
            var option=new org.json.JSONObject();option.put("ref",ref);option.put("name",name);option.put("serialSuffix",serial.substring(Math.max(0,serial.length()-8)));
            option.put("expires",parsed.getNotAfter().toInstant().toString());choices.put(option);
        }
        if(revoke){result.putString("status","CERTIFICATE_CHANGED");return result;}
        result.putString("status","CERTIFICATES_READY");result.putString("developerCertificates",choices.toString());return result;
    }
    private Bundle developerTeams() {
        Bundle result=new Bundle();
        try {
            String authorized=ensureDeveloperToken();if(!"DEVELOPER_TOKEN_AVAILABLE".equals(authorized)){result.putString("status",authorized);return result;}
            try(var account=accountSessions.load("MAC");var proof=new MacAppleAnisette(this)) {
            proof.prepare();
            char[] token=developerToken.copyToken();
            try(var portal=new AppleDeveloperPortal(account.accountIdentifier(),token,developerToken.expirySeconds(),proof)) {
                var teams=WatchAppProvisioning.teams(portal);var options=new org.json.JSONArray();
                for(var team:teams){var option=new org.json.JSONObject();option.put("id",team.id());option.put("name",team.name());options.put(option);}
                result.putString("developerTeams",options.toString());result.putString("status",teams.isEmpty()?"NO_DEVELOPER_TEAM":"DEVELOPER_TEAMS_READY");
            }finally{Arrays.fill(token,'\0');}
            }
        }catch(AppleAccountSessions.SignInRequired required){result.putString("status","APPLE_SIGN_IN_REQUIRED");}
        catch(AppleDeveloperPortal.Failure failure){result.putString("status","DEVELOPER_PORTAL_REFUSED");result.putInt("httpStatus",failure.httpStatus);if(failure.appleCode!=null)result.putLong("serverCode",failure.appleCode);}
        catch(Exception failure){result.putString("status","DEVELOPER_TEAMS_UNAVAILABLE");}
        return result;
    }
    private String ensureDeveloperToken(){return developerToken!=null && developerToken.expirySeconds()>System.currentTimeMillis()/1000+60?"DEVELOPER_TOKEN_AVAILABLE":developerCheck();}
    private void closeDeveloperToken(){var previous=developerToken;developerToken=null;if(previous!=null)previous.close();}
    private AppleAccountCredentials refreshAccount(AppleAccountCredentials saved,String profile) throws Exception {
        MacAppleAnisette mac="MAC".equals(profile)?new MacAppleAnisette(this):null;
        try {
            AppleAuthenticationClient.Anisette proof;
            if(mac!=null){mac.prepare();proof=mac;}
            else {if(anisette==null)anisette=new AndroidAppleAnisette(this);anisette.prepare();proof=anisette;}
            try(var fresh=new AppleAuthenticationClient(proof,new AppleAuthenticationHttps(),SystemClock::elapsedRealtime,new SecureRandom())) {
                if(fresh.loginWithDigest(saved.username(),saved.renewalDigest())!=AppleAuthenticationClient.State.AUTHENTICATED)
                    throw new AppleAccountSessions.SignInRequired();
                byte[] encoded=fresh.accountForStorage();
                try{return AppleAccountCredentials.decode(encoded);}finally{Arrays.fill(encoded,(byte)0);}
            }
        }finally{if(mac!=null)mac.close();}
    }
    private MacAppleAnisette watchProof() throws IOException {
        if(watchProof==null){var proof=new MacAppleAnisette(this);try{proof.prepare();}catch(IOException failure){proof.close();throw failure;}watchProof=proof;}
        return watchProof;
    }
    private void closeWatchProof(){var previous=watchProof;watchProof=null;if(previous!=null)previous.close();}
    private void closeDeveloperProof(){var previous=developerAnisette;developerAnisette=null;if(previous!=null)previous.close();}
    private String developerCurrent() {
        if("ACCOUNT_CONFLICT".equals(phase))return phase;
        if("APPLE_SIGN_IN_REQUIRED".equals(phase))return phase;
        try(var account=accountSessions.account()){return account==null?"DEVELOPER_SIGN_IN_REQUIRED":"DEVELOPER_AUTHENTICATED";}
        catch(Exception failure){return "ACCOUNT_STORAGE_UNAVAILABLE";}
    }
    private void scheduleDeveloperTokenExpiry(AppleDeveloperTokens.Token observed) {
        long remaining=observed.expirySeconds()-System.currentTimeMillis()/1000;
        if(remaining<=0){if(developerToken==observed)closeDeveloperToken();return;}
        laterOnWorker(()->{if(developerToken==observed)scheduleDeveloperTokenExpiry(observed);},Math.min(remaining,60)*1000);
    }
    /** Delayed worker task posted from any thread; a no-op once onDestroy has shut the worker down. */
    private void laterOnWorker(Runnable task,long delayMillis) {
        main.postDelayed(()->{if(!worker.isShutdown())worker.execute(task);},delayMillis);
    }
    /** Only status crosses IPC; developer credentials remain inside this private worker. */
    private String developerCheck() {
        closeDeveloperToken();
        var diagnostic=new LinkedHashMap<String,Object>();diagnostic.put("stage","SAVED_ACCOUNT");
        String result="DEVELOPER_AUTH_FAILED";
        try {
            developerToken=accountSessions.authorized("MAC",account->{
            try(var proof=new MacAppleAnisette(this)) {
            diagnostic.put("stage","LOCAL_DEVICE");
            proof.prepare();
            var headers=new LinkedHashMap<>(proof.headers());
            if(headers.isEmpty())throw new IOException("Local device headers unavailable");
            headers.put("User-Agent",proof.userAgent());
            var http=new AppleAuthenticationHttps();
            diagnostic.put("stage","LOOKUP");
            http.prepare(headers);
            diagnostic.put("stage","APP_TOKENS");
            AppleAuthenticationClient.Exchange observed=(endpoint,requestHeaders,body)->{
                var reply=http.execute(endpoint,requestHeaders,body);
                diagnostic.put("httpStatus",reply.status);
                byte[] bytes=reply.body();
                diagnostic.put("responseFormat",bytes.length==0?"EMPTY":bytes[0]=='b'?"BINARY_PLIST":bytes[0]=='<'?"XML_OR_HTML":"OTHER");
                return reply;
            };
            return AppleDeveloperTokens.fetchMac(account,proof,observed,System.currentTimeMillis()/1000);
            }
            });
            scheduleDeveloperTokenExpiry(developerToken);
            diagnostic.put("stage","COMPLETE");result="DEVELOPER_TOKEN_AVAILABLE";if(savedAccount)phase=SAVED;return result;
        }catch(AppleAccountSessions.SignInRequired required){phase=result="APPLE_SIGN_IN_REQUIRED";return result;}
        catch(AppleAuthenticationClient.Failure refused) {
            diagnostic.put("operation",refused.operation.name());diagnostic.put("httpStatus",refused.httpStatus);
            if(refused.appleCode!=null)diagnostic.put("appleCode",refused.appleCode);
            result=Long.valueOf(-22411).equals(refused.appleCode)||Long.valueOf(-20101).equals(refused.appleCode)?"APPLE_SIGN_IN_REQUIRED":"APPLE_REFUSED"+(refused.appleCode==null?"_HTTP_"+refused.httpStatus:"_"+refused.appleCode);
            if("APPLE_SIGN_IN_REQUIRED".equals(result))phase=result;return result;
        }catch(Exception unavailable){diagnostic.put("errorClass",unavailable.getClass().getSimpleName());return result;}
        finally {
            diagnostic.put("status",result);diagnostic.put("timeMillis",System.currentTimeMillis());
            // No account identifier, headers, raw response, token, or password is retained.
            try(var output=new FileOutputStream(new File(getNoBackupFilesDir(),"apple-developer-status.json"))) {
                android.system.Os.fchmod(output.getFD(),0600);
                output.write(new org.json.JSONObject(diagnostic).toString().getBytes(java.nio.charset.StandardCharsets.UTF_8));
            }catch(Exception ignored){ }
        }
    }
    private void closeEnrollment(){var pending=watchEnrollment;watchEnrollment=null;if(pending!=null)pending.close();}
    private Bundle enrollmentStep(String method,char[] password,char[] code,Bundle arguments) {
        try {
            if("appleAuthWatchEnrollClose".equals(method)){closeEnrollment();Bundle result=new Bundle();result.putString("status","WATCH_ENROLL_CLOSED");return result;}
            if("appleAuthWatchEnrollStart".equals(method)) {
                closeEnrollment();
                try(var account=accountSessions.load("ANDROID")) {
                    if(account==null||password==null||password.length==0)throw new IllegalArgumentException("Saved account and password required");
                    watchEnrollment=new AppleWatchEnrollment(this,account,arguments.getString("watchContextPair"),arguments.getString("watchContextEpoch"));
                }
                var observed=watchEnrollment;
                laterOnWorker(()->{if(watchEnrollment==observed&&!observed.cloudPrepared())closeEnrollment();},300000);
            }
            if(watchEnrollment==null){Bundle result=new Bundle();result.putString("status","WATCH_ENROLL_AUTH_REQUIRED");return result;}
            Bundle result=switch(method) {
                case "appleAuthWatchEnrollStart" -> watchEnrollment.start(password);
                case "appleAuthWatchEnrollVerifyCode" -> watchEnrollment.verify(code);
                case "appleAuthWatchEnrollRequestCode" -> watchEnrollment.requestCode();
                case "appleAuthWatchEnrollStatus" -> watchEnrollment.status();
                case "appleAuthWatchEnrollNativePrepare" -> watchEnrollment.begin(arguments.getString("watchContextPair"),arguments.getString("watchContextEpoch"));
                case "appleAuthWatchEnrollNativePacket" -> watchEnrollment.receive(arguments.getByteArray("nativeOctagonFrame"));
                default -> throw new IllegalArgumentException("Unknown enrollment method");
            };
            if("WATCH_ENROLL_AUTHORIZED".equals(result.getString("status"))) {
                var observed=watchEnrollment;laterOnWorker(()->{if(watchEnrollment==observed)closeEnrollment();},240000);
            }
            return result;
        }catch(Exception failure){closeEnrollment();Bundle result=new Bundle();result.putString("status","WATCH_ENROLL_FAILED");result.putString("errorClass",failure.getClass().getSimpleName());return result;}
        finally{if(password!=null)Arrays.fill(password,'\0');if(code!=null)Arrays.fill(code,'\0');byte[] bytes=arguments.getByteArray("nativeOctagonFrame");if(bytes!=null)Arrays.fill(bytes,(byte)0);arguments.clear();}
    }
    private Bundle octagonSponsorCheck() {
        Bundle result=new Bundle();result.putString("status","WATCH_TRUST_SPONSOR_CHECK_FAILED");
        result.putBoolean("networkRequested",false);result.putBoolean("voucherIssued",false);
        result.putBoolean("trustWritten",false);result.putBoolean("liveEnrollmentAuthorized",false);
        try(var account=accountSessions.load("ANDROID");
            var recovered=new AppleRecoveredSponsorStore(this,account.accountIdentifier()).loadVerifiedContext()) {
            result.putString("stage","LOCAL_RECOVERY");
            if(recovered==null){result.putString("status","WATCH_TRUST_RECOVERY_REQUIRED");return result;}
            result.putBoolean("ownerRecoveryStillVerifies",true);result.putString("stage","CLOUD_SESSION");
            var upstream=AppleTrustRecoveryRead.https();
            AppleTrustRecoveryRead.Exchange exchange=(url,headers,body)->{result.putBoolean("networkRequested",true);return upstream.post(url,headers,body);};
            try(var proof=new MacAppleAnisette(this);
                var cloud=new AppleKeychainCloudSession(account,proof,exchange,SystemClock::elapsedRealtime);
                var directory=cloud.directory()) {
                result.putInt("currentDirectoryAnchors",directory.size());result.putString("stage","SPONSOR_CONTEXT");
                var sponsor=new AppleOctagonSponsor(recovered.peer(),directory,SystemClock::elapsedRealtime,SystemClock.elapsedRealtime()+30000);
                if(sponsor.epoch()!=recovered.epoch())throw new SecurityException("Recovered signer epoch changed");
                result.putBoolean("currentRecoveredSignerContextVerified",true);
                result.putString("status","WATCH_TRUST_SPONSOR_CONTEXT_VERIFIED");result.putString("stage","COMPLETE");
            }
        }catch(Exception failure) {
            result.putString("errorClass",failure.getClass().getSimpleName());
            if(failure instanceof AppleKeychainCloudSession.Failure cloud) {
                result.putString("stage",cloud.stage.name());result.putInt("httpStatus",cloud.httpStatus);
                if(cloud.serverCode!=null)result.putLong("serverCode",cloud.serverCode);
            }
        }
        return result;
    }
    private Bundle octagonStep(String method,Bundle arguments) {
        byte[] frame=arguments.getByteArray("nativeOctagonFrame");
        try {
            if("appleAuthOctagonPrepare".equals(method)) {
                if(watchTrustSession!=null)watchTrustSession.close();
                watchTrustSession=new AppleWatchTrustSession(this,arguments.getString("watchContextPair"),arguments.getString("watchContextEpoch"));
                return watchTrustSession.begin();
            }
            if("appleAuthOctagonCancel".equals(method)){if(watchTrustSession!=null)watchTrustSession.close();watchTrustSession=null;}
            else if(watchTrustSession!=null&&frame!=null)return watchTrustSession.receive(frame);
            Bundle result=new Bundle();result.putString("status","WATCH_TRUST_CLOSED");return result;
        }catch(Exception failure){if(watchTrustSession!=null)watchTrustSession.close();watchTrustSession=null;Bundle result=new Bundle();result.putString("status","WATCH_TRUST_PREFLIGHT_FAILED");result.putString("errorClass",failure.getClass().getSimpleName());return result;}
        finally{if(frame!=null)Arrays.fill(frame,(byte)0);arguments.clear();}
    }
    private void closeRecovery(){var pending=findItemsRecovery;findItemsRecovery=null;if(pending!=null)pending.close();}
    private Bundle recoveryStatus() {
        // Loading a service profile can renew it over the network. Status only needs the saved account.
        try(var saved=accountSessions.account()) {
            if(saved!=null)return findItemsRecovery==null
                    ?AppleFindItemsRecovery.cachedStatus(this,saved.accountIdentifier()):findItemsRecovery.status();
            Bundle result=new Bundle();result.putString("status","RECOVERY_ACCOUNT_REQUIRED");return result;
        }catch(Exception failure) {
            Bundle result=new Bundle();result.putString("status","RECOVERY_FAILED");return result;
        }
    }
    private Bundle recoveryStep(String method,char[] password,char[] code,char[] deviceCode,String choice) {
        Bundle result=new Bundle();
        try {
            if("appleAuthRecoveryClose".equals(method)||"appleAuthRecoveryCancel".equals(method)) {
                closeRecovery();if("appleAuthRecoveryCancel".equals(method))AppleRecoveredSponsorStore.clear(this);
                result.putString("status","RECOVERY_CLOSED");
            } else {
                if("appleAuthRecoveryStart".equals(method))closeRecovery();
                try(var saved=accountSessions.load("ANDROID")) {
                    if(saved==null)result.putString("status","RECOVERY_ACCOUNT_REQUIRED");
                    else if("appleAuthRecoveryStart".equals(method)) {
                        findItemsRecovery=new AppleFindItemsRecovery(this,saved);result=findItemsRecovery.start(password);
                    } else if(findItemsRecovery==null)result.putString("status","RECOVERY_AUTH_REQUIRED");
                    else result=switch(method) {
                        case "appleAuthRecoveryVerifyCode" -> findItemsRecovery.verifyAppleCode(code);
                        case "appleAuthRecoveryRequestCode" -> findItemsRecovery.requestAppleCode();
                        case "appleAuthRecoveryVerifyDevice" -> findItemsRecovery.verifyDevice(choice,deviceCode);
                        default -> throw new IllegalArgumentException("Unknown recovery operation");
                    };
                }
            }
        }catch(Exception failure){closeRecovery();result.putString("status","RECOVERY_FAILED");result.putString("errorClass",failure.getClass().getSimpleName());}
        finally{for(char[] secret:new char[][]{password,code,deviceCode})if(secret!=null)Arrays.fill(secret,'\0');}
        // Explicit allowlist: device display names and opaque choice IDs must never enter diagnostics.
        try {
            var metadata=new org.json.JSONObject();
            for(String key:List.of("status","stage","errorClass","httpStatus","serverCode","optionsCount","passcodeAttempted","trustWritten","watchAccountWritten"))if(result.containsKey(key))metadata.put(key,result.get(key));
            try(var output=new FileOutputStream(new File(getNoBackupFilesDir(),"apple-recovery-setup-status.json"))) {
                android.system.Os.fchmod(output.getFD(),0600);output.write(metadata.toString().getBytes(java.nio.charset.StandardCharsets.UTF_8));
            }
        }catch(Exception ignored){ }
        return result;
    }
    private Bundle watchBuddyStep(String method,Bundle arguments) {
        Bundle response=new Bundle();String status="WATCH_BUDDY_FAILED";var metadata=new org.json.JSONObject();
        char[] password=chars(arguments,"password",16384),code=chars(arguments,"verificationCode",6);NativeWatchBuddyContext fresh=null;
        boolean keep=false;watchBuddyRequestCount=0;
        try(var host=accountSessions.load(WATCH_PROFILE)) {
            if(host==null){status="WATCH_ANDROID_SIGN_IN_REQUIRED";return watchBuddyResult(response,status);}
            if("appleAuthWatchBuddyProbe".equals(method) && watchBuddySession!=null){keep=true;status="BUSY";return watchBuddyResult(response,status);}
            try {fresh=readWatchBuddyContext(arguments);}catch(Exception unavailable){status="WATCH_CONTEXT_UNAVAILABLE";throw unavailable;}
            var anisette=watchProof();
            var transport=new AppleAuthenticationHttps();
            AppleAuthenticationClient.Exchange exchange=(endpoint,headers,body)->{watchBuddyRequestCount++;return transport.execute(endpoint,headers,body);};
            if("appleAuthWatchBuddyProbe".equals(method)) {
                status="WATCH_BUDDY_"+AppleAuthenticationClient.probeLocalDevice(anisette,exchange,fresh,SystemClock::elapsedRealtime);
                return watchBuddyResult(response,status);
            }
            if("appleAuthWatchBuddyStart".equals(method)) {
                if(password!=null && password.length==0){status="WATCH_PASSWORD_REQUIRED";return watchBuddyResult(response,status);}
                closeWatchBuddy();watchBuddyContext=fresh;fresh=null;
                watchBuddyUsername=host.username();watchBuddyAltDsid=host.accountIdentifier();
                watchBuddySession=new AppleAuthenticationClient(anisette,exchange,SystemClock::elapsedRealtime,new SecureRandom(),watchBuddyContext);
                var observed=watchBuddySession;
                laterOnWorker(()->{if(watchBuddySession==observed)closeWatchBuddy();},300_000);
                if(password!=null)watchBuddySession.login(watchBuddyUsername,password);
                else {
                    char[] token=accountSessions.authorized(WATCH_PROFILE,freshAccount->AppleWatchSetupTokens.passwordless(freshAccount,anisette,exchange,System.currentTimeMillis()/1000));
                    try{watchBuddySession.loginPasswordless(watchBuddyAltDsid,token);}finally{Arrays.fill(token,'\0');}
                }
            } else {
                if(watchBuddySession==null || !host.username().equals(watchBuddyUsername) || !host.accountIdentifier().equals(watchBuddyAltDsid)) {
                    status="WATCH_BUDDY_EXPIRED";return watchBuddyResult(response,status);
                }
                watchBuddyContext.refresh(fresh,SystemClock.elapsedRealtime());
                if("appleAuthWatchBuddyRequestCode".equals(method))watchBuddySession.requestTrustedDeviceCode();
                else watchBuddySession.verifyTrustedDeviceCode(code);
            }
            if(watchBuddySession.state()==AppleAuthenticationClient.State.TWO_FACTOR_REQUIRED) {
                keep=true;status="WATCH_BUDDY_TWO_FACTOR_REQUIRED";return watchBuddyResult(response,status);
            }
            if(watchBuddySession.state()!=AppleAuthenticationClient.State.AUTHENTICATED)throw new IOException("Watch authentication incomplete");
            byte[] encoded=watchBuddySession.accountForStorage();char[] token=null,verifiedPassword=null,identity=null;
            try(var proxied=AppleAccountCredentials.decode(encoded)) {
                if(!host.accountIdentifier().equals(proxied.accountIdentifier()))throw new IOException("Watch authentication account changed");
                token=watchBuddySession.issuedWatchSetupToken(System.currentTimeMillis()/1000);
                metadata.put("setupTokenFromVerifiedLogin",token!=null);
                if(token==null)verifiedPassword=watchBuddySession.takeVerifiedWatchPassword();
                if(token==null && verifiedPassword==null)token=AppleWatchSetupTokens.passwordless(proxied,anisette,watchBuddyContext,exchange,System.currentTimeMillis()/1000,SystemClock.elapsedRealtime());
                metadata.put("verifiedPasswordHandoff",verifiedPassword!=null);
                identity=NativeIdmsIdentity.masterToken(host);
                Map<String,String> headers=anisette.headers();
                var companion=new NativeAccountInstallCodec.Companion(headers.get("X-MMe-Client-Info"),headers.get("X-Mme-Device-Id"));
                response.putString("watchAccountName",host.username());response.putString("watchAltDsid",host.accountIdentifier());
                response.putString("watchCompanionClientInfo",companion.clientInfo());response.putString("watchCompanionDeviceId",companion.device());
                if(verifiedPassword!=null)response.putCharArray("watchVerifiedPassword",verifiedPassword.clone());
                else response.putCharArray("watchPasswordlessToken",token.clone());
                response.putCharArray("watchIdentityToken",identity.clone());
                status=verifiedPassword!=null?"WATCH_PASSWORD_READY":"WATCH_SETUP_READY";return watchBuddyResult(response,status);
            } finally {Arrays.fill(encoded,(byte)0);if(token!=null)Arrays.fill(token,'\0');if(verifiedPassword!=null)Arrays.fill(verifiedPassword,'\0');if(identity!=null)Arrays.fill(identity,'\0');}
        } catch(Exception failure) {
            response.clear();
            if(failure instanceof AppleAuthenticationClient.Failure apple)
                status="WATCH_BUDDY_REFUSED_"+apple.operation+"_"+(apple.appleCode==null?"HTTP_"+apple.httpStatus:apple.appleCode);
            try {
                metadata.put("errorClass",failure.getClass().getSimpleName());
                if(watchBuddySession!=null)for(var entry:watchBuddySession.diagnostics().entrySet())metadata.put(entry.getKey(),entry.getValue());
            }catch(org.json.JSONException ignored){ }
            return watchBuddyResult(response,status);
        } finally {
            if(!keep)closeWatchBuddy();if(fresh!=null)fresh.close();arguments.clear();
            if(password!=null)Arrays.fill(password,'\0');if(code!=null)Arrays.fill(code,'\0');
            try {
                metadata.put("status",status);metadata.put("requests",watchBuddyRequestCount);metadata.put("watchAccountWritten",false);metadata.put("hostAccountWritten",false);
                try(var output=new FileOutputStream(new File(getNoBackupFilesDir(),"apple-watch-buddy-status.json"))) {
                    android.system.Os.fchmod(output.getFD(),0600);output.write(metadata.toString().getBytes(java.nio.charset.StandardCharsets.UTF_8));
                }
            }catch(Exception ignored){ }
        }
    }
    private static Bundle watchBuddyResult(Bundle response,String status){response.putString("status",status);return response;}
    private NativeWatchBuddyContext readWatchBuddyContext(Bundle arguments) throws Exception {
        byte[] target=null,proof=null;var root=getFilesDir().toPath();var proofFile=root.resolve("apple-watch-auth-proof.bplist");
        try {
            for(var file:List.of(root.resolve("apple-watch-auth-target.bplist"),proofFile))
                if(java.nio.file.Files.size(file)>64*1024 || !java.nio.file.Files.getOwner(root).equals(java.nio.file.Files.getOwner(file))
                        || !java.nio.file.attribute.PosixFilePermissions.toString(java.nio.file.Files.getPosixFilePermissions(file)).equals("rw-------"))throw new IOException("Private Watch context unavailable");
            target=java.nio.file.Files.readAllBytes(root.resolve("apple-watch-auth-target.bplist"));proof=java.nio.file.Files.readAllBytes(proofFile);
            return NativeWatchBuddyContext.read(target,proof,arguments.getString("watchContextPair"),arguments.getString("watchContextEpoch"),
                    arguments.getString("watchContextTarget"),arguments.getString("watchContextProof"),System.currentTimeMillis(),SystemClock.elapsedRealtime());
        } finally {if(target!=null)Arrays.fill(target,(byte)0);if(proof!=null)Arrays.fill(proof,(byte)0);java.nio.file.Files.deleteIfExists(proofFile);}
    }
    private void closeWatchBuddy() {
        if(watchBuddySession!=null)watchBuddySession.close();watchBuddySession=null;
        if(watchBuddyContext!=null)watchBuddyContext.close();watchBuddyContext=null;watchBuddyUsername=watchBuddyAltDsid=null;
    }
    /** Independent password proof only. Never replaces the saved host account or its pending session. */
    private Bundle checkWatchInput(String username,char[] password) {
        Bundle response=new Bundle();
        String result="WATCH_INPUT_CHECK_UNAVAILABLE";var metadata=new org.json.JSONObject();
        try(var saved=accountSessions.load(WATCH_PROFILE)) {
            if(saved==null)result="WATCH_ANDROID_SIGN_IN_REQUIRED";
            else if(username==null || !saved.username().equalsIgnoreCase(username.strip()))result="WATCH_ACCOUNT_MISMATCH";
            else {
                var anisette=watchProof();
                try(var check=new AppleAuthenticationClient(anisette,new AppleAuthenticationHttps(),SystemClock::elapsedRealtime,new SecureRandom())) {
                    check.login(username,password);
                    if(!check.passwordVerified())throw new IOException("Password proof unavailable");
                    Map<String,String> headers=anisette.headers();
                    var companion=new NativeAccountInstallCodec.Companion(headers.get("X-MMe-Client-Info"),headers.get("X-Mme-Device-Id"));
                    response.putString("watchCompanionClientInfo",companion.clientInfo());response.putString("watchCompanionDeviceId",companion.device());
                    result="WATCH_INPUT_VERIFIED";metadata.put("serverProofVerified",true);
                    metadata.put("twoFactorPending",check.state()==AppleAuthenticationClient.State.TWO_FACTOR_REQUIRED);
                }
            }
        } catch(Exception failure) {
            try {
                metadata.put("errorClass",failure.getClass().getSimpleName());
                if(failure instanceof AppleAuthenticationClient.Failure apple) {
                    metadata.put("httpStatus",apple.httpStatus);metadata.put("operation",apple.operation.name());
                    if(apple.appleCode!=null)metadata.put("appleCode",apple.appleCode);
                    result="WATCH_INPUT_REFUSED_"+(apple.appleCode!=null?apple.appleCode:"HTTP_"+apple.httpStatus);
                }
            }catch(org.json.JSONException ignored){ }
        } finally {
            if(password!=null)Arrays.fill(password,'\0');
        }
        try {
            metadata.put("status",result);
            try(var output=new FileOutputStream(new File(getNoBackupFilesDir(),"apple-watch-input-status.json"))) {
                android.system.Os.fchmod(output.getFD(),0600);
                output.write(metadata.toString().getBytes(java.nio.charset.StandardCharsets.UTF_8));
            }
        }catch(Exception ignored){ }
        response.putString("status",result);return response;
    }
    /** Same-UID diagnostic: anonymous machine and reserved-account SRP init only. No owner login. */
    private Bundle macProofCheck() {
        Bundle result=new Bundle();Map<String,String> first=null,second=null;
        try {
            try(var proof=new MacAppleAnisette(this)){first=proof.headers();}
            try(var proof=new MacAppleAnisette(this)) {
                second=proof.headers();
                result.putBoolean("proofPresent",!second.get("X-Apple-I-MD").isBlank()&&!second.get("X-Apple-I-MD-M").isBlank());
                result.putBoolean("identityRestored",Objects.equals(first.get("X-Mme-Device-Id"),second.get("X-Mme-Device-Id"))
                        &&Objects.equals(first.get("X-Apple-I-MD-M"),second.get("X-Apple-I-MD-M")));
                result.putBoolean("macProfile",second.get("X-MMe-Client-Info").startsWith(MacAppleAnisette.PROFILE));
                result.putString("reservedInit",AppleAuthenticationClient.probeLocalDevice(proof,new AppleAuthenticationHttps()));
                result.putString("status","MAC_PROOF_READY");
            }
        }catch(AppleAuthenticationClient.Failure failure){result.putString("status","MAC_PROOF_REFUSED");result.putInt("httpStatus",failure.httpStatus);if(failure.appleCode!=null)result.putLong("serverCode",failure.appleCode);}
        catch(Exception|LinkageError failure){result.putString("status","MAC_PROOF_FAILED");result.putString("errorClass",failure.getClass().getSimpleName());}
        finally{if(first!=null)first.clear();if(second!=null)second.clear();}
        result.putBoolean("ownerAccountUsed",false);result.putBoolean("watchAccountWritten",false);return result;
    }
    private void closeTrustAuthorization(){if(trustAuthorization!=null)trustAuthorization.close();trustAuthorization=null;if(trustSnapshot!=null)trustSnapshot.close();trustSnapshot=null;if(trustAnisette!=null)trustAnisette.close();trustAnisette=null;}
    private Bundle trustStep(String method,char[] password,char[] code) {
        Bundle response=new Bundle();String status="TRUST_AUTH_FAILED";
        try {
            if("appleAuthTrustCancel".equals(method)){closeTrustAuthorization();status="TRUST_AUTH_CANCELLED";}
            else {
                if("appleAuthTrustStart".equals(method)) {
                    closeTrustAuthorization();
                    try(var account=accountSessions.load("ANDROID")) {
                        if(account==null){response.putString("status","TRUST_ANDROID_SIGN_IN_REQUIRED");return response;}
                        if(password==null || password.length==0){response.putString("status","TRUST_PASSWORD_REQUIRED");return response;}
                        trustAnisette=new MacAppleAnisette(this);trustAnisette.prepare();
                        trustSnapshot=new AppleTrustReadSnapshot(this,account.accountIdentifier(),AppleTrustRecoveryRead.https());
                        trustAuthorization=new AppleTrustAuthorization(account,trustAnisette,new AppleAuthenticationHttps(),
                                trustSnapshot,SystemClock::elapsedRealtime,new SecureRandom());
                    }
                }
                if(trustAuthorization==null)throw new IllegalStateException("No temporary trust authorization");
                AppleTrustRecoveryRead.Result checked=null;
                if("appleAuthTrustRequestCode".equals(method))trustAuthorization.requestCode();
                else checked="appleAuthTrustStart".equals(method)?trustAuthorization.start(password):trustAuthorization.verify(code);
                if(checked==null) {
                    status="TRUST_AUTH_TWO_FACTOR_REQUIRED";var observed=trustAuthorization;
                    laterOnWorker(()->{if(trustAuthorization==observed)closeTrustAuthorization();},300_000);
                } else {
                    response.putInt("viableBottles",checked.viableBottles());response.putInt("partialBottles",checked.partialBottles());
                    response.putInt("escrowRecords",checked.escrowRecords());response.putInt("recoverableRecords",checked.recoverableRecords());
                    response.putInt("unreadableRecords",checked.unreadableRecords());status="TRUST_RECOVERY_CHECKED";closeTrustAuthorization();
                }
            }
        }catch(AppleAuthenticationClient.Failure failure) {
            status="TRUST_AUTH_REFUSED_"+failure.operation.name()+"_"+(failure.appleCode!=null?failure.appleCode:"HTTP_"+failure.httpStatus);closeTrustAuthorization();
        }catch(AppleTrustRecoveryRead.Failure failure) {
            status=failure.kind==AppleTrustRecoveryRead.Kind.REFUSED
                    ?"TRUST_RECOVERY_REFUSED_"+failure.stage.name()+"_"+(failure.unauthorized?"UNAUTHORIZED_":"")+(failure.serverCode!=null?failure.serverCode:"HTTP_"+failure.httpStatus)
                    :"TRUST_AUTH_FAILED";closeTrustAuthorization();
            response.putBoolean("freshAuthorizationVerified",true);trustFailureMetadata(response,failure);
            response.putString("stage",failure.stage.name());response.putInt("httpStatus",failure.httpStatus);
            if(failure.serverCode!=null)response.putLong("serverCode",failure.serverCode);
        }catch(Exception failure){closeTrustAuthorization();response.putString("errorClass",failure.getClass().getSimpleName());}
        finally{if(password!=null)Arrays.fill(password,'\0');if(code!=null)Arrays.fill(code,'\0');}
        response.putString("status",status);
        try {
            var metadata=new org.json.JSONObject();for(String key:response.keySet())metadata.put(key,response.get(key));
            metadata.put("passcodeAttempted",false);metadata.put("trustWritten",false);metadata.put("watchAccountWritten",false);
            try(var output=new FileOutputStream(new File(getNoBackupFilesDir(),"apple-trust-read-status.json"))) {
                android.system.Os.fchmod(output.getFD(),0600);output.write(metadata.toString().getBytes(java.nio.charset.StandardCharsets.UTF_8));
            }
        }catch(Exception ignored){ }
        return response;
    }
    private static void trustFailureMetadata(Bundle result,AppleTrustRecoveryRead.Failure failure) {
        result.putString("errorKind",failure.kind.name());result.putString("responseFormat",failure.responseFormat);
        result.putInt("responseBytes",failure.responseBytes);
        if(failure.field!=null)result.putString("responseField",failure.field);
        if(failure.exceptionClass!=null)result.putString("errorClass",failure.exceptionClass);
        if(failure.decodeIssue!=null)result.putString("decodeIssue",failure.decodeIssue);
    }
    private Bundle trustRecoveryCheck() {
        Bundle result=new Bundle();result.putString("status","TRUST_RECOVERY_UNAVAILABLE");
        try(var account=accountSessions.load("ANDROID")) {
            if(account==null){result.putString("status","TRUST_ANDROID_SIGN_IN_REQUIRED");return result;}
            // MobileMe accepts a PET as account authorization. No Android SRP session is resumed under Mac proof.
            try(var mac=new MacAppleAnisette(this);var snapshot=new AppleTrustReadSnapshot(this,account.accountIdentifier(),AppleTrustRecoveryRead.https())) {
            var state=AppleTrustRecoveryRead.check(account,mac,snapshot);
            result.putInt("viableBottles",state.viableBottles());result.putInt("partialBottles",state.partialBottles());
            result.putInt("escrowRecords",state.escrowRecords());result.putInt("recoverableRecords",state.recoverableRecords());
            result.putInt("unreadableRecords",state.unreadableRecords());result.putString("status","TRUST_RECOVERY_CHECKED");
            result.putBoolean("snapshotSaved",snapshot.saved());result.putBoolean("freshAuthorizationVerified",false);
            }
        }catch(AppleTrustRecoveryRead.Failure failure) {
            result.putString("status",failure.kind==AppleTrustRecoveryRead.Kind.REFUSED?"TRUST_RECOVERY_REFUSED":"TRUST_RECOVERY_FAILED");result.putString("stage",failure.stage.name());
            trustFailureMetadata(result,failure);
            result.putInt("httpStatus",failure.httpStatus);if(failure.serverCode!=null)result.putLong("serverCode",failure.serverCode);
        }catch(Exception failure){result.putString("errorClass",failure.getClass().getSimpleName());}
        return result;
    }
    private Bundle trustMetadataReplay() {
        Bundle result=new Bundle();result.putString("status","TRUST_SNAPSHOT_UNAVAILABLE");
        try(var account=accountSessions.load("ANDROID")) {
            if(account==null)return result;
            try(var cache=new AppleTrustReadSnapshot(this,account.accountIdentifier(),null);var data=cache.load()) {
                if(data==null)return result;
                var inventory=AppleTrustRecoveryRead.replay(data.viable,data.escrow);var counts=inventory.result();
                result.putInt("viableBottles",counts.viableBottles());result.putInt("partialBottles",counts.partialBottles());
                result.putInt("escrowRecords",counts.escrowRecords());result.putInt("recoverableRecords",counts.recoverableRecords());result.putInt("unreadableRecords",counts.unreadableRecords());
                inventory.diagnostics().forEach(result::putInt);result.putString("status","TRUST_SNAPSHOT_REPLAYED");
            }
        }catch(Exception failure){result.putString("errorClass",failure.getClass().getSimpleName());}
        result.putBoolean("networkRequested",false);result.putBoolean("passcodeAttempted",false);result.putBoolean("trustWritten",false);return result;
    }
    private Bundle watchDeviceData() {
        Bundle response=new Bundle();response.putString("status","WATCH_PROOF_UNAVAILABLE");
        try {
            if(!savedAccount)return response;
            var anisette=watchProof();
            response.putByteArray("watchAnisetteProof",NativeCompanionAnisette.archive(anisette.headers()));
            response.putString("status","WATCH_PROOF_READY");
        }catch(Exception ignored){ }
        return response;
    }
    private Bundle watchSetupTokens() {
        String status="WATCH_SETUP_TOKENS_UNAVAILABLE";var metadata=new org.json.JSONObject();int[] requests={0};
        try(var account=accountSessions.load(WATCH_PROFILE)) {
            if(account==null)status="WATCH_ANDROID_SIGN_IN_REQUIRED";
            else {
                var anisette=watchProof();
                var transport=new AppleAuthenticationHttps();
                AppleWatchSetupTokens.verifyAvailable(account,anisette,(endpoint,headers,body)->{
                    requests[0]++;return transport.execute(endpoint,headers,body);
                },System.currentTimeMillis()/1000);
                status="WATCH_SETUP_TOKENS_AVAILABLE";
            }
        } catch(Exception failure) {
            try {
                metadata.put("errorClass",failure.getClass().getSimpleName());
                if(failure instanceof AppleAuthenticationClient.Failure apple) {
                    metadata.put("httpStatus",apple.httpStatus);metadata.put("operation",apple.operation.name());
                    if(apple.appleCode!=null)metadata.put("appleCode",apple.appleCode);
                    status="WATCH_SETUP_TOKENS_REFUSED_"+(apple.appleCode!=null?apple.appleCode:"HTTP_"+apple.httpStatus);
                }
            }catch(org.json.JSONException ignored){ }
        }
        try {
            metadata.put("status",status);metadata.put("requests",requests[0]);metadata.put("watchAccountWritten",false);
            try(var output=new FileOutputStream(new File(getNoBackupFilesDir(),"apple-watch-setup-token-status.json"))) {
                android.system.Os.fchmod(output.getFD(),0600);output.write(metadata.toString().getBytes(java.nio.charset.StandardCharsets.UTF_8));
            }
        }catch(Exception ignored){ }
        Bundle response=new Bundle();response.putString("status",status);return response;
    }
    /** One explicit no-write check: fresh PLT, then native-shaped SRP; no code request or vault save. */
    private Bundle checkWatchPasswordless() {
        String status="WATCH_PLT_CHECK_UNAVAILABLE";var metadata=new org.json.JSONObject();int[] requests={0};
        char[] token=null;
        try(var account=accountSessions.load(WATCH_PROFILE)) {
            if(account==null)status="WATCH_ANDROID_SIGN_IN_REQUIRED";
            else {
                var anisette=watchProof();
                var transport=new AppleAuthenticationHttps();
                AppleAuthenticationClient.Exchange counted=(endpoint,headers,body)->{
                    if(endpoint!=AppleAuthenticationClient.Endpoint.GSA || ++requests[0]>3)throw new IOException("Passwordless check request limit");
                    return transport.execute(endpoint,headers,body);
                };
                token=AppleWatchSetupTokens.passwordless(account,anisette,counted,System.currentTimeMillis()/1000);
                try(var check=new AppleAuthenticationClient(anisette,counted,SystemClock::elapsedRealtime,new SecureRandom(),120_000)) {
                    try {
                        var state=check.loginPasswordless(account.accountIdentifier(),token);
                        if(state==AppleAuthenticationClient.State.AUTHENTICATED
                                && !account.accountIdentifier().equals(check.accountIdentifier()))throw new IOException("Passwordless account scope changed");
                        status=check.passwordVerified()?"WATCH_PLT_PROOF_VERIFIED":"WATCH_PLT_CHECK_UNAVAILABLE";
                        metadata.put("authenticationState",state.name());
                    } finally {
                        for(var item:check.diagnostics().entrySet())metadata.put(item.getKey(),item.getValue());
                    }
                }
            }
        } catch(Exception failure) {
            try {
                metadata.put("errorClass",failure.getClass().getSimpleName());
                if(failure instanceof AppleAuthenticationClient.Failure apple) {
                    metadata.put("httpStatus",apple.httpStatus);metadata.put("operation",apple.operation.name());
                    if(apple.appleCode!=null)metadata.put("appleCode",apple.appleCode);
                    status="WATCH_PLT_REFUSED_"+(apple.appleCode!=null?apple.appleCode:"HTTP_"+apple.httpStatus);
                } else if(metadata.optBoolean("serverProofVerified"))status="WATCH_PLT_PROOF_VERIFIED_SESSION_UNAVAILABLE";
            }catch(org.json.JSONException ignored){ }
        } finally {if(token!=null)Arrays.fill(token,'\0');}
        try {
            metadata.put("status",status);metadata.put("requests",requests[0]);metadata.put("watchAccountWritten",false);
            try(var output=new FileOutputStream(new File(getNoBackupFilesDir(),"apple-watch-passwordless-status.json"))) {
                android.system.Os.fchmod(output.getFD(),0600);output.write(metadata.toString().getBytes(java.nio.charset.StandardCharsets.UTF_8));
            }
        }catch(Exception ignored){ }
        Bundle response=new Bundle();response.putString("status",status);return response;
    }
    private Bundle prepareWatchSetup(boolean requestToken) {
        Bundle response=new Bundle();String status=requestToken?"WATCH_SETUP_TOKEN_UNAVAILABLE":"WATCH_PASSWORD_SOURCE_UNAVAILABLE";var metadata=new org.json.JSONObject();
        try(var account=accountSessions.load(WATCH_PROFILE)) {
            if(account==null)status="WATCH_ANDROID_SIGN_IN_REQUIRED";
            else {
                var anisette=watchProof();
                char[] token=requestToken?accountSessions.authorized(WATCH_PROFILE,freshAccount->AppleWatchSetupTokens.passwordless(freshAccount,anisette,new AppleAuthenticationHttps(),System.currentTimeMillis()/1000)):null;
                char[] identity=null;
                try {
                    identity=NativeIdmsIdentity.masterToken(account);
                    Map<String,String> headers=anisette.headers();
                    var companion=new NativeAccountInstallCodec.Companion(headers.get("X-MMe-Client-Info"),headers.get("X-Mme-Device-Id"));
                    response.putString("watchAccountName",account.username());response.putString("watchAltDsid",account.accountIdentifier());
                    response.putString("watchCompanionClientInfo",companion.clientInfo());response.putString("watchCompanionDeviceId",companion.device());
                    if(token!=null)response.putCharArray("watchPasswordlessToken",token.clone());
                    response.putCharArray("watchIdentityToken",identity.clone());status=requestToken?"WATCH_SETUP_READY":"WATCH_PASSWORD_READY";
                }finally{if(token!=null)Arrays.fill(token,'\0');if(identity!=null)Arrays.fill(identity,'\0');}
            }
        }catch(Exception failure) {
            response.clear();
            try {
                metadata.put("errorClass",failure.getClass().getSimpleName());
                if(failure instanceof AppleAuthenticationClient.Failure apple) {
                    metadata.put("httpStatus",apple.httpStatus);if(apple.appleCode!=null)metadata.put("appleCode",apple.appleCode);
                    status="WATCH_SETUP_TOKEN_REFUSED_"+(apple.appleCode!=null?apple.appleCode:"HTTP_"+apple.httpStatus);
                }
            }catch(org.json.JSONException ignored){ }
        }
        try {
            metadata.put("status",status);
            try(var output=new FileOutputStream(new File(getNoBackupFilesDir(),"apple-watch-setup-status.json"))) {
                android.system.Os.fchmod(output.getFD(),0600);output.write(metadata.toString().getBytes(java.nio.charset.StandardCharsets.UTF_8));
            }
        }catch(Exception ignored){ }
        response.putString("status",status);return response;
    }
    private static char[] chars(Bundle data,String key,int max) {
        String value=data.getString(key);data.remove(key);
        return value!=null && value.length()<=max?value.toCharArray():null;
    }
    private String current(){if(savedAccount)return SAVED;if("DEVELOPER_AUTHENTICATED".equals(phase))return "NOT_PREPARED";if(session!=null && session.state()==AppleAuthenticationClient.State.EXPIRED)return "EXPIRED";return phase;}
    private static String label(AppleAuthenticationClient.State state) {
        return state==AppleAuthenticationClient.State.AUTHENTICATED?"ANDROID_AUTHENTICATED_WATCH_PENDING":state.name();
    }
    private void send(Messenger client,String id,String status) {
        Bundle value=new Bundle();value.putString("status",status);send(client,id,value);
    }
    private void send(Messenger client,String id,Bundle value) {
        value.putString("requestId",id);value.putInt("version",1);
        Message reply=Message.obtain(null,101);reply.setData(value);
        try{client.send(reply);}catch(RemoteException ignored){ }
        finally{for(String key:List.of("watchAnisetteProof","nativeOctagonFrame")){byte[] proof=value.getByteArray(key);if(proof!=null)Arrays.fill(proof,(byte)0);}for(String key:List.of("watchPasswordlessToken","watchVerifiedPassword","watchIdentityToken")){char[] token=value.getCharArray(key);if(token!=null)Arrays.fill(token,'\0');}value.clear();}
    }
    private void saveMetadata(Exception failure) {saveMetadata(failure,"SESSION");}
    private void saveMetadata(Exception failure,String method) {
        try {
            boolean probe="appleAuthProbe".equals(method);
            org.json.JSONObject value=new org.json.JSONObject();value.put("phase",phase);value.put("method",method);
            if(!probe && session!=null)for(var entry:session.diagnostics().entrySet())value.put(entry.getKey(),entry.getValue());
            if(failure!=null) {
                if(failure instanceof AppleAuthenticationClient.Failure apple) {
                    value.put("operation",apple.operation.name());value.put("httpStatus",apple.httpStatus);
                    if(apple.appleCode!=null)value.put("appleCode",apple.appleCode);
                }
                var types=new org.json.JSONArray();
                Throwable current=failure;
                for(int i=0;current!=null && i<6;i++,current=current.getCause())
                    types.put(current.getClass().getSimpleName());
                value.put("errorClasses",types);
            }
            byte[] bytes=value.toString().getBytes(java.nio.charset.StandardCharsets.UTF_8);
            List<String> files=probe?List.of("apple-auth-probe-status.json")
                    :failure==null?List.of("apple-auth-status.json"):List.of("apple-auth-status.json","apple-auth-last-failure.json");
            for(String name:files)try(var output=new FileOutputStream(new File(getNoBackupFilesDir(),name))){output.write(bytes);}
            if(!probe) {
                File history=new File(getNoBackupFilesDir(),"apple-auth-history.json");
                var previous=history.isFile() && history.length()<128*1024
                        ?new org.json.JSONArray(new String(java.nio.file.Files.readAllBytes(history.toPath()),java.nio.charset.StandardCharsets.UTF_8)):new org.json.JSONArray();
                var next=new org.json.JSONArray();for(int i=Math.max(0,previous.length()-15);i<previous.length();i++)next.put(previous.get(i));next.put(value);
                try(var output=new FileOutputStream(history)){output.write(next.toString().getBytes(java.nio.charset.StandardCharsets.UTF_8));}
            }
        }catch(Exception ignored){ }
    }
    @Override public void onCreate() {
        super.onCreate();accountStore=new AppleAccountStore(this);
        developerAccountStore=new AppleAccountStore(new File(getNoBackupFilesDir(),"apple-auth/developer-account.v1.aesgcm"),
                "apple-watch-bridge.apple-developer.v1",dev.applewatchandroid.bridge.appleauth.AdiDeviceIdentity.load(this).uniqueDeviceIdentifier());
        worker.execute(()->{
            accountSessions=new AppleAccountSessions(new AppleAccountStore(new File(getNoBackupFilesDir(),"apple-auth/shared-account.v1.aesgcm"),
                    "apple-watch-bridge.apple-shared-account.v1",dev.applewatchandroid.bridge.appleauth.AdiDeviceIdentity.load(this).uniqueDeviceIdentifier()),accountStore,developerAccountStore,this::refreshAccount);
            try {accountSessions.migrate();try(var account=accountSessions.account()){savedAccount=account!=null;if(savedAccount)phase=SAVED;}}
            catch(AppleAccountSessions.AccountConflict conflict){phase="ACCOUNT_CONFLICT";}
            catch(Exception failure){phase="ACCOUNT_STORAGE_UNAVAILABLE";saveMetadata(failure);}
        });
    }
    @Override public IBinder onBind(Intent intent){return endpoint.getBinder();}
    @Override public void onDestroy(){main.removeCallbacksAndMessages(null);var pending=findItemsRecovery;if(pending!=null)pending.requestCancel();var enrolling=watchEnrollment;if(enrolling!=null)enrolling.requestCancel();worker.execute(()->{closeDeveloperToken();closeDeveloperProof();if(session!=null)session.close();closeWatchBuddy();closeWatchProof();closeTrustAuthorization();closeRecovery();closeEnrollment();if(watchTrustSession!=null)watchTrustSession.close();});worker.shutdown();super.onDestroy();}
}
