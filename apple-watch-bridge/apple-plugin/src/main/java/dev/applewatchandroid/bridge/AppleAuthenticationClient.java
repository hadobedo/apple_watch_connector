package dev.applewatchandroid.bridge;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.*;
import java.util.function.LongSupplier;

/** Direct Apple GSA authentication. This does not install an account on Watch. */
final class AppleAuthenticationClient implements AutoCloseable {
    enum State { IDLE, TWO_FACTOR_REQUIRED, AUTHENTICATED, EXPIRED, FAILED, CLOSED }
    enum Endpoint {
        GSA("gsService","/grandslam/GsService2"),
        REQUEST_CODE("trustedDeviceSecondaryAuth","/auth/verify/trusteddevice"),
        VERIFY_CODE("validateCode","/grandslam/GsService2/validate");
        final String bagKey,path;Endpoint(String bagKey,String path){this.bagKey=bagKey;this.path=path;}
    }
    enum Operation { LOOKUP, SRP_INIT, SRP_COMPLETE, REQUEST_CODE, VERIFY_CODE, APP_TOKENS }
    interface Anisette {
        Map<String,String> headers() throws IOException;
        default Map<String,String> recoveryHeaders() throws IOException {return headers();}
        default Map<String,String> escrowHeaders() throws IOException {return recoveryHeaders();}
        default String userAgent(){return AppleAuthenticationProfile.USER_AGENT;}
        default String escrowUserAgent(){return userAgent();}
    }
    interface Exchange { Reply execute(Endpoint endpoint,Map<String,String> headers,byte[] body) throws IOException; }
    static final class Reply implements AutoCloseable {
        final int status;private byte[] body;
        Reply(int status,byte[] body){this.status=status;this.body=Objects.requireNonNull(body);}
        byte[] body(){return body;}
        public void close(){AppleAuthenticationSrp.wipe(body);body=null;}
    }
    static final class Failure extends IOException {
        final int httpStatus;final Long appleCode;final Operation operation;
        Failure(int httpStatus,Long appleCode,Operation operation){super("Apple authentication request rejected");this.httpStatus=httpStatus;this.appleCode=appleCode;this.operation=operation;}
    }
    private static final List<String> REQUIRED=List.of("X-Apple-I-MD","X-Apple-I-MD-M","X-Apple-I-MD-RINFO",
            "X-Apple-I-MD-LU","X-Mme-Device-Id","X-Apple-I-Client-Time","X-Apple-I-TimeZone","X-Apple-Locale","X-MMe-Client-Info");
    private final Anisette anisette;private final Exchange exchange;private final LongSupplier elapsed;
    private final SecureRandom random;private final long lifetime;
    private State state=State.IDLE;private String username,adsid,idmsToken,pet;
    private AppleAccountCredentials storedCredentials;
    private byte[] passwordDigest;private long deadline;
    private boolean codeRequested,passwordless;
    private String authStep="NOT_STARTED";
    private boolean serverVerified,hasIdentityToken,hasPetToken,hasTwoFactorFlag;
    private long serverActionCode;
    private boolean serverSecondaryActionPresent;
    private NativeWatchBuddyContext watchBuddy;
    private char[] issuedWatchToken;
    private char[] watchPassword;
    private long issuedWatchTokenExpiry;
    private boolean watchTokenOffered,watchTokenExpiryPresent;

    AppleAuthenticationClient(Anisette anisette,Exchange exchange,LongSupplier elapsed,SecureRandom random) {
        this(anisette,exchange,elapsed,random,300_000);
    }
    AppleAuthenticationClient(Anisette anisette,Exchange exchange,LongSupplier elapsed,SecureRandom random,NativeWatchBuddyContext watchBuddy) {
        this(anisette,exchange,elapsed,random);this.watchBuddy=Objects.requireNonNull(watchBuddy);
    }
    AppleAuthenticationClient(Anisette anisette,Exchange exchange,LongSupplier elapsed,SecureRandom random,long lifetime) {
        this.anisette=Objects.requireNonNull(anisette);this.exchange=Objects.requireNonNull(exchange);
        this.elapsed=Objects.requireNonNull(elapsed);this.random=Objects.requireNonNull(random);
        if(lifetime<1 || lifetime>300_000)throw new IllegalArgumentException("Invalid Apple authentication lifetime");this.lifetime=lifetime;
    }
    synchronized State state(){expire();return state;}
    synchronized boolean passwordVerified(){expire();return serverVerified && (state==State.AUTHENTICATED || state==State.TWO_FACTOR_REQUIRED);}
    synchronized State login(String username,char[] password) throws IOException {
        return login(username,password,false);
    }
    /** Re-authenticates with the encrypted, password-equivalent SHA-256 digest saved after verified login. */
    synchronized State loginWithDigest(String username,byte[] digest) throws IOException {
        try {
            if(state!=State.IDLE)throw new IllegalStateException("Apple authentication session already used");
            if(username==null || username.isBlank() || username.length()>320 || digest==null || digest.length!=32)throw new IllegalArgumentException("Invalid saved login");
            this.username=username.strip();passwordDigest=digest.clone();deadline=elapsed.getAsLong()+lifetime;return authenticate();
        }catch(IOException|RuntimeException error){fail();throw error;}
        finally{AppleAuthenticationSrp.wipe(digest);}
    }
    /** Native PLT SRP uses the alternate DSID for both wire identity and proof. Never installs a Watch account. */
    synchronized State loginPasswordless(String alternateDsid,char[] token) throws IOException {
        return login(alternateDsid,token,true);
    }
    private State login(String username,char[] password,boolean passwordless) throws IOException {
        try {
            if(state!=State.IDLE)throw new IllegalStateException("Apple authentication session already used");
            if(username==null || username.isBlank() || username.length()>320)throw new IllegalArgumentException("Invalid Apple account name");
            this.passwordless=passwordless;this.username=username.strip();
            passwordDigest=passwordless?AppleAuthenticationSrp.passwordlessDigest(password):AppleAuthenticationSrp.passwordDigest(password);
            if(watchBuddy!=null && !passwordless)watchPassword=password.clone();
            deadline=elapsed.getAsLong()+lifetime;return authenticate();
        } catch(IOException|RuntimeException error){fail();throw error;}
        finally {if(password!=null)Arrays.fill(password,'\0');}
    }
    private State authenticate() throws IOException {
        Map<String,Object> init=null,complete=null,session=null;byte[] proof=null,plain=null;
        serverVerified=hasIdentityToken=hasPetToken=hasTwoFactorFlag=false;
        watchTokenOffered=watchTokenExpiryPresent=false;
        if(issuedWatchToken!=null)Arrays.fill(issuedWatchToken,'\0');issuedWatchToken=null;issuedWatchTokenExpiry=0;
        serverActionCode=0;serverSecondaryActionPresent=false;
        try(var srp=new AppleAuthenticationSrp(random)) {
            ensureAlive();authStep="LOCAL_HEADERS";Map<String,String> deviceHeaders=headers();
            authStep="SRP_INIT";
            init=request(Map.of("o","init","ps",List.of("s2k","s2k_fo"),"u",username,"A2k",srp.publicValue()),deviceHeaders);
            authStep="PASSWORD_PROOF";proof=srp.challengeDigest(username,passwordDigest,data(init,"s"),integer(init,"i"),string(init,"sp"),data(init,"B"));
            authStep="SRP_COMPLETE";complete=request(Map.of("o","complete","u",username,"c",string(init,"c"),"M1",proof),deviceHeaders);
            authStep="SERVER_PROOF";srp.verifyServer(data(complete,"M2"));serverVerified=true;
            authStep="SESSION_DECRYPT";plain=srp.decryptSessionData(data(complete,"spd"));
            authStep="SESSION_PARSE";session=AppleAuthenticationPlist.decode(plain);
            authStep="ACCOUNT_TOKENS";adsid=string(session,"adsid");
            Map<?,?> status=map(complete,"Status");Object au=status.get("au");Object hsc=status.get("hsc");
            Object candidateTokens=session.get("t");
            Object candidateWatch=candidateTokens instanceof Map<?,?> tokens?tokens.get("com.apple.gs.idms.plt"):null;
            watchTokenOffered=candidateWatch instanceof Map<?,?> record && record.get("token") instanceof String token && !token.isBlank();
            watchTokenExpiryPresent=candidateWatch instanceof Map<?,?> record && record.get("expiry") instanceof Number;
            Object candidatePet=candidateTokens instanceof Map<?,?> tokens?tokens.get("com.apple.gs.idms.pet"):null;
            hasPetToken=candidatePet instanceof Map<?,?> record && record.get("token") instanceof String token && !token.isBlank();
            hasIdentityToken=session.get("GsIdmsToken") instanceof String token && !token.isBlank();
            hasTwoFactorFlag="trustedDeviceSecondaryAuth".equals(au) || "secondaryAuth".equals(au)
                    || hsc instanceof Number n && n.longValue()==409;
            // Android sessions can push a code without au/hsc. A verified identity token is not a final PET.
            if(hasTwoFactorFlag || au==null && !hasPetToken && hasIdentityToken) {
                idmsToken=string(session,"GsIdmsToken");pet=null;authStep="TWO_FACTOR_REQUIRED";state=State.TWO_FACTOR_REQUIRED;return state;
            }
            if(au!=null)throw new Failure(200,null,Operation.SRP_COMPLETE);
            Map<?,?> tokens=map(session,"t"),petRecord=map(tokens,"com.apple.gs.idms.pet");
            pet=string(petRecord,"token");
            if(storedCredentials!=null)storedCredentials.close();storedCredentials=AppleAccountCredentials.verified(username,adsid,pet,session);
            if(!passwordless && watchBuddy==null)storedCredentials.retainRenewalDigest(passwordDigest);
            if(watchBuddy!=null && candidateWatch instanceof Map<?,?> record && record.get("token") instanceof String token
                    && !token.isBlank() && token.length()<=32768 && record.get("expiry") instanceof Number expiry && expiry.longValue()>0) {
                issuedWatchToken=token.toCharArray();issuedWatchTokenExpiry=expiry.longValue();
            }
            idmsToken=null;AppleAuthenticationSrp.wipe(passwordDigest);passwordDigest=null;
            authStep="AUTHENTICATED";state=State.AUTHENTICATED;return state;
        } finally {
            AppleAuthenticationSrp.wipe(proof);AppleAuthenticationSrp.wipe(plain);
            IdsMessageProtectionIdentity.wipeValues(init);IdsMessageProtectionIdentity.wipeValues(complete);IdsMessageProtectionIdentity.wipeValues(session);
        }
    }
    synchronized void requestTrustedDeviceCode() throws IOException {
        require(State.TWO_FACTOR_REQUIRED);
        // A failed or repeated code request must not end the pending login: the owner can still
        // enter a code Apple already pushed to a trusted device, or ask again.
        twoFactor(Endpoint.REQUEST_CODE,null);codeRequested=true;
    }
    synchronized State verifyTrustedDeviceCode(char[] code) throws IOException {
        try {
            require(State.TWO_FACTOR_REQUIRED);
            if(code==null || code.length!=6)throw new IllegalArgumentException("Verification code must contain six digits");
            for(char c:code)if(c<'0'||c>'9')throw new IllegalArgumentException("Verification code must contain six digits");
            twoFactor(Endpoint.VERIFY_CODE,new String(code));codeRequested=false;return authenticate();
        } catch(IOException|RuntimeException error){fail();throw error;}
        finally {if(code!=null)Arrays.fill(code,'\0');}
    }
    private Map<String,Object> request(Map<String,Object> parameters,Map<String,String> deviceHeaders) throws IOException {
        Operation operation="init".equals(parameters.get("o"))?Operation.SRP_INIT:Operation.SRP_COMPLETE;
        ensureAlive();var headers=new LinkedHashMap<>(deviceHeaders);
        var cpd=new LinkedHashMap<String,Object>();if(!passwordless)cpd.put("bootstrap",true);cpd.put("icscrec",true);
        cpd.put("pbe",false);cpd.put("prkgen",true);cpd.put("svct","iCloud");cpd.putAll(headers);
        if(passwordless)cpd.put("pltauth",true);
        if(watchBuddy!=null)watchBuddy.clientData(cpd,elapsed.getAsLong());
        var request=new LinkedHashMap<String,Object>();request.put("cpd",cpd);request.putAll(parameters);
        byte[] body=AppleAuthenticationPlist.encode(Map.of("Header",Map.of("Version","1.0.1"),"Request",request));
        headers.put("Content-Type",watchBuddy==null?AppleAuthenticationProfile.CONTENT_TYPE:"text/x-xml-plist");headers.put("Accept","*/*");
        headers.put("User-Agent",anisette.userAgent());
        try(var reply=exchange.execute(Endpoint.GSA,headers,body)) {
            ensureAlive();
            Map<String,Object> envelope;
            try {envelope=AppleAuthenticationPlist.decode(reply.body());}
            catch(IllegalArgumentException malformed) {if(reply.status<200 || reply.status>=300)throw new Failure(reply.status,null,operation);throw malformed;}
            Map<?,?> response=map(envelope,"Response"),status=map(response,"Status");
            Object action=status.get("hsc");
            serverActionCode=action instanceof Number value && value.longValue()>=100 && value.longValue()<=999?value.longValue():0;
            serverSecondaryActionPresent=status.get("au") instanceof String value && !value.isBlank();
            Object code=status.get("ec");
            if(!(code instanceof Number n))throw new Failure(reply.status,null,operation);
            if(n.longValue()!=0)throw new Failure(reply.status,n.longValue(),operation);
            if(reply.status<200 || reply.status>=300)throw new Failure(reply.status,null,operation);
            @SuppressWarnings("unchecked") var result=(Map<String,Object>)response;return result;
        } finally {AppleAuthenticationSrp.wipe(body);}
    }
    private void twoFactor(Endpoint endpoint,String code) throws IOException {
        Operation operation=endpoint==Endpoint.REQUEST_CODE?Operation.REQUEST_CODE:Operation.VERIFY_CODE;
        var headers=headers();headers.put("Content-Type",watchBuddy==null?AppleAuthenticationProfile.CONTENT_TYPE:"text/x-xml-plist");headers.put("Accept","text/x-xml-plist");
        headers.put("User-Agent",anisette.userAgent());
        headers.put("X-Apple-Identity-Token",Base64.getEncoder().encodeToString((adsid+":"+idmsToken).getBytes(StandardCharsets.UTF_8)));
        if(code!=null)headers.put("security-code",code);
        try(var reply=exchange.execute(endpoint,headers,null)) {
            ensureAlive();if(reply.status<200 || reply.status>=300)throw new Failure(reply.status,null,operation);
            // Validate explicit plist errors; an empty success body is also used by this endpoint.
            // The trusted-device push endpoint answers success with a body that is not always a
            // plist; a 2xx status already confirms the push. Only validation replies are decoded.
            if(reply.body().length!=0 && endpoint==Endpoint.REQUEST_CODE && !looksLikePlist(reply.body()))return;
            if(reply.body().length!=0) {
                Map<String,Object> value=AppleAuthenticationPlist.decode(reply.body());
                Object response=value.getOrDefault("Response",value);
                if(response instanceof Map<?,?> r && r.get("Status") instanceof Map<?,?> status
                        && status.get("ec") instanceof Number n && n.longValue()!=0)throw new Failure(reply.status,n.longValue(),operation);
                IdsMessageProtectionIdentity.wipeValues(value);
            }
        }
    }
    static boolean looksLikePlist(byte[] body) {
        int i=0;while(i<body.length && (body[i]==' '||body[i]=='\t'||body[i]=='\r'||body[i]=='\n'||(body[i]&0xff)==0xef||(body[i]&0xff)==0xbb||(body[i]&0xff)==0xbf))i++;
        if(i>=body.length)return false;
        if(body[i]=='b')return body.length-i>=6 && new String(body,i,6,StandardCharsets.US_ASCII).equals("bplist");
        if(body[i]!='<')return false;
        String head=new String(body,i,Math.min(256,body.length-i),StandardCharsets.UTF_8).toLowerCase(java.util.Locale.ROOT);
        return head.startsWith("<?xml")&&!head.contains("<html") || head.startsWith("<!doctype plist") || head.startsWith("<plist") || head.startsWith("<dict");
    }
    private LinkedHashMap<String,String> headers() throws IOException {
        Map<String,String> supplied=anisette.headers();var headers=new LinkedHashMap<String,String>();
        for(String key:REQUIRED) {
            String value=supplied.get(key);
            if(value==null || value.isBlank() || value.length()>16384 || value.indexOf('\r')>=0 || value.indexOf('\n')>=0)
                throw new IOException("Local Apple device authentication data is incomplete");
            headers.put(key,value);
        }
        return watchBuddy==null?headers:new LinkedHashMap<>(watchBuddy.headers(headers,elapsed.getAsLong()));
    }
    /** Root-owned diagnostic: reserved non-account, SRP init only. Never sends a password proof or completes login. */
    static String probeLocalDevice(Anisette anisette,Exchange exchange) throws IOException {
        return probeLocalDevice(anisette,exchange,null,()->System.nanoTime()/1_000_000);
    }
    static String probeLocalDevice(Anisette anisette,Exchange exchange,NativeWatchBuddyContext watchBuddy,LongSupplier elapsed) throws IOException {
        try(var client=watchBuddy==null?new AppleAuthenticationClient(anisette,exchange,elapsed,new SecureRandom())
                :new AppleAuthenticationClient(anisette,exchange,elapsed,new SecureRandom(),watchBuddy);
                var srp=new AppleAuthenticationSrp(new SecureRandom())) {
            Map<String,Object> response=null;
            try {
                response=client.request(Map.of("o","init","ps",List.of("s2k","s2k_fo"),
                        "u","apple-watch-bridge-probe@example.invalid","A2k",srp.publicValue()),client.headers());
                data(response,"B");data(response,"s");
                return "DEVICE_INIT_CHALLENGE";
            } catch(Failure failure) {
                if(failure.httpStatus==200 && Long.valueOf(-20101).equals(failure.appleCode))return "DEVICE_INIT_ACCOUNT_CHECK";
                throw failure;
            } finally {IdsMessageProtectionIdentity.wipeValues(response);}
        }
    }
    synchronized Map<String,Object> diagnostics() {
        return Map.of("authStep",authStep,"serverProofVerified",serverVerified,"identityTokenPresent",hasIdentityToken,
                "petTokenPresent",hasPetToken,"twoFactorFlagPresent",hasTwoFactorFlag,
                "serverActionCode",serverActionCode,"serverSecondaryActionPresent",serverSecondaryActionPresent,
                "watchSetupTokenOffered",watchTokenOffered,"watchSetupTokenExpiryPresent",watchTokenExpiryPresent);
    }
    synchronized char[] issuedWatchSetupToken(long nowSeconds) {
        require(State.AUTHENTICATED);
        return watchBuddy!=null && issuedWatchToken!=null && issuedWatchTokenExpiry>nowSeconds?issuedWatchToken.clone():null;
    }
    /** Native WatchBuddy may hand its verified raw password to Watch when no PLT was issued. */
    synchronized char[] takeVerifiedWatchPassword() {
        require(State.AUTHENTICATED);
        char[] result=watchPassword;watchPassword=null;return result;
    }
    synchronized byte[] accountForStorage(){require(State.AUTHENTICATED);return storedCredentials.encode();}
    synchronized String passwordEquivalentToken(){require(State.AUTHENTICATED);return pet;}
    synchronized String accountIdentifier(){require(State.AUTHENTICATED);return adsid;}
    private static Map<?,?> map(Map<?,?> parent,String key){if(!(parent.get(key) instanceof Map<?,?> value))throw new IllegalArgumentException("Invalid Apple authentication response");return value;}
    private static String string(Map<?,?> parent,String key){if(!(parent.get(key) instanceof String value)||value.isBlank()||value.length()>32768)throw new IllegalArgumentException("Invalid Apple authentication response");return value;}
    private static byte[] data(Map<?,?> parent,String key){if(!(parent.get(key) instanceof byte[] value))throw new IllegalArgumentException("Invalid Apple authentication response");return value;}
    private static int integer(Map<?,?> parent,String key){if(!(parent.get(key) instanceof Number n)||n.longValue()<1||n.longValue()>1_000_000)throw new IllegalArgumentException("Invalid Apple authentication response");return n.intValue();}
    private void require(State required){expire();if(state!=required)throw new IllegalStateException("Apple authentication operation unavailable");}
    private void ensureAlive(){expire();if(state==State.EXPIRED||state==State.CLOSED||state==State.FAILED)throw new IllegalStateException("Apple authentication session ended");}
    private void expire(){if(deadline!=0 && elapsed.getAsLong()>=deadline && state!=State.CLOSED){clear();state=State.EXPIRED;}}
    private void clear(){if(storedCredentials!=null)storedCredentials.close();storedCredentials=null;AppleAuthenticationSrp.wipe(passwordDigest);passwordDigest=null;
        if(issuedWatchToken!=null)Arrays.fill(issuedWatchToken,'\0');if(watchPassword!=null)Arrays.fill(watchPassword,'\0');watchPassword=null;issuedWatchToken=null;issuedWatchTokenExpiry=0;username=adsid=idmsToken=pet=null;}
    private void fail(){clear();if(state!=State.EXPIRED && state!=State.CLOSED)state=State.FAILED;}
    public synchronized void close(){clear();state=State.CLOSED;}
}
