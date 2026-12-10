package dev.applewatchandroid.bridge;

import java.io.IOException;
import java.util.*;

/** One account and renewal credential, with independently scoped Apple service sessions. */
final class AppleAccountSessions {
    interface Store {
        AppleAccountCredentials load() throws Exception;
        void save(AppleAccountCredentials account) throws Exception;
        void clear() throws Exception;
    }
    interface Refresher { AppleAccountCredentials refresh(AppleAccountCredentials account,String profile) throws Exception; }
    interface Request<T> { T run(AppleAccountCredentials account) throws Exception; }
    static final class SignInRequired extends IOException { SignInRequired(){super("Apple Account needs authentication");} }
    static final class AccountConflict extends IOException { AccountConflict(){super("Saved Apple Accounts differ");} }
    private final Store shared,android,mac;
    private final Refresher refresher;
    AppleAccountSessions(Store shared,Store android,Store mac,Refresher refresher){this.shared=shared;this.android=android;this.mac=mac;this.refresher=refresher;}
    void migrate() throws Exception {
        try(var existing=shared.load()){if(existing!=null)return;}
        try(var host=android.load();var developer=mac.load()) {
            if(host!=null && developer!=null && !host.accountIdentifier().equals(developer.accountIdentifier()))throw new AccountConflict();
            var selected=developer!=null?developer:host;
            if(selected!=null){selected.authProfile(developer!=null?"MAC":"ANDROID");shared.save(selected);}
        }
    }
    AppleAccountCredentials account() throws Exception {return shared.load();}
    void saveLogin(AppleAccountCredentials account,String profile) throws Exception {
        account.authProfile(profile);shared.save(account);saveContext(profile,account);
    }
    AppleAccountCredentials load(String profile) throws Exception {
        try(var root=shared.load()) {
            if(root==null)throw new SignInRequired();
            var context=store(profile).load();
            if(context!=null) {
                if(root.accountIdentifier().equals(context.accountIdentifier())){context.authProfile(profile);return context;}
                context.close();
            }
            if(profile.equals(root.authProfile())) {
                byte[] encoded=root.encode();try{return AppleAccountCredentials.decode(encoded);}finally{Arrays.fill(encoded,(byte)0);}
            }
        }
        return refresh(profile);
    }
    AppleAccountCredentials refresh(String profile) throws Exception {
        try(var root=shared.load()) {
            if(root==null)throw new SignInRequired();
            byte[] digest=root.renewalDigest();boolean renewable=digest!=null;if(digest!=null)Arrays.fill(digest,(byte)0);
            if(!renewable)throw new SignInRequired();
            var renewed=refresher.refresh(root,profile);
            try {
                if(!root.accountIdentifier().equals(renewed.accountIdentifier()))throw new IOException("Renewed account scope changed");
                renewed.authProfile(profile);saveContext(profile,renewed);
                return renewed;
            }catch(Exception failure){renewed.close();throw failure;}
        }
    }
    <T> T authorized(String profile,Request<T> request) throws Exception {
        try(var account=load(profile)) {
            try{return request.run(account);}
            catch(AppleAuthenticationClient.Failure failure) {
                if(failure.operation!=AppleAuthenticationClient.Operation.APP_TOKENS || !Long.valueOf(-22411).equals(failure.appleCode))throw failure;
            }
        }
        try(var renewed=refresh(profile)){return request.run(renewed);}
    }
    void clear() throws Exception {shared.clear();android.clear();mac.clear();}
    private void saveContext(String profile,AppleAccountCredentials account) throws Exception {
        // Keep legacy service vaults readable by previous builds; renewal belongs only to the shared vault.
        try(var session=account.serviceSession()){store(profile).save(session);}
    }
    private Store store(String profile){return switch(profile){case "MAC"->mac;case "ANDROID"->android;default->throw new IllegalArgumentException("Unknown authentication profile");};}
}
