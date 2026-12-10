package dev.applewatchandroid.bridge;

import static org.junit.Assert.*;
import java.util.*;
import org.junit.Test;

public final class AppleAccountSessionsTest {
    static final class Vault implements AppleAccountSessions.Store {
        byte[] encoded;int writes;
        public AppleAccountCredentials load(){return encoded==null?null:AppleAccountCredentials.decode(encoded.clone());}
        public void save(AppleAccountCredentials account){if(encoded!=null)Arrays.fill(encoded,(byte)0);encoded=account.encode();writes++;}
        public void clear(){if(encoded!=null)Arrays.fill(encoded,(byte)0);encoded=null;}
    }
    private AppleAccountCredentials account(String id,boolean renewable) {
        var account=AppleAccountCredentials.verified("synthetic@example.test",id,"synthetic-pet",Map.of());
        if(renewable)account.retainRenewalDigest(new byte[32]);return account;
    }
    @Test public void legacyAccountsMigrateWithoutDeletingServiceSessions() throws Exception {
        var root=new Vault();var android=new Vault();var mac=new Vault();
        try(var old=account("same",false)){android.save(old);mac.save(old);}
        var sessions=new AppleAccountSessions(root,android,mac,(a,p)->{throw new AssertionError("Migration must not contact Apple");});
        sessions.migrate();sessions.migrate();assertEquals(1,root.writes);
        try(var shared=sessions.account()){assertEquals("MAC",shared.authProfile());assertNull(shared.renewalDigest());}
        assertNotNull(android.encoded);assertNotNull(mac.encoded);
    }
    @Test public void differentLegacyAccountsRequireChoiceWithoutOverwritingEither() throws Exception {
        var root=new Vault();var android=new Vault();var mac=new Vault();
        try(var a=account("first",false);var b=account("second",false)){android.save(a);mac.save(b);}
        var sessions=new AppleAccountSessions(root,android,mac,(a,p)->null);
        assertThrows(AppleAccountSessions.AccountConflict.class,sessions::migrate);assertNull(root.encoded);
        assertEquals(1,android.writes);assertEquals(1,mac.writes);
    }
    @Test public void oneLoginCanDeriveAnotherProfileWithoutChangingAccount() throws Exception {
        var root=new Vault();var android=new Vault();var mac=new Vault();int[] renewals={0};
        var sessions=new AppleAccountSessions(root,android,mac,(a,p)->{renewals[0]++;assertEquals("ANDROID",p);assertNotNull(a.renewalDigest());return account("same",true);});
        try(var login=account("same",true)){sessions.saveLogin(login,"MAC");}
        try(var legacy=mac.load();var shared=sessions.account()){assertNull(legacy.renewalDigest());assertNotNull(shared.renewalDigest());}
        try(var host=sessions.load("ANDROID")){assertEquals("same",host.accountIdentifier());assertEquals("ANDROID",host.authProfile());}
        try(var cached=sessions.load("ANDROID")){assertEquals("same",cached.accountIdentifier());}
        assertEquals(1,renewals[0]);
    }
    @Test public void expiredContextRefreshesOnceAndKeepsIdentityScope() throws Exception {
        var root=new Vault();var android=new Vault();var mac=new Vault();int[] refresh={0},calls={0};
        var sessions=new AppleAccountSessions(root,android,mac,(a,p)->{refresh[0]++;return account("same",true);});
        try(var login=account("same",true)){sessions.saveLogin(login,"MAC");}
        String result=sessions.authorized("MAC",a->{if(calls[0]++==0)throw new AppleAuthenticationClient.Failure(200,-22411L,AppleAuthenticationClient.Operation.APP_TOKENS);return "authorized";});
        assertEquals("authorized",result);assertEquals(1,refresh[0]);assertEquals(2,calls[0]);
        calls[0]=0;
        assertThrows(AppleAuthenticationClient.Failure.class,()->sessions.authorized("MAC",a->{calls[0]++;throw new AppleAuthenticationClient.Failure(200,-22411L,AppleAuthenticationClient.Operation.APP_TOKENS);}));
        assertEquals(2,calls[0]);
    }
    @Test public void serverOutageAndOtherAppleRefusalsDoNotTriggerRelogin() throws Exception {
        var root=new Vault();var android=new Vault();var mac=new Vault();
        var sessions=new AppleAccountSessions(root,android,mac,(a,p)->{throw new AssertionError("No refresh for an outage");});
        try(var login=account("same",true)){sessions.saveLogin(login,"MAC");}
        for(long code:new long[]{-1,-20101})assertThrows(AppleAuthenticationClient.Failure.class,()->sessions.authorized("MAC",a->{throw new AppleAuthenticationClient.Failure(503,code,AppleAuthenticationClient.Operation.APP_TOKENS);}));
    }
    @Test public void nonrenewableLegacyLoginAndTwoFactorRequirementKeepSavedAccount() throws Exception {
        var root=new Vault();var android=new Vault();var mac=new Vault();
        var sessions=new AppleAccountSessions(root,android,mac,(a,p)->{throw new AppleAccountSessions.SignInRequired();});
        try(var old=account("same",false)){sessions.saveLogin(old,"MAC");}
        assertThrows(AppleAccountSessions.SignInRequired.class,()->sessions.refresh("MAC"));
        try(var fresh=account("same",true)){sessions.saveLogin(fresh,"MAC");}
        int writes=mac.writes;assertThrows(AppleAccountSessions.SignInRequired.class,()->sessions.refresh("MAC"));assertEquals(writes,mac.writes);
        try(var saved=sessions.account()){assertEquals("same",saved.accountIdentifier());}
    }
    @Test public void refreshedIdentityCannotSwitchAccountsAndSignOutClearsAllStores() throws Exception {
        var root=new Vault();var android=new Vault();var mac=new Vault();
        var sessions=new AppleAccountSessions(root,android,mac,(a,p)->account("different",true));
        try(var login=account("same",true)){sessions.saveLogin(login,"MAC");}
        assertThrows(java.io.IOException.class,()->sessions.refresh("MAC"));
        try(var saved=sessions.load("MAC")){assertEquals("same",saved.accountIdentifier());}
        sessions.clear();assertNull(root.encoded);assertNull(mac.encoded);assertNull(android.encoded);
    }
}
