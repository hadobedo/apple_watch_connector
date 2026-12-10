package dev.applewatchandroid.bridge;

import java.nio.charset.StandardCharsets;
import java.util.*;
import org.junit.Test;
import static org.junit.Assert.*;

public class NativeAccountIdentityTest {
    private static final UUID ID=UUID.fromString("00000000-0000-0000-0000-000000000001");
    private static final String USER="synthetic@example.invalid",ALT="synthetic-alt-dsid";
    private static AppleAccountCredentials source() {
        byte[] key=new byte[32],context=new byte[16];for(int i=0;i<key.length;i++)key[i]=(byte)i;for(int i=0;i<context.length;i++)context[i]=(byte)i;
        return AppleAccountCredentials.verified(USER,ALT,"synthetic-host-pet",Map.of("GsIdmsToken","synthetic-gs-idms-token","sk",key,"c",context));
    }
    private static String identity() {
        try(var account=source()){return NativeAccountInstallCodec.identity(ID,USER,ALT,NativeIdmsIdentity.masterToken(account));}
    }
    private byte[] fixture(String name)throws Exception {
        try(var in=getClass().getResourceAsStream("/accounts/"+name)){return in.readAllBytes();}
    }
    @Test public void sourceMasterMatchesIndependentNativeSdkSerializationWithoutPet()throws Exception {
        try(var account=source()) {
            char[] master=NativeIdmsIdentity.masterToken(account);String text=new String(master);Arrays.fill(master,'\0');
            var actual=AppleAuthenticationPlist.decode(text.getBytes(StandardCharsets.UTF_8));
            var expected=AppleAuthenticationPlist.decode(fixture("idms-master-ios17-native.plist"));
            for(String key:List.of("u","adsid","GsIdmsToken"))assertEquals(expected.get(key),actual.get(key));
            for(String key:List.of("sk","c"))assertArrayEquals((byte[])expected.get(key),(byte[])actual.get(key));
            assertFalse(text.contains("synthetic-host-pet"));
            assertThrows(IllegalArgumentException.class,()->NativeIdmsIdentity.validate(text,"other@example.invalid",ALT));
            assertThrows(IllegalArgumentException.class,()->NativeIdmsIdentity.validate(text,USER,"another-alt"));
        }
    }
    @Test public void absentMasterSessionCannotBeCopied() {
        try(var account=AppleAccountCredentials.verified(USER,ALT,"synthetic-pet",Map.of())) {
            assertThrows(IllegalArgumentException.class,()->NativeIdmsIdentity.masterToken(account));
        }
    }
    @Test public void identityArchiveIsSourceOnlyAndInputIsWiped() {
        char[] master;try(var account=source()){master=NativeIdmsIdentity.masterToken(account);}
        String command=NativeAccountInstallCodec.identity(ID,USER,ALT,master);assertArrayEquals(new char[master.length],master);
        assertFalse(OperationalCommandPolicy.isAllowed(command));byte[] bytes=NativeAccountInstallCodec.payload(command,ID);
        var root=(Map<?,?>)AppleBinaryPropertyList.decode(bytes);var reader=new NativeAccountSyncCodec.Reader((List<?>)root.get("$objects"));
        var message=reader.dictionary(((Map<?,?>)root.get("$top")).get("root"));var payload=reader.dictionary(message.get("pld"));
        assertEquals("new",reader.value(payload.get("cmd")));var account=reader.object(payload.get("acc"),"ACAccount");
        assertEquals("com.apple.account.idms",reader.value(reader.object(account.get("accountType"),"ACAccountType").get("identifier")));
        assertEquals(true,reader.value(account.get("authenticated")));assertEquals(false,reader.value(account.get("supportsAuthentication")));
        var items=reader.dictionary(reader.object(account.get("credential"),"ACAccountCredential").get("credentialItems"));
        assertEquals(Set.of("token"),items.keySet());assertFalse(reader.dictionary(account.get("accountProperties")).containsKey("primaryAccount"));
        assertEquals(NativeIdmsIdentity.scope(USER,ALT),NativeAccountInstallCodec.identityScope(bytes));
        assertThrows(IllegalArgumentException.class,()->NativeAccountInstallCodec.payload(command,UUID.randomUUID()));
    }
    @Test public void identityReadKeepsOnlyCountAndRedactedMatchingScope()throws Exception {
        var status=NativeAccountSyncCodec.response(fixture("idms-read-synthetic.bplist"));
        assertEquals(1,status.idmsAccounts());assertEquals(0,status.appleAccounts());
        assertEquals(List.of(NativeIdmsIdentity.scope("watch-bridge-fixture@example.invalid","synthetic-account-alt-dsid")),status.identityScopes());
        assertEquals(UUID.fromString("00000000-0000-0000-0000-000000000002"),status.identityIdentifier());
        assertFalse(status.toString().contains("example.invalid"));assertFalse(status.toString().contains("synthetic-account-alt-dsid"));
        assertFalse(status.toString().contains(status.identityIdentifier().toString()));
    }
    @Test public void changedSourceAccountTypeFlagsAndCredentialFieldsCannotReachWatch() {
        byte[] bytes=NativeAccountInstallCodec.payload(identity(),ID);
        for(String original:List.of("com.apple.account.idms","new","token")) {
            var decoded=(Map<?,?>)AppleBinaryPropertyList.decode(bytes);var root=new LinkedHashMap<Object,Object>(decoded);
            var objects=new ArrayList<Object>((List<?>)decoded.get("$objects"));root.put("$objects",objects);objects.set(objects.indexOf(original),"invalid-change");
            assertFalse(OperationalCommandPolicy.isAllowed(NativeAccountInstallCodec.IDENTITY+Base64.getEncoder().encodeToString(AppleBinaryPropertyList.encode(root))));
        }
    }
    @Test public void copyRequiresFreshEmptyIdentityReadAndPrimaryNeedsFreshMatchingIdentityRead()throws Exception {
        String command=identity();byte[] bytes=NativeAccountInstallCodec.payload(command,ID);var state=new NativeAccountInstallation();
        assertThrows(IllegalStateException.class,()->state.begin(ID,1000,0,command,bytes));
        state.observe(new NativeAccountSyncCodec.Status(ID,true,2,0,0),0);assertArrayEquals(bytes,state.begin(ID,1000,1,command,bytes));
        assertNotNull(state.receive(fixture("install-success-ios17-native.bplist"),2));
        var companion=new NativeAccountInstallCodec.Companion("synthetic-profile",UUID.randomUUID());
        String primary=NativeAccountInstallCodec.setup(ID,USER,ALT,"synthetic-plt".toCharArray(),companion);byte[] primaryBytes=NativeAccountInstallCodec.payload(primary,ID);
        assertThrows(IllegalStateException.class,()->state.begin(ID,1000,3,primary,primaryBytes));
        state.observe(new NativeAccountSyncCodec.Status(ID,true,2,0,0),3);
        assertThrows(IllegalStateException.class,()->state.begin(ID,1000,4,primary,primaryBytes));
        state.observe(new NativeAccountSyncCodec.Status(ID,true,3,0,0,1,List.of(NativeIdmsIdentity.scope(USER,ALT))),3);
        assertArrayEquals(primaryBytes,state.begin(ID,1000,4,primary,primaryBytes));state.reset();
        assertThrows(IllegalStateException.class,()->state.begin(ID,1000,5,primary,primaryBytes));
    }
    @Test public void matchingIdentityCredentialsRefreshInPlaceButOtherIncompleteOrMultipleIdentitiesAreNeverReplaced()throws Exception {
        String command=identity();byte[] bytes=NativeAccountInstallCodec.payload(command,ID);var state=new NativeAccountInstallation();
        UUID existing=UUID.fromString("00000000-0000-0000-0000-000000000004");
        state.observe(new NativeAccountSyncCodec.Status(ID,true,3,0,0,1,List.of(NativeIdmsIdentity.scope(USER,ALT)),existing),0);
        byte[] updated=state.begin(ID,1000,1,command,bytes);
        var root=(Map<?,?>)AppleBinaryPropertyList.decode(updated);var reader=new NativeAccountSyncCodec.Reader((List<?>)root.get("$objects"));
        var message=reader.dictionary(((Map<?,?>)root.get("$top")).get("root"));var data=reader.dictionary(message.get("pld"));
        var account=reader.object(data.get("acc"),"ACAccount");
        assertEquals("changed",reader.value(data.get("cmd")));assertEquals(existing,NativeAccountSyncCodec.uuid(reader.value(account.get("identifier"))));
        assertTrue(NativeAccountInstallCodec.isIdentityRefresh(updated));assertFalse(NativeAccountInstallCodec.isIdentityRefresh(bytes));
        assertEquals(NativeIdmsIdentity.scope(USER,ALT),NativeAccountInstallCodec.identityScope(updated));
        assertFalse(OperationalCommandPolicy.isAllowed(NativeAccountInstallCodec.IDENTITY+Base64.getEncoder().encodeToString(updated)));
        assertTrue(state.identityWrite());assertNotNull(state.receive(fixture("install-success-ios17-native.bplist"),2));
        assertThrows(IllegalStateException.class,()->state.begin(ID,1000,3,command,bytes));
        for(var status:List.of(new NativeAccountSyncCodec.Status(ID,true,3,0,0,1,List.of(NativeIdmsIdentity.scope("other@example.invalid",ALT))),
                new NativeAccountSyncCodec.Status(ID,true,3,0,0,1),new NativeAccountSyncCodec.Status(ID,true,3,0,0,1,List.of(NativeIdmsIdentity.scope(USER,ALT))),
                new NativeAccountSyncCodec.Status(ID,true,4,0,0,2,List.of(NativeIdmsIdentity.scope(USER,ALT))))) {
            state.observe(status,0);assertThrows(IllegalStateException.class,()->state.begin(ID,1000,1,command,bytes));
        }
        state.observe(new NativeAccountSyncCodec.Status(ID,true,2,0,0),0);
        assertThrows(IllegalStateException.class,()->state.begin(ID,40_000,30_001,command,bytes));
    }

}
