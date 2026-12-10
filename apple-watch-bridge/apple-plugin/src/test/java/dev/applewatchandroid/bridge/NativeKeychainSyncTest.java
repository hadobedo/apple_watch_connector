package dev.applewatchandroid.bridge;

import java.util.*;
import org.junit.Test;
import static org.junit.Assert.*;

public class NativeKeychainSyncTest {
    private static final String KEYCHAIN="com.apple.Dataclass.KeychainSync";
    @Test public void authenticatedAppleAccountConfirmsPresence() throws Exception {
        var request = UUID.randomUUID();
        var observed = WatchAccountQuery.inspect(status(request, false, false, false));
        assertEquals(request, observed.id());
        assertEquals(WatchAccountQuery.State.SIGNED_IN, observed.state());
    }

    @Test public void enableRequiresFreshReadNativeSaveAndAnIndependentConfirmingRead() throws Exception {
        var session=new NativeKeychainSync();UUID request=UUID.randomUUID();byte[] read=session.begin(request,1000,1);
        var queued=session.receive(status(requestId(read),false,true,false),2);
        assertFalse(queued.terminal());assertTrue(NativeKeychainSync.isEnable(queued.outbound()));
        var update=archive(queued.outbound());var reader=new WatchAccountQuery.Reader(objects(update));
        var account=reader.object(body(update,reader).get("acc"),"ACAccount");
        assertNull(account.get("credential"));
        var enabled=reader.object(reader.object(account.get("trackedEnabledDataclasses"),"ACMutableTrackedSet").get("_underlyingSet"),"NSMutableSet");
        var names=new HashSet<Object>();for(Object ref:(List<?>)enabled.get("NS.objects"))names.add(reader.value(ref));
        assertEquals(Set.of(KEYCHAIN,"com.apple.Dataclass.DeviceLocator"),names);
        var confirming=session.receive(saved(request,true),3);assertFalse(confirming.terminal());
        var confirmed=session.receive(status(requestId(confirming.outbound()),true,true,false),4);
        assertTrue(confirmed.terminal());assertTrue(confirmed.success());assertEquals(request,confirmed.request());
        assertNull(session.receive(saved(request,true),5));
    }
    @Test public void cannotCompleteOnIdsAckSaveAloneOrAnUnrelatedRead() throws Exception {
        var session=new NativeKeychainSync();UUID request=UUID.randomUUID();byte[] read=session.begin(request,1000,1);
        assertNull(session.receive(status(UUID.randomUUID(),false,true,false),2));
        session.receive(status(requestId(read),false,true,false),3);
        var confirm=session.receive(saved(request,true),4);
        assertFalse(confirm.terminal());assertFalse(confirm.success());
        assertFalse(session.receive(status(requestId(confirm.outbound()),false,true,false),5).success());
    }
    @Test public void confirmationRejectsAServiceRemovedByTheUpdate() throws Exception {
        var session=new NativeKeychainSync();UUID request=UUID.randomUUID();byte[] read=session.begin(request,1000,1);
        session.receive(status(requestId(read),false,true,false),2);
        var confirm=session.receive(saved(request,true),3);
        assertFalse(session.receive(status(requestId(confirm.outbound()),true,true,true),4).success());
    }
    @Test public void alreadyEnabledStateAndNativeRefusalDoNotQueueAnotherWrite() throws Exception {
        var session=new NativeKeychainSync();var read=session.begin(UUID.randomUUID(),1000,1);
        var existing=session.receive(status(requestId(read),true,true,false),2);
        assertTrue(existing.terminal());assertTrue(existing.success());assertNull(existing.outbound());
        UUID request=UUID.randomUUID();read=session.begin(request,1000,3);
        session.receive(status(requestId(read),false,true,false),4);
        var refused=session.receive(saved(request,false),5);
        assertTrue(refused.terminal());assertFalse(refused.success());assertNull(refused.outbound());
        assertNull(session.receive(saved(request,true),6));
    }
    @Test public void verificationMustBelongToTheSameAuthenticatedAccount() throws Exception {
        var session=new NativeKeychainSync();UUID request=UUID.randomUUID();var read=session.begin(request,1000,1);
        session.receive(status(requestId(read),false,true,false),2);var next=session.receive(saved(request,true),3);
        var root=archive(status(requestId(next.outbound()),true,true,false));var values=objects(root);
        var reader=new WatchAccountQuery.Reader(values);
        for(Object ref:reader.array(body(root,reader).get("res"))) {
            var account=reader.object(ref,"ACAccount");
            if(!"com.apple.account.AppleAccount".equals(reader.value(reader.object(account.get("accountType"),"ACAccountType").get("identifier"))))continue;
            values.set((int)((AppleBinaryPropertyList.Uid)account.get("identifier")).value(),UUID.randomUUID().toString().toUpperCase(Locale.ROOT));
        }
        assertFalse(session.receive(AppleBinaryPropertyList.encode(root),4).success());
    }
    @Test public void unprovisionedOrUnknownStateNeverProducesAnUpdate() throws Exception {
        var session=new NativeKeychainSync();var read=session.begin(UUID.randomUUID(),1000,1);
        var refused=session.receive(status(requestId(read),false,false,false),2);
        assertTrue(refused.terminal());assertFalse(refused.success());assertNull(refused.outbound());
        read=session.begin(UUID.randomUUID(),1000,3);
        var unknown=archive(status(requestId(read),false,true,false));var reader=new WatchAccountQuery.Reader(objects(unknown));
        for(Object ref:reader.array(body(unknown,reader).get("res"))) {
            var account=reader.object(ref,"ACAccount");
            if(account.containsKey("trackedEnabledDataclasses")) {
                var changed=new LinkedHashMap<Object,Object>(account);changed.put("trackedEnabledDataclasses",new AppleBinaryPropertyList.Uid(0));
                objects(unknown).set((int)((AppleBinaryPropertyList.Uid)ref).value(),changed);
            }
        }
        assertFalse(session.receive(AppleBinaryPropertyList.encode(unknown),4).success());
    }
    @Test public void resetAndExpiryPreventLateWritesAndReplay() throws Exception {
        var session=new NativeKeychainSync();var read=session.begin(UUID.randomUUID(),1000,1);
        session.reset();assertNull(session.receive(status(requestId(read),false,true,false),2));
        read=session.begin(UUID.randomUUID(),1000,3);
        // Expiry must leave a later account operation's response available to its own handler.
        assertNull(session.receive(status(UUID.randomUUID(),false,true,false),1000));
        assertNull(session.receive(status(requestId(read),false,true,false),1001));
        assertThrows(IllegalStateException.class,()->session.begin(UUID.randomUUID(),60002,1));
    }
    @Test public void laneSelectionRejectsOtherCommandsCredentialsAndChangedNativeFlags() throws Exception {
        var session=new NativeKeychainSync();var read=session.begin(UUID.randomUUID(),1000,1);
        byte[] update=session.receive(status(requestId(read),false,true,false),2).outbound();
        var root=archive(update);var values=objects(root);int command=values.indexOf("changed");assertTrue(command>=0);values.set(command,"delete");
        assertFalse(NativeKeychainSync.isEnable(AppleBinaryPropertyList.encode(root)));
        root=archive(update);var reader=new WatchAccountQuery.Reader(objects(root));var account=reader.object(body(root,reader).get("acc"),"ACAccount");
        var altered=new LinkedHashMap<Object,Object>(account);altered.put("authenticated",new AppleBinaryPropertyList.Uid(1));
        int ref=(int)((AppleBinaryPropertyList.Uid)body(root,reader).get("acc")).value();objects(root).set(ref,altered);
        assertFalse(NativeKeychainSync.isEnable(AppleBinaryPropertyList.encode(root)));
        assertFalse(NativeKeychainSync.isEnable(WatchAccountQuery.request(UUID.randomUUID())));
        assertFalse(OperationalCommandPolicy.isAllowed(NativeKeychainSync.COMMAND));
        assertFalse(OperationalCommandPolicy.isAllowed(NativeKeychainSync.COMMAND+":other-service"));
    }
    private static byte[] status(UUID request,boolean enabled,boolean provisioned,boolean dropOther) throws Exception {
        var root=archive(new NativeAccountSyncTest().keychainReply("enabled",null,false));var values=objects(root);
        var reader=new WatchAccountQuery.Reader(values);var payload=body(root,reader);
        values.set((int)((AppleBinaryPropertyList.Uid)payload.get("sid")).value(),request.toString().toUpperCase(Locale.ROOT));
        for(Object ref:reader.array(payload.get("res"))) {
            var account=reader.object(ref,"ACAccount");
            if(!"com.apple.account.AppleAccount".equals(reader.value(reader.object(account.get("accountType"),"ACAccountType").get("identifier"))))continue;
            var changed=new LinkedHashMap<Object,Object>(account);changed.put("authenticated",new AppleBinaryPropertyList.Uid(values.size()));values.add(true);
            values.set((int)((AppleBinaryPropertyList.Uid)ref).value(),changed);
            for(String field:List.of("trackedEnabledDataclasses","trackedProvisionedDataclasses")) {
                var tracked=reader.object(account.get(field),"ACMutableTrackedSet");
                int index=(int)((AppleBinaryPropertyList.Uid)tracked.get("_underlyingSet")).value();
                var set=new LinkedHashMap<Object,Object>(reader.object(tracked.get("_underlyingSet"),"NSMutableSet","NSSet"));
                var refs=new ArrayList<Object>();for(Object value:(List<?>)set.get("NS.objects")) {
                    boolean keychain=KEYCHAIN.equals(reader.value(value));
                    if((!keychain || (field.equals("trackedEnabledDataclasses")?enabled:provisioned)) && !(dropOther && !keychain && field.equals("trackedEnabledDataclasses")))refs.add(value);
                }
                set.put("NS.objects",refs);values.set(index,set);
            }
        }
        return AppleBinaryPropertyList.encode(root);
    }
    private static byte[] saved(UUID request,boolean success) throws Exception {
        byte[] raw;try(var in=NativeKeychainSyncTest.class.getResourceAsStream("/accounts/install-"+(success?"success":"failure")+"-ios17-native.bplist")){raw=in.readAllBytes();}
        var root=archive(raw);var values=objects(root);var reader=new WatchAccountQuery.Reader(values);
        values.set((int)((AppleBinaryPropertyList.Uid)body(root,reader).get("sid")).value(),request.toString().toUpperCase(Locale.ROOT));return AppleBinaryPropertyList.encode(root);
    }
    private static UUID requestId(byte[] bytes){var root=archive(bytes);var reader=new WatchAccountQuery.Reader(objects(root));return WatchAccountQuery.uuid(reader.value(reader.dictionary(((Map<?,?>)root.get("$top")).get("root")).get("idn")));}
    private static Map<String,Object> body(Map<String,Object> root,WatchAccountQuery.Reader reader){return reader.dictionary(reader.dictionary(((Map<?,?>)root.get("$top")).get("root")).get("pld"));}
    @SuppressWarnings("unchecked") private static Map<String,Object> archive(byte[] bytes){var copy=new LinkedHashMap<String,Object>((Map<String,Object>)AppleBinaryPropertyList.decode(bytes));copy.put("$objects",new ArrayList<>((List<?>)copy.get("$objects")));return copy;}
    @SuppressWarnings("unchecked") private static List<Object> objects(Map<String,Object> root){return (List<Object>)root.get("$objects");}
}
