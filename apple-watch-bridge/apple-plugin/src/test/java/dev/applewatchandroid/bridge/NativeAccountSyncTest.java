package dev.applewatchandroid.bridge;

import org.junit.Test;
import java.util.*;
import static org.junit.Assert.*;

public class NativeAccountSyncTest {
    private static final UUID ID=UUID.fromString("00000000-0000-0000-0000-000000000001");
    private byte[] fixture(String name) throws Exception {
        try(var in=getClass().getResourceAsStream("/accounts/"+name+"-ios17-native.bplist")) { return in.readAllBytes(); }
    }
    @Test public void nativeEmptyReplyConfirmsNoAccounts() throws Exception {
        assertEquals(new NativeAccountSyncCodec.Status(ID,true,0,0,0),NativeAccountSyncCodec.response(fixture("empty-reply")));
    }
    @Test public void presenceRequiresAuthenticatedAppleAccountInACorrelatedNativeReply() throws Exception {
        var empty = WatchAccountQuery.inspect(fixture("empty-reply"));
        assertTrue(empty.reply());
        assertEquals(ID, empty.id());
        assertEquals(WatchAccountQuery.State.SIGNED_OUT, empty.state());
        assertEquals(WatchAccountQuery.State.UNKNOWN, WatchAccountQuery.inspect(fixture("mixed-reply")).state());
        assertEquals(WatchAccountQuery.State.UNKNOWN, WatchAccountQuery.inspect(fixture("install-failure")).state());
        var request = WatchAccountQuery.inspect(WatchAccountQuery.request(ID));
        assertTrue(request.fetch());
        assertFalse(request.reply());
        assertEquals(ID, request.id());
        assertThrows(IllegalArgumentException.class, () -> WatchAccountQuery.inspect(new byte[8]));
    }

    @Test public void nativeMixedAccountsDoNotMistakeAppStoreForICloud() throws Exception {
        assertEquals(new NativeAccountSyncCodec.Status(ID,true,2,1,0),NativeAccountSyncCodec.response(fixture("mixed-reply")));
    }
    @Test public void countsIdentityAccountSeparatelyWithoutReturningAccountDetails() throws Exception {
        var root=(Map<?,?>)AppleBinaryPropertyList.decode(fixture("mixed-reply"));
        var copy=new LinkedHashMap<Object,Object>(root);var objects=new ArrayList<Object>((List<?>)root.get("$objects"));copy.put("$objects",objects);
        int index=objects.indexOf("com.apple.account.iTunesStore");assertTrue(index>=0);objects.set(index,"com.apple.account.idms");
        assertEquals(new NativeAccountSyncCodec.Status(ID,true,2,1,0,1),NativeAccountSyncCodec.response(AppleBinaryPropertyList.encode(copy)));
    }
    @Test public void readsNativeKeychainEnablementAndProvisioningWithoutReturningDataclassNames() throws Exception {
        var status=NativeAccountSyncCodec.response(keychainReply("enabled",null,false));
        assertEquals(Boolean.TRUE,status.keychainSyncEnabled());
        assertEquals(Boolean.TRUE,status.keychainSyncProvisioned());
        assertFalse(status.toString().contains("Dataclass"));
        assertFalse(status.toString().contains("fixture@example"));
        status=NativeAccountSyncCodec.response(keychainReply("disabled",null,false));
        assertEquals(Boolean.FALSE,status.keychainSyncEnabled());
        assertEquals(Boolean.FALSE,status.keychainSyncProvisioned());
    }
    @Test public void missingOrUnrecognizedKeychainSetsRemainUnknown() throws Exception {
        var status=NativeAccountSyncCodec.response(keychainReply("unknown",null,false));
        assertNull(status.keychainSyncEnabled());assertNull(status.keychainSyncProvisioned());
        status=NativeAccountSyncCodec.response(keychainReply("enabled","unexpected-set-class",false));
        assertNull(status.keychainSyncEnabled());assertNull(status.keychainSyncProvisioned());
    }
    @Test public void multiplePrimaryAccountCandidatesDoNotReportOneAccountsKeychainState() throws Exception {
        var status=NativeAccountSyncCodec.response(keychainReply("enabled",null,true));
        assertEquals(2,status.appleAccounts());
        assertNull(status.keychainSyncEnabled());assertNull(status.keychainSyncProvisioned());
    }
    byte[] keychainReply(String mode,String trackedClass,boolean duplicate) throws Exception {
        var reply=new LinkedHashMap<Object,Object>((Map<?,?>)AppleBinaryPropertyList.decode(fixture("mixed-reply")));
        var objects=new ArrayList<Object>((List<?>)reply.get("$objects"));reply.put("$objects",objects);
        var reader=new WatchAccountQuery.Reader(objects);
        var message=reader.dictionary(((Map<?,?>)reply.get("$top")).get("root"));
        var payload=reader.dictionary(message.get("pld"));
        var accounts=new LinkedHashMap<Object,Object>(reader.object(payload.get("res"),"NSArray","NSMutableArray"));
        var refs=new ArrayList<Object>((List<?>)accounts.get("NS.objects"));
        var fixtures=(Map<?,?>)AppleBinaryPropertyList.decode(fixture("keychain-services"));
        var archive=(Map<?,?>)AppleBinaryPropertyList.decode((byte[])fixtures.get(mode));
        var added=(List<?>)archive.get("$objects");int offset=objects.size()-1;
        for(int i=1;i<added.size();i++) {
            Object value=shift(added.get(i),offset);
            if(trackedClass!=null && value instanceof Map<?,?> map && "ACMutableTrackedSet".equals(map.get("$classname"))) {
                var changed=new LinkedHashMap<Object,Object>(map);changed.put("$classname",trackedClass);value=changed;
            }
            objects.add(value);
        }
        Object account=shift(((Map<?,?>)archive.get("$top")).get("root"),offset);
        for(int i=0;i<refs.size();i++) {
            var original=reader.object(refs.get(i),"ACAccount");
            var type=reader.object(original.get("accountType"),"ACAccountType");
            if("com.apple.account.AppleAccount".equals(reader.value(type.get("identifier"))))refs.set(i,account);
        }
        if(duplicate)refs.add(account);
        accounts.put("NS.objects",refs);
        objects.set((int)((AppleBinaryPropertyList.Uid)payload.get("res")).value(),accounts);
        return AppleBinaryPropertyList.encode(reply);
    }
    private static Object shift(Object value,int offset) {
        if(value instanceof AppleBinaryPropertyList.Uid id)return new AppleBinaryPropertyList.Uid(id.value()==0?0:id.value()+offset);
        if(value instanceof List<?> list)return list.stream().map(v->shift(v,offset)).toList();
        if(value instanceof Map<?,?> map) {
            var copy=new LinkedHashMap<Object,Object>();map.forEach((key,v)->copy.put(key,shift(v,offset)));return copy;
        }
        return value;
    }
    @Test public void requestIsNativeReadOnlyFetchWithNoAccountOrCredentials() throws Exception {
        Object expected=AppleBinaryPropertyList.decode(fixture("fetch-services-request"));
        Object actual=AppleBinaryPropertyList.decode(WatchAccountQuery.request(ID));
        assertEquals(resolve(expected),resolve(actual));
        assertFalse(NativeAccountSyncCodec.COMMAND.contains(":"));
    }
    private static Object resolve(Object archive) {
        var root=(Map<?,?>)archive;var objects=(List<?>)root.get("$objects");
        return resolve(((Map<?,?>)root.get("$top")).get("root"),objects);
    }
    private static Object resolve(Object ref,List<?> objects) {
        Object value=objects.get(((AppleBinaryPropertyList.Uid)ref).value());
        if(value instanceof Map<?,?> map) {
            if(!map.containsKey("NS.keys"))return ((List<?>)map.get("NS.objects")).stream().map(v->resolve(v,objects)).toList();
            var keys=(List<?>)map.get("NS.keys");var values=(List<?>)map.get("NS.objects");var result=new HashMap<>();
            for(int i=0;i<keys.size();i++)result.put(resolve(keys.get(i),objects),resolve(values.get(i),objects));return result;
        }
        return value;
    }
    @Test public void requestCannotMasqueradeAsAnAccountStatusReply() {
        assertThrows(IllegalArgumentException.class,()->NativeAccountSyncCodec.response(WatchAccountQuery.request(ID)));
        assertThrows(IllegalArgumentException.class,()->NativeAccountSyncCodec.response(new byte[256*1024+1]));
    }
    @Test public void replyMustMatchPendingReadAndCannotReplayAcrossEpoch() throws Exception {
        var s=new NativeAccountSyncSession();s.begin(UUID.randomUUID(),1000,1);
        assertNull(s.receive(fixture("empty-reply"),2));s.reset();s.begin(ID,1000,1);
        assertNotNull(s.receive(fixture("empty-reply"),2));assertNull(s.receive(fixture("empty-reply"),3));
        s.begin(ID,1000,1);s.reset();assertNull(s.receive(fixture("empty-reply"),2));
    }
    @Test public void deadlineAndCapacityAreEnforced() throws Exception {
        var s=new NativeAccountSyncSession();s.begin(ID,1000,1);
        assertThrows(IllegalArgumentException.class,()->s.begin(UUID.randomUUID(),1000,2));
        assertNull(s.receive(fixture("empty-reply"),1000));
        assertThrows(IllegalArgumentException.class,()->s.begin(ID,60_002,1));
        assertThrows(IllegalArgumentException.class,()->s.begin(ID,1,1));
    }
    @Test public void operationalPolicyAdmitsOnlyExactAccountRead() {
        assertFalse(OperationalCommandPolicy.isAllowed(NativeAccountSyncCodec.COMMAND));
        assertFalse(OperationalCommandPolicy.isAllowed(NativeAccountSyncCodec.COMMAND+":add-account"));
        assertFalse(OperationalCommandPolicy.isAllowed("ADD_APPLE_ACCOUNT:credentials"));
    }
}
