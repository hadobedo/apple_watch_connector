package dev.applewatchandroid.bridge;

import java.io.IOException;
import java.util.*;

/** One explicit enable, using a fresh native account snapshot and a separate confirming read. */
final class NativeKeychainSync {
    static final String COMMAND="ENABLE_APPLE_KEYCHAIN_SYNC";
    private static final String KEYCHAIN="com.apple.Dataclass.KeychainSync";
    private static final String MESSAGE="00000000-0000-0000-0000-000000000001",ACCOUNT="00000000-0000-0000-0000-000000000002";
    private static final String USER="watch-bridge-fixture@example.invalid";
    private enum Phase { READ, WRITE, VERIFY }
    record Result(UUID request,boolean terminal,boolean success,String stage,byte[] outbound) {
        @Override public String toString(){return "KeychainSync[stage="+stage+", success="+success+"]";}
    }
    private record Snapshot(UUID identifier,String username,Set<String> enabled,Set<String> provisioned) {
        @Override public String toString(){return "KeychainAccountSnapshot[redacted]";}
    }
    private UUID request,pending;
    private long deadline;
    private Phase phase;
    private Snapshot before;

    byte[] begin(UUID request,long expires,long now) {
        if(request==null || expires<=now || expires-now>60_000 || pending!=null && now<deadline)
            throw new IllegalStateException("Watch Keychain sync unavailable");
        reset();this.request=request;deadline=expires;pending=UUID.randomUUID();phase=Phase.READ;
        return NativeAccountSyncCodec.request(pending);
    }
    Result receive(byte[] bytes,long now) {
        if(pending==null)return null;
        if(now>=deadline){reset();return null;}
        var reply=NativeAccountInstallCodec.response(bytes);
        if(!pending.equals(reply.request()))return null;
        if(!reply.success())return finish(false,"native-refused");
        if(phase==Phase.WRITE) {
            pending=UUID.randomUUID();phase=Phase.VERIFY;
            return new Result(request,false,false,"confirming",NativeAccountSyncCodec.request(pending));
        }
        Snapshot current;
        try {current=snapshot(bytes);}catch(IllegalArgumentException unavailable){return finish(false,"state-unavailable");}
        if(phase==Phase.VERIFY) {
            var expected=new HashSet<>(before.enabled());expected.add(KEYCHAIN);
            boolean confirmed=before.identifier().equals(current.identifier()) && expected.equals(current.enabled())
                    && before.provisioned().equals(current.provisioned());
            return finish(confirmed,confirmed?"confirmed":"state-mismatch");
        }
        if(current.enabled().contains(KEYCHAIN))return finish(true,"already-enabled");
        if(!current.provisioned().contains(KEYCHAIN))return finish(false,"not-provisioned");
        byte[] update=enable(current,request);before=current;pending=request;phase=Phase.WRITE;
        return new Result(request,false,false,"enable-queued",update);
    }
    private Result finish(boolean success,String stage) {
        UUID completed=request;reset();return new Result(completed,true,success,stage,null);
    }
    void reset(){request=pending=null;deadline=0;phase=null;before=null;}

    private static Snapshot snapshot(byte[] bytes) {
        var status=NativeAccountSyncCodec.response(bytes);
        if(!status.success() || status.appleAccounts()!=1 || status.authenticatedAppleAccounts()!=1
                || status.keychainSyncEnabled()==null || status.keychainSyncProvisioned()==null)throw invalid();
        var root=decode(bytes);
        try {
            var reader=new NativeAccountSyncCodec.Reader(objects(root));
            var body=reader.dictionary(reader.dictionary(((Map<?,?>)root.get("$top")).get("root")).get("pld"));
            for(Object ref:reader.array(body.get("res"))) {
                var account=reader.object(ref,"ACAccount");
                if(!"com.apple.account.AppleAccount".equals(reader.value(reader.object(account.get("accountType"),"ACAccountType").get("identifier"))))continue;
                UUID id=NativeAccountSyncCodec.uuid(reader.value(account.get("identifier")));
                Object name=reader.value(account.get("username"));
                if(!(name instanceof String username) || username.isBlank() || username.length()>320 || username.chars().anyMatch(c->c<32))throw invalid();
                return new Snapshot(id,username,dataclasses(reader,account.get("trackedEnabledDataclasses")),dataclasses(reader,account.get("trackedProvisionedDataclasses")));
            }
            throw invalid();
        } finally {IdsMessageProtectionIdentity.wipeValues(root);}
    }
    private static Set<String> dataclasses(NativeAccountSyncCodec.Reader reader,Object reference) {
        var set=reader.object(reader.object(reference,"ACTrackedSet","ACMutableTrackedSet").get("_underlyingSet"),"NSSet","NSMutableSet");
        if(!(set.get("NS.objects") instanceof List<?> values) || values.size()>64)throw invalid();
        var names=new LinkedHashSet<String>();
        for(Object ref:values) {
            Object value=reader.value(ref);
            if(!(value instanceof String name) || !dataclass(name) || !names.add(name))throw invalid();
        }
        return Collections.unmodifiableSet(names);
    }
    private static boolean dataclass(String name){return name.startsWith("com.apple.Dataclass.") && name.length()<=128 && name.chars().allMatch(c->c>=33 && c<=126);}
    private static byte[] enable(Snapshot snapshot,UUID request) {
        var root=decode(Template.BYTES);var values=objects(root);
        replace(values,MESSAGE,request.toString().toUpperCase(Locale.ROOT));
        replace(values,ACCOUNT,snapshot.identifier().toString().toUpperCase(Locale.ROOT));replace(values,USER,snapshot.username());
        int underlying=underlying(root);var set=new LinkedHashMap<Object,Object>((Map<?,?>)values.get(underlying));
        var refs=new ArrayList<Object>();
        for(String name:snapshot.enabled()){refs.add(new AppleBinaryPropertyList.Uid(values.size()));values.add(name);}
        refs.add(new AppleBinaryPropertyList.Uid(values.indexOf(KEYCHAIN)));set.put("NS.objects",refs);values.set(underlying,set);
        return AppleBinaryPropertyList.encode(root);
    }
    /** Fixed native enable-only shape; used solely to choose the native account-update lane. */
    static boolean isEnable(byte[] bytes) {
        Map<String,Object> root=null;
        try {
            root=decode(bytes);var values=objects(root);var original=decode(Template.BYTES);var expected=objects(original);
            if(values.size()<expected.size() || values.size()>expected.size()+64)return false;
            int underlying=underlying(root);var set=new LinkedHashMap<Object,Object>((Map<?,?>)values.get(underlying));
            var refs=new ArrayList<Object>();var names=new HashSet<String>();
            for(int i=expected.size();i<values.size();i++) {
                if(!(values.get(i) instanceof String name) || !dataclass(name) || KEYCHAIN.equals(name) || !names.add(name))return false;
                refs.add(new AppleBinaryPropertyList.Uid(i));
            }
            refs.add(new AppleBinaryPropertyList.Uid(expected.indexOf(KEYCHAIN)));
            if(!refs.equals(set.get("NS.objects")))return false;
            values.subList(expected.size(),values.size()).clear();values.set(underlying,expected.get(underlying));
            for(String placeholder:List.of(MESSAGE,ACCOUNT,USER)) {
                int index=expected.indexOf(placeholder);Object value=values.get(index);
                if(!(value instanceof String text))return false;
                if(!USER.equals(placeholder))NativeAccountSyncCodec.uuid(text);
                else if(text.isBlank() || text.length()>320 || text.chars().anyMatch(c->c<32))return false;
                values.set(index,placeholder);
            }
            return root.equals(original);
        } catch(RuntimeException unsupported){return false;}
        finally {IdsMessageProtectionIdentity.wipeValues(root);}
    }
    private static int underlying(Map<String,Object> root) {
        var reader=new NativeAccountSyncCodec.Reader(objects(root));
        var body=reader.dictionary(reader.dictionary(((Map<?,?>)root.get("$top")).get("root")).get("pld"));
        var account=reader.object(body.get("acc"),"ACAccount");
        var tracked=reader.object(account.get("trackedEnabledDataclasses"),"ACTrackedSet","ACMutableTrackedSet");
        return (int)((AppleBinaryPropertyList.Uid)tracked.get("_underlyingSet")).value();
    }
    private static final class Template {
        static final byte[] BYTES=load();
        private static byte[] load(){try(var in=NativeKeychainSync.class.getResourceAsStream("/accounts/keychain-enable-ios17-native.bplist")){if(in==null)throw new IOException();return in.readAllBytes();}catch(IOException error){throw new IllegalStateException("Native Keychain template unavailable");}}
    }
    @SuppressWarnings("unchecked") private static Map<String,Object> decode(byte[] bytes) {
        if(bytes==null || bytes.length>256*1024 || !(AppleBinaryPropertyList.decode(bytes) instanceof Map<?,?> map)
                || !(map.get("$objects") instanceof List<?> list) || list.size()>4096)throw invalid();
        var copy=new LinkedHashMap<String,Object>((Map<String,Object>)map);copy.put("$objects",new ArrayList<>(list));return copy;
    }
    @SuppressWarnings("unchecked") private static List<Object> objects(Map<String,Object> root){return (List<Object>)root.get("$objects");}
    private static void replace(List<Object> values,String old,String value){int index=values.indexOf(old);if(index<0)throw invalid();values.set(index,value);}
    private static IllegalArgumentException invalid(){return new IllegalArgumentException("Native Watch Keychain state unavailable");}
}
