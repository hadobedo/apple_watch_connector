package dev.applewatchandroid.bridge;

import java.util.*;

/** AccountsDaemon accountssync reads. No account, credential or key is returned to callers. */
final class NativeAccountSyncCodec {
    static final String TOPIC="com.apple.private.alloy.accountssync";
    static final String COMMAND="REQUEST_APPLE_ACCOUNT_STATUS";
    private static final String APPLE_ACCOUNT="com.apple.account.AppleAccount";
    record Status(UUID request,boolean success,int accounts,int appleAccounts,int authenticatedAppleAccounts,int idmsAccounts,List<NativeIdmsIdentity.Scope> identityScopes,UUID identityIdentifier,Boolean keychainSyncEnabled,Boolean keychainSyncProvisioned) {
        Status(UUID request,boolean success,int accounts,int appleAccounts,int authenticatedAppleAccounts,int idmsAccounts,List<NativeIdmsIdentity.Scope> identityScopes,UUID identityIdentifier) {
            this(request,success,accounts,appleAccounts,authenticatedAppleAccounts,idmsAccounts,identityScopes,identityIdentifier,null,null);
        }
        Status(UUID request,boolean success,int accounts,int appleAccounts,int authenticatedAppleAccounts,int idmsAccounts,List<NativeIdmsIdentity.Scope> identityScopes) {
            this(request,success,accounts,appleAccounts,authenticatedAppleAccounts,idmsAccounts,identityScopes,null);
        }
        Status(UUID request,boolean success,int accounts,int appleAccounts,int authenticatedAppleAccounts) {
            this(request,success,accounts,appleAccounts,authenticatedAppleAccounts,0,List.of());
        }
        Status(UUID request,boolean success,int accounts,int appleAccounts,int authenticatedAppleAccounts,int idmsAccounts) {
            this(request,success,accounts,appleAccounts,authenticatedAppleAccounts,idmsAccounts,List.of());
        }
        @Override public String toString(){return "NativeAccountStatus[success="+success+", accounts="+accounts+", appleAccounts="+appleAccounts+", idmsAccounts="+idmsAccounts+"]";}
    }

    static byte[] request(UUID id) {
        Objects.requireNonNull(id);
        var archive=new Writer();
        Object root=archive.add(Map.of("idn",id.toString().toUpperCase(Locale.ROOT),"irp",false,"nrp",true,
                "pld",Map.of("cmd","fetch-accounts","opt",Map.of(
                        "ACAskForReply",true,"ACRemoteDeviceOptionAccountQueryIgnoreCache",true,
                        "ACRemoteDeviceOptionPreloadedPropertiesArray",List.of("enabledDataclasses","provisionedDataclasses")))));
        return AppleBinaryPropertyList.encode(Map.of("$version",100000L,"$archiver","NSKeyedArchiver",
                "$top",Map.of("root",root),"$objects",archive.objects));
    }

    static Status response(byte[] bytes) {
        if(bytes==null || bytes.length>256*1024)throw invalid();
        Object decoded=AppleBinaryPropertyList.decode(bytes);
        try {
            if(!(decoded instanceof Map<?,?> root) || !Long.valueOf(100000).equals(root.get("$version"))
                    || !"NSKeyedArchiver".equals(root.get("$archiver"))
                    || !(root.get("$objects") instanceof List<?> objects) || objects.isEmpty() || objects.size()>4096
                    || !"$null".equals(objects.get(0)) || !(root.get("$top") instanceof Map<?,?> top))throw invalid();
            var reader=new Reader(objects);
            var message=reader.dictionary(top.get("root"));
            if(!Boolean.TRUE.equals(reader.value(message.get("irp")))
                    || !Boolean.FALSE.equals(reader.value(message.get("nrp"))))throw invalid();
            uuid(reader.value(message.get("idn")));
            var payload=reader.dictionary(message.get("pld"));
            UUID request=uuid(reader.value(payload.get("sid")));
            Object success=reader.value(payload.get("suc"));if(!(success instanceof Boolean))throw invalid();
            if(!Boolean.TRUE.equals(success))return new Status(request,false,0,0,0);
            List<?> accounts=reader.array(payload.get("res"));if(accounts.size()>64)throw invalid();
            int apple=0,authenticated=0,idms=0;
            Boolean keychainEnabled=null,keychainProvisioned=null;
            UUID identityIdentifier=null;
            var scopes=new ArrayList<NativeIdmsIdentity.Scope>();
            for(Object reference:accounts) {
                Map<?,?> account=reader.object(reference,"ACAccount");
                Map<?,?> type=reader.object(account.get("accountType"),"ACAccountType");
                if("com.apple.account.idms".equals(reader.value(type.get("identifier")))) {
                    idms++;
                    try {
                        Object name=reader.value(account.get("username"));
                        Object alt=reader.value(reader.dictionary(account.get("accountProperties")).get("altDSID"));
                        if(Boolean.TRUE.equals(reader.value(account.get("authenticated"))) && name instanceof String username
                                && alt instanceof String altDsid) {
                            UUID identifier=uuid(reader.value(account.get("identifier")));
                            scopes.add(NativeIdmsIdentity.scope(username,altDsid));identityIdentifier=identifier;
                        }
                    }catch(IllegalArgumentException incomplete){ }
                }
                if(APPLE_ACCOUNT.equals(reader.value(type.get("identifier")))) {
                    apple++;
                    if(Boolean.TRUE.equals(reader.value(account.get("authenticated"))))authenticated++;
                    keychainEnabled=keychainDataclass(reader,account.get("trackedEnabledDataclasses"));
                    keychainProvisioned=keychainDataclass(reader,account.get("trackedProvisionedDataclasses"));
                }
            }
            return new Status(request,true,accounts.size(),apple,authenticated,idms,List.copyOf(scopes),idms==1 && scopes.size()==1?identityIdentifier:null,
                    apple==1?keychainEnabled:null,apple==1?keychainProvisioned:null);
        } finally { IdsMessageProtectionIdentity.wipeValues(decoded); }
    }

    static boolean hasAuthenticatedAccount(byte[] bytes, String username) {
        Object decoded = AppleBinaryPropertyList.decodeBounded(bytes, 256 * 1024);
        try {
            if (!(decoded instanceof Map<?, ?> root) || !(root.get("$top") instanceof Map<?, ?> top)
                    || !(root.get("$objects") instanceof List<?> objects)) return false;
            var reader = new Reader(objects);
            var message = reader.dictionary(top.get("root"));
            var payload = reader.dictionary(message.get("pld"));
            for (Object reference : reader.array(payload.get("res"))) {
                var account = reader.object(reference, "ACAccount");
                var type = reader.object(account.get("accountType"), "ACAccountType");
                if (APPLE_ACCOUNT.equals(reader.value(type.get("identifier")))
                        && Boolean.TRUE.equals(reader.value(account.get("authenticated")))
                        && reader.value(account.get("username")) instanceof String existing
                        && existing.equalsIgnoreCase(username)) return true;
            }
            return false;
        } finally { IdsMessageProtectionIdentity.wipeValues(decoded); }
    }

    /** Nil/unrecognized state is unknown, never proof that Keychain or Find Items is disabled. */
    private static Boolean keychainDataclass(Reader reader,Object reference) {
        try {
            if(reference==null || reader.value(reference)==null)return null;
            var tracked=reader.object(reference,"ACTrackedSet","ACMutableTrackedSet");
            var set=reader.object(tracked.get("_underlyingSet"),"NSSet","NSMutableSet");
            if(!(set.get("NS.objects") instanceof List<?> values) || values.size()>64)return null;
            boolean present=false;
            for(Object value:values) {
                if(!(reader.value(value) instanceof String text))return null;
                if("com.apple.Dataclass.KeychainSync".equals(text))present=true;
            }
            return present;
        } catch(IllegalArgumentException incomplete) { return null; }
    }

    static UUID uuid(Object value) {
        if(!(value instanceof String s) || s.length()!=36)throw invalid();
        UUID id=UUID.fromString(s);if(!id.toString().equalsIgnoreCase(s))throw invalid();return id;
    }
    private static final class Writer {
        final List<Object> objects=new ArrayList<>(List.of("$null"));
        final int dictionaryClass;
        Writer() {
            dictionaryClass=objects.size();objects.add(Map.of("$classname","NSDictionary",
                    "$classes",List.of("NSDictionary","NSObject")));
        }
        AppleBinaryPropertyList.Uid add(Object value) {
            int index=objects.size();objects.add(value);
            if(value instanceof Map<?,?> map) {
                var keys=new ArrayList<Object>();var values=new ArrayList<Object>();
                for(var entry:map.entrySet()) { keys.add(add(entry.getKey()));values.add(add(entry.getValue())); }
                objects.set(index,Map.of("$class",new AppleBinaryPropertyList.Uid(dictionaryClass),
                        "NS.keys",keys,"NS.objects",values));
            } else if(value instanceof List<?> list) {
                var values=new ArrayList<Object>();for(Object item:list)values.add(add(item));
                int type=objects.size();objects.add(Map.of("$classname","NSArray","$classes",List.of("NSArray","NSObject")));
                objects.set(index,Map.of("$class",new AppleBinaryPropertyList.Uid(type),"NS.objects",values));
            }
            return new AppleBinaryPropertyList.Uid(index);
        }
    }
    static final class Reader {
        final List<?> objects;
        Reader(List<?> objects) { this.objects=objects; }
        Object value(Object reference) {
            if(!(reference instanceof AppleBinaryPropertyList.Uid uid) || uid.value()>=objects.size())throw invalid();
            return uid.value()==0?null:objects.get(uid.value());
        }
        Map<?,?> object(Object reference,String... classes) {
            if(!(value(reference) instanceof Map<?,?> map)
                    || !(value(map.get("$class")) instanceof Map<?,?> descriptor)
                    || !Arrays.asList(classes).contains(descriptor.get("$classname")))throw invalid();
            return map;
        }
        Map<String,Object> dictionary(Object reference) {
            var map=object(reference,"NSDictionary","NSMutableDictionary");
            if(!(map.get("NS.keys") instanceof List<?> keys) || !(map.get("NS.objects") instanceof List<?> values)
                    || keys.size()!=values.size() || keys.size()>64)throw invalid();
            var result=new HashMap<String,Object>();
            for(int i=0;i<keys.size();i++) {
                if(!(value(keys.get(i)) instanceof String key) || result.putIfAbsent(key,values.get(i))!=null)throw invalid();
            }
            return result;
        }
        List<?> array(Object reference) {
            var map=object(reference,"NSArray","NSMutableArray");
            if(!(map.get("NS.objects") instanceof List<?> values))throw invalid();return values;
        }
    }
    private static IllegalArgumentException invalid() { return new IllegalArgumentException("Invalid native account status"); }
}
