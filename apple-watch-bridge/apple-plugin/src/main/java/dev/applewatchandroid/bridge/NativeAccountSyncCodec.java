package dev.applewatchandroid.bridge;

import java.util.*;

/** AccountsDaemon accountssync reads. No account, credential or key is returned to callers. */
final class NativeAccountSyncCodec {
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

    static Status response(byte[] bytes) {
        if(bytes==null || bytes.length>256*1024)throw invalid();
        Object decoded=AppleBinaryPropertyList.decode(bytes);
        try {
            if(!(decoded instanceof Map<?,?> root) || !Long.valueOf(100000).equals(root.get("$version"))
                    || !"NSKeyedArchiver".equals(root.get("$archiver"))
                    || !(root.get("$objects") instanceof List<?> objects) || objects.isEmpty() || objects.size()>4096
                    || !"$null".equals(objects.get(0)) || !(root.get("$top") instanceof Map<?,?> top))throw invalid();
            var reader=new WatchAccountQuery.Reader(objects);
            var message=reader.dictionary(top.get("root"));
            if(!Boolean.TRUE.equals(reader.value(message.get("irp")))
                    || !Boolean.FALSE.equals(reader.value(message.get("nrp"))))throw invalid();
            WatchAccountQuery.uuid(reader.value(message.get("idn")));
            var payload=reader.dictionary(message.get("pld"));
            UUID request=WatchAccountQuery.uuid(reader.value(payload.get("sid")));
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
                            UUID identifier=WatchAccountQuery.uuid(reader.value(account.get("identifier")));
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
            var reader = new WatchAccountQuery.Reader(objects);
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
    private static Boolean keychainDataclass(WatchAccountQuery.Reader reader,Object reference) {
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

    private static IllegalArgumentException invalid() { return new IllegalArgumentException("Invalid native account status"); }
}
