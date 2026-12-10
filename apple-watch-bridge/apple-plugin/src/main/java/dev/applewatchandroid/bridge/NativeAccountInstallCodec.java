package dev.applewatchandroid.bridge;

import java.io.*;
import java.util.*;

/** Native "new" requests: verified source IDMS copy, or primary account requiring Watch verification. */
final class NativeAccountInstallCodec {
    static final String PREFIX="WATCH_ACCOUNT_SIGN_IN:";
    static final String SETUP="WATCH_ACCOUNT_SETUP:";
    static final String IDENTITY="WATCH_ACCOUNT_IDENTITY:";
    record ErrorInfo(String domain,Long code) { }
    record Reply(UUID request,boolean success,Long errorCode,List<ErrorInfo> errors) {
        Reply(UUID request,boolean success,Long errorCode){this(request,success,errorCode,List.of());}
    }
    private static final String USER="watch-bridge-fixture@example.invalid",PASSWORD="synthetic-only-password";
    private static final String MESSAGE="00000000-0000-0000-0000-000000000001",ACCOUNT="00000000-0000-0000-0000-000000000002";
    private static final String CLIENT="watch-bridge-companion-profile",DEVICE="00000000-0000-0000-0000-000000000003";
    private static final String ALT="synthetic-account-alt-dsid",PLT="synthetic-watch-setup-plt";
    private static final String MASTER="synthetic-externalized-master";
    record Companion(String clientInfo,String device) {
        Companion(String clientInfo,UUID device){this(clientInfo,device==null?null:device.toString());}
        Companion {
            if(device==null || clientInfo==null || clientInfo.isBlank() || clientInfo.length()>4096
                    || clientInfo.chars().anyMatch(c->c<32 || c>126))throw invalid();
            NativeAccountSyncCodec.uuid(device);
        }
    }
    private static final class Template { static final byte[] BYTES=template(); }
    private static final class SetupTemplate { static final byte[] BYTES=template("/accounts/apple-account-setup-ios17-native.bplist"); }
    private static final class IdentityTemplate { static final byte[] BYTES=template("/accounts/idms-account-copy-ios17-native.bplist"); }

    static String identity(UUID request,String username,String altDsid,char[] master) {
        try {
            if(request==null || master==null || master.length==0 || master.length>60_000)throw invalid();
            NativeIdmsIdentity.scope(username,altDsid);String external=new String(master);
            NativeIdmsIdentity.validate(external,username.strip(),altDsid);
            var archive=decode(IdentityTemplate.BYTES);var values=objects(archive);
            replace(values,MESSAGE,request.toString().toUpperCase(Locale.ROOT));replace(values,ACCOUNT,UUID.randomUUID().toString().toUpperCase(Locale.ROOT));
            replace(values,USER,username.strip());replace(values,ALT,altDsid);replace(values,MASTER,external);
            byte[] bytes=AppleBinaryPropertyList.encode(archive);
            try{return IDENTITY+Base64.getEncoder().encodeToString(bytes);}finally{Arrays.fill(bytes,(byte)0);}
        }finally{if(master!=null)Arrays.fill(master,'\0');}
    }

    static String setup(UUID request,String username,String altDsid,char[] token,Companion companion) {
        try {
            if(request==null || companion==null || username==null || username.isBlank() || username.length()>320
                    || altDsid==null || altDsid.isBlank() || altDsid.length()>1024 || token==null || token.length==0 || token.length>32768)throw invalid();
            var archive=decode(SetupTemplate.BYTES);var values=objects(archive);
            replace(values,MESSAGE,request.toString().toUpperCase(Locale.ROOT));replace(values,ACCOUNT,UUID.randomUUID().toString().toUpperCase(Locale.ROOT));
            replace(values,USER,username.strip());replace(values,ALT,altDsid);replace(values,PLT,new String(token));
            replace(values,CLIENT,companion.clientInfo());replace(values,DEVICE,companion.device());
            byte[] bytes=AppleBinaryPropertyList.encode(archive);
            try{return SETUP+Base64.getEncoder().encodeToString(bytes);}finally{Arrays.fill(bytes,(byte)0);}
        }finally{if(token!=null)Arrays.fill(token,'\0');}
    }

    static String command(UUID request,String username,char[] password,Companion companion) {
        try {
            if(request==null || companion==null || username==null || username.isBlank() || username.length()>320
                    || password==null || password.length==0 || password.length>16384)throw invalid();
            Map<String,Object> archive=decode(Template.BYTES);List<Object> objects=objects(archive);
            replace(objects,MESSAGE,request.toString().toUpperCase(Locale.ROOT));
            replace(objects,ACCOUNT,UUID.randomUUID().toString().toUpperCase(Locale.ROOT));
            replace(objects,USER,username.strip());replace(objects,PASSWORD,new String(password));
            replace(objects,CLIENT,companion.clientInfo());replace(objects,DEVICE,companion.device());
            byte[] bytes=AppleBinaryPropertyList.encode(archive);
            try{return PREFIX+Base64.getEncoder().encodeToString(bytes);}
            finally{Arrays.fill(bytes,(byte)0);}
        } finally{if(password!=null)Arrays.fill(password,'\0');}
    }
    static boolean matches(String command){return command!=null && (command.startsWith(PREFIX) || command.startsWith(SETUP) || command.startsWith(IDENTITY));}
    static byte[] payload(String command,UUID expectedRequest) {
        if(!matches(command) || command.length()>90_000)throw invalid();
        boolean setup=command.startsWith(SETUP),identity=command.startsWith(IDENTITY);
        byte[] bytes=Base64.getDecoder().decode(command.substring((identity?IDENTITY:setup?SETUP:PREFIX).length()));
        try {
            Map<String,Object> archive=decode(bytes),reference=decode(identity?IdentityTemplate.BYTES:setup?SetupTemplate.BYTES:Template.BYTES);List<Object> values=objects(archive),original=objects(reference);
            if(values.size()!=original.size())throw invalid();
            if(identity) {
                if(!(values.get(original.indexOf(MASTER)) instanceof String master)
                        || !(values.get(original.indexOf(USER)) instanceof String username)
                        || !(values.get(original.indexOf(ALT)) instanceof String altDsid))throw invalid();
                NativeIdmsIdentity.validate(master,username,altDsid);
            }
            var slots=new ArrayList<>(List.of(MESSAGE,ACCOUNT,USER));
            if(!identity)slots.addAll(List.of(CLIENT,DEVICE));slots.addAll(identity?List.of(ALT,MASTER):setup?List.of(ALT,PLT):List.of(PASSWORD));
            for(String slot:slots) {
                int index=original.indexOf(slot);if(index<0 || !(values.get(index) instanceof String value))throw invalid();
                if(slot.equals(MESSAGE) || slot.equals(ACCOUNT) || slot.equals(DEVICE)) {
                    UUID id=NativeAccountSyncCodec.uuid(value);
                    if(slot.equals(MESSAGE) && expectedRequest!=null && !expectedRequest.equals(id))throw invalid();
                } else if(slot.equals(CLIENT))new Companion(value,UUID.fromString(DEVICE));
                else if(value.isBlank() || value.length()>(slot.equals(USER)?320:slot.equals(ALT)?1024:slot.equals(MASTER)?60_000:slot.equals(PLT)?32768:16384))throw invalid();
                values.set(index,slot);
            }
            // Every other native flag, account type, command, option and class must match the fixture.
            if(!archive.equals(reference))throw invalid();
            return bytes;
        } catch(RuntimeException error){Arrays.fill(bytes,(byte)0);throw error;}
    }
    static NativeIdmsIdentity.Scope identityScope(byte[] payload) {
        var root=decode(payload);
        try {
            var reader=new NativeAccountSyncCodec.Reader(objects(root));
            var message=reader.dictionary(((Map<?,?>)root.get("$top")).get("root"));
            var account=reader.object(reader.dictionary(message.get("pld")).get("acc"),"ACAccount");
            return NativeIdmsIdentity.scope((String)reader.value(account.get("username")),
                    (String)reader.value(reader.dictionary(account.get("accountProperties")).get("altDSID")));
        }finally{IdsMessageProtectionIdentity.wipeValues(root);}
    }
    /** Root-only preparation after an exact, fresh matching-identity read. Caller cannot supply an update command. */
    static byte[] identityRefresh(byte[] payload,UUID identifier,UUID request) {
        if(identifier==null || request==null)throw invalid();
        byte[] verified=payload(IDENTITY+Base64.getEncoder().encodeToString(payload),request);
        Map<String,Object> archive=null;
        try {
            archive=decode(verified);var values=objects(archive);var original=objects(decode(IdentityTemplate.BYTES));
            values.set(original.indexOf(ACCOUNT),identifier.toString().toUpperCase(Locale.ROOT));
            values.set(original.indexOf("new"),"changed");
            var reader=new NativeAccountSyncCodec.Reader(values);
            var message=reader.dictionary(((Map<?,?>)archive.get("$top")).get("root"));
            var account=reader.object(reader.dictionary(message.get("pld")).get("acc"),"ACAccount");
            for(String key:List.of("dirtyProperties","dirtyAccountProperties","dirtyDataclassProperties")) {
                int index=(int)((AppleBinaryPropertyList.Uid)account.get(key)).value();
                if(index==0)continue;
                var set=new LinkedHashMap<Object,Object>((Map<?,?>)values.get(index));
                set.put("NS.objects",key.equals("dirtyProperties")?List.of(new AppleBinaryPropertyList.Uid(values.indexOf("credential"))):List.of());
                values.set(index,set);
            }
            return AppleBinaryPropertyList.encode(archive);
        } finally {Arrays.fill(verified,(byte)0);IdsMessageProtectionIdentity.wipeValues(archive);}
    }
    /** Only the fixed credential-only source update can select native priority 100. */
    static boolean isIdentityRefresh(byte[] payload) {
        var archive=decode(payload);
        try {
            var values=objects(archive);var reader=new NativeAccountSyncCodec.Reader(values);
            var message=reader.dictionary(((Map<?,?>)archive.get("$top")).get("root"));
            var body=reader.dictionary(message.get("pld"));
            if(!body.containsKey("cmd") || !"changed".equals(reader.value(body.get("cmd"))))return false;
            var original=objects(decode(IdentityTemplate.BYTES));
            if(values.size()!=original.size())throw invalid();
            var account=reader.object(body.get("acc"),"ACAccount");
            for(String key:List.of("dirtyProperties","dirtyAccountProperties","dirtyDataclassProperties")) {
                int index=(int)((AppleBinaryPropertyList.Uid)account.get(key)).value();
                if(index==0)continue;
                var set=(Map<?,?>)values.get(index);
                Object expected=key.equals("dirtyProperties")?List.of(new AppleBinaryPropertyList.Uid(values.indexOf("credential"))):List.of();
                if(!expected.equals(set.get("NS.objects")))throw invalid();
                var normalized=new LinkedHashMap<Object,Object>(set);
                normalized.put("NS.objects",((Map<?,?>)original.get(index)).get("NS.objects"));
                if(!normalized.equals(original.get(index)))throw invalid();
                values.set(index,original.get(index));
            }
            values.set(original.indexOf("new"),"new");
            byte[] source=AppleBinaryPropertyList.encode(archive),verified=null;
            try {verified=payload(IDENTITY+Base64.getEncoder().encodeToString(source),null);return true;}
            finally {Arrays.fill(source,(byte)0);if(verified!=null)Arrays.fill(verified,(byte)0);}
        }finally {IdsMessageProtectionIdentity.wipeValues(archive);}
    }
    static Reply response(byte[] bytes) {
        if(bytes==null || bytes.length>256*1024)throw invalid();
        Object decoded=AppleBinaryPropertyList.decode(bytes);
        try {
            if(!(decoded instanceof Map<?,?> root) || !Long.valueOf(100000).equals(root.get("$version"))
                    || !"NSKeyedArchiver".equals(root.get("$archiver"))
                    || !(root.get("$objects") instanceof List<?> objects) || objects.isEmpty() || objects.size()>4096
                    || !"$null".equals(objects.get(0)) || !(root.get("$top") instanceof Map<?,?> top))throw invalid();
            var reader=new NativeAccountSyncCodec.Reader(objects);var message=reader.dictionary(top.get("root"));
            if(!Boolean.TRUE.equals(reader.value(message.get("irp"))) || !Boolean.FALSE.equals(reader.value(message.get("nrp"))))throw invalid();
            NativeAccountSyncCodec.uuid(reader.value(message.get("idn")));var payload=reader.dictionary(message.get("pld"));
            UUID request=NativeAccountSyncCodec.uuid(reader.value(payload.get("sid")));
            if(!(reader.value(payload.get("suc")) instanceof Boolean success))throw invalid();
            Long code=null;var errors=new ArrayList<ErrorInfo>();
            if(!success && payload.containsKey("err") && reader.value(payload.get("err"))!=null) {
                var error=reader.object(payload.get("err"),"NSError");if(error.get("NSCode") instanceof Long number)code=number;
                errorMetadata(reader,error,errors);
            }
            return new Reply(request,success,code,List.copyOf(errors));
        } finally{IdsMessageProtectionIdentity.wipeValues(decoded);}
    }
    private static void errorMetadata(NativeAccountSyncCodec.Reader reader,Map<?,?> error,List<ErrorInfo> errors) {
        if(errors.size()>=4)return;
        Object domain=error.containsKey("NSDomain")?reader.value(error.get("NSDomain")):null;
        String safeDomain=domain instanceof String text && Set.of("com.apple.AuthKit","AKAuthenticationError",
                "AKAuthenticationServerError","AKAnisetteError","com.apple.accounts","com.apple.appleaccount",
                "NSURLErrorDomain","NSCocoaErrorDomain","kCFErrorDomainCFNetwork").contains(text)?text:"other";
        errors.add(new ErrorInfo(safeDomain,error.get("NSCode") instanceof Long number?number:null));
        try {
            Object info=error.get("NSUserInfo");if(info==null || reader.value(info)==null)return;
            Object underlying=reader.dictionary(info).get("NSUnderlyingError");
            if(underlying!=null && reader.value(underlying)!=null)errorMetadata(reader,reader.object(underlying,"NSError"),errors);
        } catch(IllegalArgumentException ignored){ }
    }
    private static byte[] template() {
        return template("/accounts/apple-account-install-ios17-native.bplist");
    }
    private static byte[] template(String path) {
        try(var input=NativeAccountInstallCodec.class.getResourceAsStream(path)) {
            if(input==null)throw new IOException();return input.readAllBytes();
        } catch(IOException error){throw new IllegalStateException("Native account template unavailable");}
    }
    @SuppressWarnings("unchecked") private static Map<String,Object> decode(byte[] bytes) {
        if(bytes.length>64*1024 || !(AppleBinaryPropertyList.decode(bytes) instanceof Map<?,?> value))throw invalid();
        var result=new LinkedHashMap<String,Object>((Map<String,Object>)value);
        if(!(result.get("$objects") instanceof List<?> list))throw invalid();
        result.put("$objects",new ArrayList<>(list));return result;
    }
    @SuppressWarnings("unchecked") private static List<Object> objects(Map<String,Object> archive){return (List<Object>)archive.get("$objects");}
    private static void replace(List<Object> values,String old,String value){int index=values.indexOf(old);if(index<0)throw invalid();values.set(index,value);}
    private static IllegalArgumentException invalid(){return new IllegalArgumentException("Invalid native Watch account request");}
}
