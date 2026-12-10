package dev.applewatchandroid.bridge;

import java.util.*;

/** Local AccountsDaemon fetch. Only the correlated state leaves the Bridge status reader. */
final class WatchAccountQuery {
    static final String TOPIC = "com.apple.private.alloy.accountssync";
    enum State { SIGNED_IN, SIGNED_OUT, UNKNOWN }
    record Message(UUID id, boolean reply, boolean fetch, State state) {}

    static Message inspect(byte[] bytes) {
        Object decoded = AppleBinaryPropertyList.decodeBounded(bytes, 256 * 1024);
        try {
            if (!(decoded instanceof Map<?, ?> root) || !Long.valueOf(100000).equals(root.get("$version"))
                    || !"NSKeyedArchiver".equals(root.get("$archiver"))
                    || !(root.get("$objects") instanceof List<?> objects) || objects.isEmpty() || objects.size() > 4096
                    || !"$null".equals(objects.get(0)) || !(root.get("$top") instanceof Map<?, ?> top)) throw invalid();
            var reader = new Reader(objects);
            var message = reader.dictionary(top.get("root"));
            UUID id = uuid(reader.value(message.get("idn")));
            var body = reader.dictionary(message.get("pld"));
            Object reply = reader.value(message.get("irp")), wantsReply = reader.value(message.get("nrp"));
            if (Boolean.FALSE.equals(reply) && Boolean.TRUE.equals(wantsReply))
                return new Message(id, false, isFullFetch(reader, body), State.UNKNOWN);
            if (!Boolean.TRUE.equals(reply) || !Boolean.FALSE.equals(wantsReply)) throw invalid();
            UUID request = uuid(reader.value(body.get("sid")));
            State state = State.UNKNOWN;
            if (Boolean.TRUE.equals(reader.value(body.get("suc"))) && body.containsKey("res")) {
                try { state = presence(reader, reader.array(body.get("res"))); }
                catch (IllegalArgumentException malformed) { /* Keep correlation even for a malformed result. */ }
            }
            return new Message(request, true, false, state);
        } finally { IdsMessageProtectionIdentity.wipeValues(decoded); }
    }

    private static boolean isFullFetch(Reader reader, Map<String, Object> body) {
        if (!"fetch-accounts".equals(reader.value(body.get("cmd"))) || !body.keySet().equals(Set.of("cmd", "opt")))
            return false;
        var options = reader.dictionary(body.get("opt"));
        return options.keySet().equals(Set.of("ACAskForReply", "ACRemoteDeviceOptionAccountQueryIgnoreCache",
                "ACRemoteDeviceOptionPreloadedPropertiesArray"))
                && Boolean.TRUE.equals(reader.value(options.get("ACAskForReply")))
                && Boolean.TRUE.equals(reader.value(options.get("ACRemoteDeviceOptionAccountQueryIgnoreCache")));
    }

    private static State presence(Reader reader, List<?> accounts) {
        if (accounts.size() > 64) return State.UNKNOWN;
        int candidates = 0;
        boolean primaryAuthenticated = false, authenticated = false;
        for (Object ref : accounts) {
            var account = reader.object(ref, "ACAccount");
            var type = reader.object(account.get("accountType"), "ACAccountType");
            if (!(reader.value(type.get("identifier")) instanceof String name) || name.isBlank()) return State.UNKNOWN;
            if (!"com.apple.account.AppleAccount".equals(name)) continue;
            candidates++;
            if (!Boolean.TRUE.equals(reader.value(account.get("authenticated")))) continue;
            Object properties = account.get("accountProperties");
            Object primary = null;
            if (properties != null && reader.value(properties) != null) {
                var details = reader.dictionary(properties);
                if (details.containsKey("primaryAccount"))
                    primary = reader.value(details.get("primaryAccount"));
            }
            primaryAuthenticated |= Boolean.TRUE.equals(primary);
            authenticated |= primary == null;

        }
        if (primaryAuthenticated || (candidates == 1 && authenticated)) return State.SIGNED_IN;
        return candidates == 0 ? State.SIGNED_OUT : State.UNKNOWN;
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
            if(!(reference instanceof AppleBinaryPropertyList.Uid uid) || uid.value()<0 || uid.value()>=objects.size())throw invalid();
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
