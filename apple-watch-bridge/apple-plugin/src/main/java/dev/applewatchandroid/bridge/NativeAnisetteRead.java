package dev.applewatchandroid.bridge;

import java.util.*;

/** watchOS 10 akd peer read. Never provisions, erases, or logs authentication values. */
final class NativeAnisetteRead {
    static final String TOPIC="com.apple.private.alloy.anisette";
    static final String COMMAND="REQUEST_APPLE_WATCH_AUTH_DATA";
    record Status(UUID request,boolean success,boolean proofPresent,boolean errorPresent) { }
    private UUID pending;
    private long deadline;

    byte[] begin(UUID request,long expires,long now) {
        if(request==null || expires<=now || expires-now>60_000 || pending!=null && now<deadline)throw invalid();
        byte[] payload=AppleBinaryPropertyList.encode(Map.of("akid",request.toString().toUpperCase(Locale.ROOT),
                "aktyp",0L,"akcmd",1L,"akarg",false));
        pending=request;deadline=expires;return payload;
    }
    Status receive(byte[] payload,long now) {
        return receive(payload,now,null);
    }
    // The callback borrows a correlated native archive; it is wiped before receive returns.
    Status receive(byte[] payload,long now,java.util.function.Consumer<byte[]> capture) {
        if(pending==null)return null;
        if(now>=deadline){reset();return null;}
        if(payload==null || payload.length>64*1024)throw invalid();
        Object decoded=AppleBinaryPropertyList.decode(payload);
        try {
            if(!(decoded instanceof Map<?,?> message) || !Long.valueOf(1).equals(message.get("aktyp"))
                    || !(message.get("akid") instanceof String id) || !(message.get("akrid") instanceof String reply)
                    || !(message.get("aksuc") instanceof Boolean success))throw invalid();
            uuid(id);UUID request=uuid(reply);if(!pending.equals(request))return null;
            boolean proof=false;
            if(success) {
                if(!(message.get("akret") instanceof byte[] archive))throw invalid();
                proof=proof(archive);
                if(proof && capture!=null)capture.accept(archive);
            }
            Status status=new Status(request,success,proof,message.get("akerd") instanceof byte[]);
            reset();return status;
        } finally {IdsMessageProtectionIdentity.wipeValues(decoded);}
    }
    static boolean proof(byte[] bytes) {
        if(bytes.length==0 || bytes.length>48*1024)throw invalid();
        Object decoded=AppleBinaryPropertyList.decode(bytes);
        try {
            if(!(decoded instanceof Map<?,?> root) || !Long.valueOf(100000).equals(root.get("$version"))
                    || !"NSKeyedArchiver".equals(root.get("$archiver"))
                    || !(root.get("$objects") instanceof List<?> objects) || objects.isEmpty() || objects.size()>256
                    || !"$null".equals(objects.get(0)) || !(root.get("$top") instanceof Map<?,?> top)
                    || !(value(objects,top.get("root")) instanceof Map<?,?> data)
                    || !(value(objects,data.get("$class")) instanceof Map<?,?> type)
                    || !"AKAnisetteData".equals(type.get("$classname")))throw invalid();
            return nonempty(value(objects,data.get("_machineID")))
                    && nonempty(value(objects,data.get("_oneTimePassword")))
                    && value(objects,data.get("_routingInfo")) instanceof Number;
        } finally {IdsMessageProtectionIdentity.wipeValues(decoded);}
    }
    private static Object value(List<?> objects,Object reference) {
        if(!(reference instanceof AppleBinaryPropertyList.Uid uid) || uid.value()<0 || uid.value()>=objects.size())throw invalid();
        return uid.value()==0?null:objects.get(uid.value());
    }
    private static boolean nonempty(Object value){return value instanceof String s && !s.isEmpty() && s.length()<=16*1024;}
    private static UUID uuid(String text) {
        UUID id=UUID.fromString(text);if(!id.toString().equalsIgnoreCase(text))throw invalid();return id;
    }
    void reset(){pending=null;deadline=0;}
    private static IllegalArgumentException invalid(){return new IllegalArgumentException("Invalid Watch authentication read");}
}
