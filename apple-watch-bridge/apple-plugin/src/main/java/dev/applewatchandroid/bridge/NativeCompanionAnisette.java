package dev.applewatchandroid.bridge;

import java.util.*;

/** Fresh companion proof for one explicit native account installation; no tokens or passwords. */
final class NativeCompanionAnisette {
    static final String REQUEST="WATCH_COMPANION_AUTH_V1:",REPLY="WATCH_COMPANION_AUTH_REPLY:";
    record Request(UUID id,UUID epoch,long deadline) { }
    record Proof(UUID id,UUID epoch,byte[] archive) implements AutoCloseable {
        public void close(){Arrays.fill(archive,(byte)0);}
    }
    private UUID epoch;private long deadline;private Request pending;
    private final Set<UUID> seen=new HashSet<>();
    void begin(UUID epoch,long deadline){reset();this.epoch=Objects.requireNonNull(epoch);this.deadline=deadline;}
    String receive(byte[] bytes,long now) {
        Request request = receiveRequest(bytes, now);
        return request == null ? null : REQUEST+encode(Map.of("id",request.id().toString(),
                "epoch",request.epoch().toString(),"deadline",request.deadline()));
    }
    Request receiveRequest(byte[] bytes,long now) {
        Map<?,?> value=dictionary(bytes);
        try {
            if(!Long.valueOf(0).equals(value.get("aktyp")))return null;
            if(epoch==null || now>=deadline || pending!=null && now<pending.deadline() || seen.size()>=4)return null;
            if(!Long.valueOf(1).equals(value.get("akcmd")) || !(value.get("akarg") instanceof Boolean))return null;
            UUID id=uuid(value.get("akid"));if(!seen.add(id))return null;
            pending=new Request(id,epoch,Math.min(deadline,now+20_000));
            return pending;
        } finally{IdsMessageProtectionIdentity.wipeValues(value);}
    }
    static Request request(String encoded) {
        Map<?,?> value=dictionary(decode(encoded));
        try {
            if(value.size()!=3 || !(value.get("deadline") instanceof Long deadline))throw invalid();
            return new Request(uuid(value.get("id")),uuid(value.get("epoch")),deadline);
        } finally{IdsMessageProtectionIdentity.wipeValues(value);}
    }
    static String command(Request request,byte[] archive) {
        if(!NativeAnisetteRead.proof(archive))throw invalid();
        return REPLY+encode(Map.of("id",request.id().toString(),"epoch",request.epoch().toString(),"proof",archive));
    }
    static Proof parse(String command) {
        if(!matches(command))throw invalid();Map<?,?> value=dictionary(decode(command.substring(REPLY.length())));
        try {
            if(value.size()!=3 || !(value.get("proof") instanceof byte[] proof) || !NativeAnisetteRead.proof(proof))throw invalid();
            return new Proof(uuid(value.get("id")),uuid(value.get("epoch")),proof.clone());
        } finally{IdsMessageProtectionIdentity.wipeValues(value);}
    }
    byte[] reply(Proof proof,long now) {
        if(pending==null || now>=pending.deadline() || now>=deadline
                || !pending.id().equals(proof.id()) || !pending.epoch().equals(proof.epoch()))throw invalid();
        byte[] result=AppleBinaryPropertyList.encode(Map.of("akid",UUID.randomUUID().toString().toUpperCase(Locale.ROOT),
                "aktyp",1L,"akrid",pending.id().toString().toUpperCase(Locale.ROOT),"aksuc",true,"akret",proof.archive()));
        pending=null;return result;
    }
    static boolean matches(String command){return command!=null && command.startsWith(REPLY);}
    static byte[] archive(Map<String,String> headers) {
        String machine=header(headers,"X-Apple-I-MD-M"),otp=header(headers,"X-Apple-I-MD");
        long routing=Long.parseLong(header(headers,"X-Apple-I-MD-RINFO"));if(routing<0)throw invalid();
        return AppleBinaryPropertyList.encode(Map.of("$version",100000L,"$archiver","NSKeyedArchiver",
                "$top",Map.of("root",new AppleBinaryPropertyList.Uid(1)),"$objects",List.of("$null",
                        Map.of("$class",new AppleBinaryPropertyList.Uid(2),"_machineID",new AppleBinaryPropertyList.Uid(3),
                                "_oneTimePassword",new AppleBinaryPropertyList.Uid(4),"_routingInfo",new AppleBinaryPropertyList.Uid(5)),
                        Map.of("$classname","AKAnisetteData","$classes",List.of("AKAnisetteData","NSObject")),machine,otp,routing)));
    }
    private static String header(Map<String,String> headers,String name) {
        String value=headers.get(name);if(value==null || value.isBlank() || value.length()>16*1024)throw invalid();return value;
    }
    void reset(){epoch=null;deadline=0;pending=null;seen.clear();}
    private static String encode(Map<String,?> value) {
        byte[] bytes=AppleBinaryPropertyList.encode(value);
        try{return Base64.getEncoder().encodeToString(bytes);}finally{Arrays.fill(bytes,(byte)0);}
    }
    private static byte[] decode(String value){if(value.length()>90_000)throw invalid();return Base64.getDecoder().decode(value);}
    private static Map<?,?> dictionary(byte[] bytes) {
        try {
            if(bytes==null || bytes.length>64*1024 || !(AppleBinaryPropertyList.decode(bytes) instanceof Map<?,?> value))throw invalid();
            return value;
        } finally{if(bytes!=null)Arrays.fill(bytes,(byte)0);}
    }
    private static UUID uuid(Object value) {
        if(!(value instanceof String text))throw invalid();UUID id=UUID.fromString(text);
        if(!id.toString().equalsIgnoreCase(text))throw invalid();return id;
    }
    private static IllegalArgumentException invalid(){return new IllegalArgumentException("Invalid companion authentication proof");}
}
