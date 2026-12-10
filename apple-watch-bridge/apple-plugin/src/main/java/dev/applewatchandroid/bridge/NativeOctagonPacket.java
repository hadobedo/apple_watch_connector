package dev.applewatchandroid.bridge;

import java.nio.*;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.*;

/** Native otpaird dictionary + LZFSE/plist/OT.PairingMessage protocol. No trust/network effects.
 * Protocol reference: Apple Security keychain/otpaird and KeychainCircle/PairingChannel.m. */
final class NativeOctagonPacket {
    static final String TOPIC="com.apple.private.alloy.octagon";
    static final int MAX=128*1024;
    interface Decoder { byte[] decode(byte[] compressed); }
    record Envelope(int type,UUID session,byte[] packet) implements AutoCloseable {
        @Override public String toString(){return "OctagonEnvelope[type="+type+"]";}
        public void close(){if(packet!=null)Arrays.fill(packet,(byte)0);}
    }
    static Envelope envelope(byte[] bytes) {
        Map<?,?> fields=null;
        try {
            fields=dictionary(bytes);Object kind=fields.get("m");
            if(!(kind instanceof Long n)||n<1||n>3)throw invalid();
            if(n==3){if(!fields.keySet().equals(Set.of("m")))throw invalid();return new Envelope(3,null,null);}
            if(!(fields.get("session") instanceof String text)||!UUID.fromString(text).toString().equalsIgnoreCase(text))throw invalid();
            UUID session=UUID.fromString(text);
            if(n==2)return new Envelope(2,session,null); // Discard remote error text.
            if(!(fields.get("packet") instanceof byte[] packet)||packet.length<12||packet.length>MAX||!fields.keySet().equals(Set.of("m","session","packet")))throw invalid();
            return new Envelope(1,session,packet.clone());
        }finally{IdsMessageProtectionIdentity.wipeValues(fields);}
    }
    static byte[] poke(){return AppleBinaryPropertyList.encode(Map.of("m",3L));}
    static boolean initial(byte[] compressed,Decoder decoder) {
        Map<?,?> fields=null;byte[] raw=null;
        try {
            raw=decoder.decode(compressed);fields=dictionary(raw);
            if(!Set.of("o","d").containsAll(fields.keySet())||fields.containsKey("d")&&!Boolean.TRUE.equals(fields.get("d")))return false;
            return fields.get("o") instanceof Map<?,?> octagon&&octagon.equals(Map.of("v","O"));
        }finally{wipe(raw);IdsMessageProtectionIdentity.wipeValues(fields);}
    }
    static byte[] epoch(UUID session,long epoch) {
        if(epoch<1)throw invalid();
        return wrap(session,supports().data(1,new AppleKeychainWire().number(1,epoch).bytes()).bytes());
    }
    static byte[] voucher(UUID session,byte[] data,byte[] signature) {
        return wrap(session,supports().data(3,new AppleKeychainWire().data(1,data).data(2,signature).bytes()).bytes());
    }
    static byte[] wrap(UUID session,byte[] pairingMessage) {
        if(session==null||pairingMessage==null||pairingMessage.length>MAX-1024)throw invalid();
        byte[] raw=null,packet=null;
        try {
            raw=AppleBinaryPropertyList.encode(Map.of("o",pairingMessage));packet=uncompressed(raw);
            return AppleBinaryPropertyList.encode(Map.of("m",1L,"session",session.toString().toUpperCase(Locale.ROOT),"packet",packet));
        }finally{wipe(raw);wipe(packet);}
    }
    private static AppleKeychainWire supports(){return new AppleKeychainWire().data(5,new AppleKeychainWire().number(1,1).bytes()).data(6,new AppleKeychainWire().number(1,2).bytes());}
    /** Valid LZFSE uncompressed block, also accepted by Apple's compression_decode_buffer. */
    static byte[] uncompressed(byte[] raw) {
        if(raw==null||raw.length<1||raw.length>MAX-12)throw invalid();
        return ByteBuffer.allocate(raw.length+12).order(ByteOrder.LITTLE_ENDIAN).putInt(0x2d787662).putInt(raw.length).put(raw).putInt(0x24787662).array();
    }
    static final class Applicant implements AutoCloseable {
        final String peerId,model;final long epoch;
        final byte[] permanent,permanentSignature,stable,stableSignature,signing,encryption;
        Applicant(String peerId,String model,long epoch,byte[][] fields) {
            this.peerId=peerId;this.model=model;this.epoch=epoch;
            permanent=fields[0].clone();permanentSignature=fields[1].clone();stable=fields[2].clone();stableSignature=fields[3].clone();signing=fields[4].clone();encryption=fields[5].clone();
        }
        @Override public String toString(){return "OctagonApplicant[verified=true]";}
        public void close(){for(byte[] bytes:new byte[][]{permanent,permanentSignature,stable,stableSignature,signing,encryption})wipe(bytes);}
    }
    static Applicant applicant(byte[] compressed,Decoder decoder,String expectedModel,String expectedSerial,long expectedEpoch) {
        byte[] raw=null;Map<?,?> plist=null;List<Object> parsed=new ArrayList<>();
        try {
            if(expectedModel!=null&&!expectedModel.matches("Watch[0-9]{1,3},[0-9]{1,3}")||expectedSerial!=null&&expectedSerial.isBlank()||expectedEpoch<1)throw invalid();
            raw=decoder.decode(compressed);plist=dictionary(raw);
            if(!plist.keySet().equals(Set.of("o"))||!(plist.get("o") instanceof byte[] encoded))throw invalid();
            var message=AppleKeychainWire.fields(encoded);parsed.add(message);
            if(message.containsKey(1)||message.containsKey(3)||!supported(message,5))throw invalid();
            var prepare=AppleKeychainWire.fields(AppleKeychainWire.data(message,2));parsed.add(prepare);
            String peer=AppleRecoveryOptions.utf8(AppleKeychainWire.data(prepare,1),1024);
            byte[] permanent=AppleKeychainWire.data(prepare,2),signature=AppleKeychainWire.data(prepare,3),stable=AppleKeychainWire.data(prepare,4),stableSig=AppleKeychainWire.data(prepare,5);
            String derived="SHA256:"+Base64.getEncoder().encodeToString(AppleAuthenticationSrp.hash(permanent,signature));
            if(!MessageDigest.isEqual(derived.getBytes(StandardCharsets.UTF_8),peer.getBytes(StandardCharsets.UTF_8)))throw invalid();
            var identity=AppleKeychainWire.fields(permanent);var preferences=AppleKeychainWire.fields(stable);parsed.add(identity);parsed.add(preferences);
            byte[] signing=AppleKeychainWire.data(identity,2),encryption=AppleKeychainWire.data(identity,3);
            long epoch=AppleKeychainWire.number(identity,1);String model=AppleRecoveryOptions.utf8(AppleKeychainWire.data(identity,5),64);
            String serial=AppleRecoveryOptions.utf8(AppleKeychainWire.data(preferences,9),128);
            if(epoch!=expectedEpoch||!model.matches("Watch[0-9]{1,3},[0-9]{1,3}")||expectedModel!=null&&!model.equals(expectedModel)||expectedSerial!=null&&!expectedSerial.equals(serial)
                    ||!AppleEscrowBottle.samePublicKey(encryption,encryption)||!AppleEscrowBottle.verifyPermanentInfo(permanent,signature,signing)
                    ||!AppleEscrowBottle.verifyTypedInfo("TPPB.PeerStableInfo",stable,stableSig,signing))throw invalid();
            return new Applicant(peer,model,epoch,new byte[][]{permanent,signature,stable,stableSig,signing,encryption});
        }finally{wipe(raw);IdsMessageProtectionIdentity.wipeValues(plist);parsed.forEach(IdsMessageProtectionIdentity::wipeValues);}
    }
    private static boolean supported(Map<Integer,List<Object>> message,int field) {
        var support=AppleKeychainWire.fields(AppleKeychainWire.data(message,field));
        try{return AppleKeychainWire.number(support,1)==1;}finally{IdsMessageProtectionIdentity.wipeValues(support);}
    }
    private static Map<?,?> dictionary(byte[] bytes) {
        if(bytes==null||bytes.length<8||bytes.length>MAX||!(AppleBinaryPropertyList.decode(bytes) instanceof Map<?,?> map)||map.size()>8)throw invalid();return map;
    }
    private static IllegalArgumentException invalid(){return new IllegalArgumentException("Invalid native Watch trust packet");}
    private static void wipe(byte[] bytes){if(bytes!=null)Arrays.fill(bytes,(byte)0);}
}
