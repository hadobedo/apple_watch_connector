package dev.applewatchandroid.bridge;

import java.nio.*;
import java.nio.charset.*;
import java.util.*;

/** Recovery choices bound to viable labels and bottle UUIDs. Display values exclude account/peer identifiers. */
final class AppleRecoveryOptions {
    static final class Option implements AutoCloseable {
        final String label,bottleId,name,model,time;
        final List<String> peerIds;
        final byte[] bottle;
        Option(String label,String bottleId,String name,String model,String time,byte[] bottle,List<String> peerIds) {
            this.label=label;this.bottleId=bottleId;this.name=name;this.model=model;this.time=time;this.bottle=bottle.clone();this.peerIds=List.copyOf(peerIds);
        }
        Map<String,Object> display(String opaqueId){return Map.of("id",opaqueId,"name",name,"model",model,"time",time);}
        public void close(){Arrays.fill(bottle,(byte)0);}
    }
    static List<Option> read(byte[] viableReply,byte[] escrowReply) {
        Map<Integer,List<Object>> viable=null;Map<String,Object> listing=null;Map<String,byte[]> bottles=new HashMap<>();List<Option> options=new ArrayList<>();boolean complete=false;
        try {
            viable=AppleKeychainWire.fields(AppleTrustRecoveryRead.functionResponse(viableReply));
            for(Object entry:viable.getOrDefault(1,List.of())) {
                if(!(entry instanceof byte[] bytes))throw invalid();var fields=AppleKeychainWire.fields(bytes);
                String label=utf8(AppleKeychainWire.data(fields,1),2048);byte[] bottle=AppleKeychainWire.data(fields,2);
                if(bottle.length<1||bottle.length>512*1024||bottles.putIfAbsent(label,bottle)!=null)throw invalid();
            }
            if(bottles.size()>128)throw invalid(); // Keep the private Binder reply comfortably bounded.
            listing=AppleAuthenticationPlist.decodeBounded(escrowReply,2*1024*1024);
            if(Boolean.FALSE.equals(listing.get("success"))||AppleTrustRecoveryRead.nonzero(listing.get("errorCode")))throw invalid();
            if(!(listing.get("metadataList") instanceof List<?> records)||records.size()>1024)throw invalid();
            Set<String> seen=new HashSet<>();
            for(Object entry:records) {
                if(!(entry instanceof Map<?,?> record)||!(record.get("label") instanceof String label)||!bottles.containsKey(label))continue;
                if(!seen.add(label))throw invalid();byte[] raw=null;Map<String,Object> metadata=null;
                try {
                    raw=AppleTrustRecoveryRead.metadataValue(record.get("metadata"));metadata=AppleAuthenticationPlist.decodeRecoveryMetadata(raw);
                    if(!(metadata.get("bottleID") instanceof String id)||id.isBlank()||id.length()>128)throw invalid();
                    byte[] bottle=bottles.get(label);var envelope=AppleKeychainWire.fields(bottle);var inner=AppleKeychainWire.fields(AppleKeychainWire.data(envelope,2));
                    if(!utf8(AppleKeychainWire.data(inner,2),128).equals(id)||envelope.containsKey(7)&&!utf8(AppleKeychainWire.data(envelope,7),128).equals(id))throw invalid();
                    List<String> peers=new ArrayList<>();
                    if(envelope.containsKey(6))peers.add(utf8(AppleKeychainWire.data(envelope,6),1024));
                    if(inner.containsKey(1)){String peer=utf8(AppleKeychainWire.data(inner,1),1024);if(!peers.contains(peer))peers.add(peer);}
                    if(peers.isEmpty())throw invalid();
                    Object client=metadata.getOrDefault("ClientMetadata",metadata.get("clientMetadata"));Map<?,?> details=client instanceof Map<?,?> map?map:Map.of();
                    Object timestamp=metadata.getOrDefault("com.apple.securebackup.timestamp",metadata.get("timestamp"));
                    String time=timestamp instanceof java.time.Instant instant?instant.toString():timestamp instanceof String text?displayText(text,64):"";
                    String name=displayText(details.get("device_name"),96),model=displayText(details.get("device_model"),64);
                    options.add(new Option(label,id,name.isEmpty()?"Trusted device":name,model,time,bottle,peers));
                    IdsMessageProtectionIdentity.wipeValues(envelope);IdsMessageProtectionIdentity.wipeValues(inner);
                }finally{if(raw!=null)Arrays.fill(raw,(byte)0);IdsMessageProtectionIdentity.wipeValues(metadata);}
            }
            if(options.size()!=bottles.size())throw invalid();complete=true;return options;
        }finally {
            IdsMessageProtectionIdentity.wipeValues(viable);IdsMessageProtectionIdentity.wipeValues(listing);bottles.values().forEach(bytes->Arrays.fill(bytes,(byte)0));
            if(!complete)options.forEach(Option::close);
        }
    }
    private static String displayText(Object value,int max) {
        if(!(value instanceof String text))return "";StringBuilder result=new StringBuilder();
        text.codePoints().filter(c->!Character.isISOControl(c)).limit(max).forEach(result::appendCodePoint);return result.toString().trim();
    }
    static String utf8(byte[] bytes,int max) {
        if(bytes.length<1||bytes.length>max*4)throw invalid();
        try {
            String value=StandardCharsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT).onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(bytes)).toString();
            if(value.length()>max||value.isBlank())throw invalid();return value;
        }catch(CharacterCodingException malformed){throw invalid();}
    }
    private static IllegalArgumentException invalid(){return new IllegalArgumentException("Recovery choices could not be verified");}
}
