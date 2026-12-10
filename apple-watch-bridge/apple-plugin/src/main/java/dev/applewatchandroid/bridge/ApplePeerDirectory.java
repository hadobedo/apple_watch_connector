package dev.applewatchandroid.bridge;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.*;

/** Signature/hash-verified permanent anchors. Existence here alone is not a full trust-graph decision. */
final class ApplePeerDirectory implements AutoCloseable {
    static final class Anchor implements AutoCloseable {
        final String id;final long epoch;
        final byte[] signing,encryption,permanent,signature,wire;
        Anchor(String id,long epoch,byte[] signing,byte[] encryption,byte[] permanent,byte[] signature,byte[] wire) {
            this.id=id;this.epoch=epoch;this.signing=signing.clone();this.encryption=encryption.clone();this.permanent=permanent.clone();this.signature=signature.clone();this.wire=wire.clone();
        }
        public void close(){for(byte[] bytes:new byte[][]{signing,encryption,permanent,signature,wire})Arrays.fill(bytes,(byte)0);}
    }
    record Page(String token,int changes,int accepted,int rejected) { }
    private final Map<String,Anchor> anchors=new HashMap<>();
    private boolean complete;
    Page apply(byte[] response,String previousToken) {
        Map<Integer,List<Object>> root=null,changes=null;int accepted=0,rejected=0;
        try {
            root=AppleKeychainWire.fields(response);
            if(!root.containsKey(1))return new Page(previousToken,0,0,0);
            changes=AppleKeychainWire.fields(AppleKeychainWire.data(root,1));
            String token=changes.containsKey(1)?AppleRecoveryOptions.utf8(AppleKeychainWire.data(changes,1),32768):previousToken;
            List<Object> entries=changes.getOrDefault(2,List.of());
            for(Object entry:entries) {
                if(!(entry instanceof byte[] bytes))throw invalid();Map<Integer,List<Object>> change=AppleKeychainWire.fields(bytes);
                try {
                    if(!change.containsKey(3))continue;
                    byte[] peer=AppleKeychainWire.data(change,3);Anchor anchor=parse(peer);
                    if(anchor==null){rejected++;continue;}
                    Anchor old=anchors.put(anchor.id,anchor);if(old!=null)old.close();accepted++;
                    if(anchors.size()>1024)throw invalid();
                }finally{IdsMessageProtectionIdentity.wipeValues(change);}
            }
            return new Page(token,entries.size(),accepted,rejected);
        }finally{IdsMessageProtectionIdentity.wipeValues(root);IdsMessageProtectionIdentity.wipeValues(changes);}
    }
    void markComplete(){complete=true;}
    int size(){return anchors.size();}
    Anchor anchor(String id){if(!complete)throw new IllegalStateException("Peer inventory incomplete");return anchors.get(id);}
    Collection<Anchor> all(){if(!complete)throw new IllegalStateException("Peer inventory incomplete");return Collections.unmodifiableCollection(anchors.values());}
    Anchor forBottle(AppleRecoveryOptions.Option option) {
        if(!complete)throw new IllegalStateException("Peer inventory incomplete");
        Map<Integer,List<Object>> outer=null,inner=null;
        try {
            outer=AppleKeychainWire.fields(option.bottle);inner=AppleKeychainWire.fields(AppleKeychainWire.data(outer,2));
            for(String id:option.peerIds) {
                Anchor anchor=anchors.get(id);
                if(anchor!=null&&AppleEscrowBottle.samePublicKey(anchor.signing,AppleKeychainWire.data(inner,10))&&AppleEscrowBottle.samePublicKey(anchor.encryption,AppleKeychainWire.data(inner,11)))return anchor;
            }
            return null;
        }finally{IdsMessageProtectionIdentity.wipeValues(outer);IdsMessageProtectionIdentity.wipeValues(inner);}
    }
    static Anchor parse(byte[] wire) {
        Map<Integer,List<Object>> peer=null,signed=null,permanent=null;
        try {
            peer=AppleKeychainWire.fields(wire);String id=AppleRecoveryOptions.utf8(AppleKeychainWire.data(peer,1),1024);
            signed=AppleKeychainWire.fields(AppleKeychainWire.data(peer,2));byte[] raw=AppleKeychainWire.data(signed,1),signature=AppleKeychainWire.data(signed,2);
            String derived="SHA256:"+Base64.getEncoder().encodeToString(AppleAuthenticationSrp.hash(raw,signature));
            if(!MessageDigest.isEqual(id.getBytes(StandardCharsets.UTF_8),derived.getBytes(StandardCharsets.UTF_8)))return null;
            permanent=AppleKeychainWire.fields(raw);byte[] signing=AppleKeychainWire.data(permanent,2),encryption=AppleKeychainWire.data(permanent,3);
            if(!AppleEscrowBottle.verifyPermanentInfo(raw,signature,signing)||!AppleEscrowBottle.samePublicKey(encryption,encryption))return null;
            long epoch=permanent.containsKey(1)?AppleKeychainWire.number(permanent,1):0;
            return new Anchor(id,epoch,signing,encryption,raw,signature,wire);
        }catch(IllegalArgumentException|SecurityException malformed){return null;}
        finally{IdsMessageProtectionIdentity.wipeValues(peer);IdsMessageProtectionIdentity.wipeValues(signed);IdsMessageProtectionIdentity.wipeValues(permanent);}
    }
    public void close(){anchors.values().forEach(Anchor::close);anchors.clear();complete=false;}
    private static IllegalArgumentException invalid(){return new IllegalArgumentException("Invalid peer inventory");}
}
