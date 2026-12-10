package dev.applewatchandroid.bridge;

import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.function.LongSupplier;

/** A recovered signing identity checked against a fresh, signature-verified trust inventory.
 * Native secure-channel voucher reason 4 was independently confirmed on iOS 17.1.1.
 * No network/join/reset; caller retains the recovered peer and owns its lifetime. */
final class AppleOctagonSponsor {
    private final AppleEscrowBottle.RecoveredPeer peer;
    private final LongSupplier elapsed;
    private final long deadline,epoch;
    AppleOctagonSponsor(AppleEscrowBottle.RecoveredPeer peer,ApplePeerDirectory directory,LongSupplier elapsed,long deadline) {
        this.peer=Objects.requireNonNull(peer);this.elapsed=Objects.requireNonNull(elapsed);this.deadline=deadline;
        if(deadline<=elapsed.getAsLong()||deadline-elapsed.getAsLong()>240000)throw rejected();
        var anchor=directory.anchor(peer.peerId());
        if(anchor==null||anchor.epoch<1||!AppleEscrowBottle.samePublicKey(peer.signingPublic(),anchor.signing)||!AppleEscrowBottle.samePublicKey(peer.encryptionPublic(),anchor.encryption))throw rejected();
        var dynamic=context(anchor);epoch=anchor.epoch;
        try {
            if(!dynamic.included.contains(anchor.id)||dynamic.excluded.contains(anchor.id))throw rejected();
            // Clocks belong to individual peers. Fail closed on an authenticated
            // exclusion by any peer this sponsor trusts, regardless of its clock.
            for(var other:directory.all())if(dynamic.included.contains(other.id)&&!dynamic.excluded.contains(other.id)) {
                var otherTrust=context(other);
                if(otherTrust.excluded.contains(anchor.id))throw rejected();
            }
        }finally{dynamic.included.clear();dynamic.excluded.clear();}
    }
    long epoch(){requireFresh();return epoch;}
    byte[] vouch(UUID session,NativeOctagonPacket.Applicant applicant) {
        requireFresh();if(applicant==null||applicant.epoch!=epoch||peer.peerId().equals(applicant.peerId))throw rejected();
        byte[] data=null,typed=null,signature=null;
        try {
            data=new AppleKeychainWire().number(1,4).text(2,applicant.peerId).text(3,peer.peerId()).bytes();
            byte[] prefix="TPPB.Voucher".getBytes(StandardCharsets.US_ASCII);typed=Arrays.copyOf(prefix,prefix.length+data.length);System.arraycopy(data,0,typed,prefix.length,data.length);
            signature=peer.signSha384(typed);return NativeOctagonPacket.voucher(session,data,signature);
        }finally{for(byte[] bytes:new byte[][]{data,typed,signature})if(bytes!=null)Arrays.fill(bytes,(byte)0);}
    }
    static boolean selfIncluded(ApplePeerDirectory.Anchor anchor) {
        var dynamic=context(anchor);
        try{return dynamic.included.contains(anchor.id)&&!dynamic.excluded.contains(anchor.id);}
        finally{dynamic.included.clear();dynamic.excluded.clear();}
    }
    private record Dynamic(Set<String> included,Set<String> excluded){ }
    private static Dynamic context(ApplePeerDirectory.Anchor anchor) {
        List<Object> parsed=new ArrayList<>();
        try {
            var wire=AppleKeychainWire.fields(anchor.wire);parsed.add(wire);
            var stable=AppleKeychainWire.fields(AppleKeychainWire.data(wire,3));var dynamic=AppleKeychainWire.fields(AppleKeychainWire.data(wire,4));parsed.add(stable);parsed.add(dynamic);
            byte[] stableInfo=AppleKeychainWire.data(stable,1),dynamicInfo=AppleKeychainWire.data(dynamic,1);
            if(!AppleEscrowBottle.verifyTypedInfo("TPPB.PeerStableInfo",stableInfo,AppleKeychainWire.data(stable,2),anchor.signing)
                    ||!AppleEscrowBottle.verifyTypedInfo("TPPB.PeerDynamicInfo",dynamicInfo,AppleKeychainWire.data(dynamic,2),anchor.signing))throw rejected();
            var fields=AppleKeychainWire.fields(dynamicInfo);parsed.add(fields);long clock=AppleKeychainWire.number(fields,1);if(clock<1)throw rejected();
            return new Dynamic(ids(fields,2),ids(fields,3));
        }finally{parsed.forEach(IdsMessageProtectionIdentity::wipeValues);}
    }
    private static Set<String> ids(Map<Integer,List<Object>> fields,int number) {
        Set<String> result=new HashSet<>();
        for(Object field:fields.getOrDefault(number,List.of()))if(!(field instanceof byte[] bytes)||!result.add(AppleRecoveryOptions.utf8(bytes,1024)))throw rejected();
        if(result.size()>1024)throw rejected();return result;
    }
    private void requireFresh(){if(elapsed.getAsLong()>=deadline)throw rejected();}
    private static SecurityException rejected(){return new SecurityException("Native Watch sponsorship unavailable");}
}
