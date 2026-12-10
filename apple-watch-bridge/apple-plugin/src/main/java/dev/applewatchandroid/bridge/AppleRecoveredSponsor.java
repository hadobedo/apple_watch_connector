package dev.applewatchandroid.bridge;

import java.util.*;

/** Validates recovered material against the immutable peer anchor and both signed bottle layers. */
final class AppleRecoveredSponsor {
    static AppleEscrowBottle.RecoveredPeer verify(byte[] material,byte[] bottle,String bottleId,byte[] peerWire,List<String> salts) {
        Map<String,Object> fields=null;ApplePeerDirectory.Anchor anchor=null;
        try {
            fields=AppleAuthenticationPlist.decodeRecoveryMetadata(material);
            if(!(fields.get("BottledPeerEntropy") instanceof byte[] entropy)||entropy.length<1||entropy.length>1024)throw new SecurityException("Recovered entropy unavailable");
            anchor=ApplePeerDirectory.parse(peerWire);if(anchor==null)throw new SecurityException("Recovered peer anchor rejected");
            return AppleEscrowBottle.open(bottle,entropy,salts,bottleId,anchor.id,anchor.signing,anchor.encryption);
        }finally{IdsMessageProtectionIdentity.wipeValues(fields);if(anchor!=null)anchor.close();}
    }
}
