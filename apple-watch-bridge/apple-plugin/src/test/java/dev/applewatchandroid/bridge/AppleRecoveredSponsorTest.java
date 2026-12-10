package dev.applewatchandroid.bridge;

import org.junit.Test;
import java.util.*;
import static org.junit.Assert.*;

public class AppleRecoveredSponsorTest {
    @SuppressWarnings("unchecked") @Test public void independentRecoveryRepliesProduceOnlyVerifiedPeerAuthority()throws Exception {
        List<Map<String,Object>> replies;
        try(var input=getClass().getResourceAsStream("/accounts/escrow-recovery-pysrp.json")){replies=(List<Map<String,Object>>)BoundedJson.decode(input.readAllBytes(),1024*1024);}
        var bottle=AppleRecoveryOptionsTest.fixture();
        for(var f:replies)try(var protocol=new AppleEscrowRecoveryProtocol(AppleRecoveryOptionsTest.bytes(f,"private"))) {
            char[] code=((String)f.get("passcode")).toCharArray();byte[] material=null;
            try {
                protocol.respond((String)f.get("dsid"),code,AppleRecoveryOptionsTest.bytes(f,"challenge"),(Boolean)f.get("club"));
                material=protocol.finish(AppleRecoveryOptionsTest.bytes(f,"response"),code);
                try(var peer=AppleRecoveredSponsor.verify(material,AppleRecoveryOptionsTest.bytes(bottle,"good"),(String)bottle.get("bottleId"),AppleRecoveryOptionsTest.bytes(bottle,"peerWire"),List.of((String)bottle.get("salt")))) {
                    assertEquals(bottle.get("peerId"),peer.peerId());assertArrayEquals(AppleRecoveryOptionsTest.bytes(bottle,"signingPublic"),peer.signingPublic());
                }
            }finally{Arrays.fill(code,'\0');if(material!=null)Arrays.fill(material,(byte)0);}
        }
    }
}
