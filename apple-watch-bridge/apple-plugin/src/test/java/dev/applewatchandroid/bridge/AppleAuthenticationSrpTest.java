package dev.applewatchandroid.bridge;

import org.junit.Test;
import java.math.BigInteger;
import java.util.*;
import org.bouncycastle.crypto.agreement.srp.SRP6StandardGroups;
import static org.junit.Assert.*;

public class AppleAuthenticationSrpTest {
    @SuppressWarnings("unchecked")
    private Map<String,Map<String,Object>> vectors() throws Exception {
        try(var in=getClass().getResourceAsStream("/accounts/gsa-synthetic-pysrp.bplist")) {
            return (Map<String,Map<String,Object>>)AppleBinaryPropertyList.decode(in.readAllBytes());
        }
    }
    private byte[] b(Map<String,Object> v,String key){return HexFormat.of().parseHex((String)v.get(key));}
    private byte[] challenge(AppleAuthenticationSrp s,Map<String,Object> v){
        return s.challenge((String)v.get("username"),((String)v.get("password")).toCharArray(),
                b(v,"salt"),((Number)v.get("iterations")).intValue(),(String)v.get("protocol"),b(v,"B"));
    }
    @Test public void independentlyGeneratedPysrpClientAndServerAgreeIncludingLeadingZeros() throws Exception {
        var fixtures=vectors();assertEquals(4,fixtures.size());
        for(var entry:fixtures.entrySet()) {
            var v=entry.getValue();try(var s=new AppleAuthenticationSrp(b(v,"private"))) {
                assertArrayEquals(entry.getKey(),b(v,"A"),s.publicValue());
                assertArrayEquals(entry.getKey(),b(v,"M1"),challenge(s,v));
                s.verifyServer(b(v,"M2"));assertArrayEquals(b(v,"plaintext"),s.decryptSessionData(b(v,"encrypted")));
            }
        }
        assertEquals(255,b(fixtures.get("leadingA"),"A").length);
        assertEquals(255,b(fixtures.get("leadingB"),"B").length);
    }
    @Test public void noSessionPayloadCanBeReadBeforeServerProofAndForgedProofClosesSession() throws Exception {
        var v=vectors().get("s2k");try(var s=new AppleAuthenticationSrp(b(v,"private"))) {
            challenge(s,v);
            assertThrows(IllegalStateException.class,()->s.decryptSessionData(b(v,"encrypted")));
            var forged=b(v,"M2");forged[0]^=1;
            assertThrows(SecurityException.class,()->s.verifyServer(forged));
            assertThrows(IllegalStateException.class,()->s.verifyServer(b(v,"M2")));
            assertThrows(IllegalStateException.class,()->s.publicValue());
        }
    }
    @Test public void challengeAndServerProofCannotBeReplayed() throws Exception {
        var v=vectors().get("s2k");try(var s=new AppleAuthenticationSrp(b(v,"private"))) {
            challenge(s,v);assertThrows(IllegalStateException.class,()->challenge(s,v));
            assertThrows(IllegalStateException.class,()->s.verifyServer(b(v,"M2")));
        }
        try(var s=new AppleAuthenticationSrp(b(v,"private"))) {
            challenge(s,v);s.verifyServer(b(v,"M2"));
            assertThrows(IllegalStateException.class,()->s.verifyServer(b(v,"M2")));
        }
    }
    @Test public void invalidServerPublicValuesAndWorkFactorsAreRejected() throws Exception {
        var v=vectors().get("s2k");
        for(byte[] server:new byte[][]{new byte[0],new byte[256],new byte[257],
                unsigned(SRP6StandardGroups.rfc5054_2048.getN())}) {
            try(var s=new AppleAuthenticationSrp(b(v,"private"))) {
                assertThrows(IllegalArgumentException.class,()->s.challenge("synthetic@example.invalid","dummy".toCharArray(),b(v,"salt"),2048,"s2k",server));
                assertThrows(IllegalStateException.class,()->s.publicValue());
            }
        }
        for(int rounds:new int[]{0,-1,1_000_001,Integer.MAX_VALUE}) {
            try(var s=new AppleAuthenticationSrp(b(v,"private"))) {
                assertThrows(IllegalArgumentException.class,()->s.challenge("synthetic@example.invalid","dummy".toCharArray(),b(v,"salt"),rounds,"s2k",b(v,"B")));
            }
        }
    }
    @Test public void malformedPasswordEncodingUnknownProtocolsAndBadCiphertextAreRejected() throws Exception {
        var v=vectors().get("s2k");
        try(var s=new AppleAuthenticationSrp(b(v,"private"))) {
            assertThrows(IllegalArgumentException.class,()->s.challenge("synthetic@example.invalid",new char[]{'\ud800'},b(v,"salt"),2048,"s2k",b(v,"B")));
        }
        try(var s=new AppleAuthenticationSrp(b(v,"private"))) {
            assertThrows(IllegalArgumentException.class,()->s.challenge("synthetic@example.invalid","dummy".toCharArray(),b(v,"salt"),2048,"unknown",b(v,"B")));
        }
        try(var s=new AppleAuthenticationSrp(b(v,"private"))) {
            challenge(s,v);s.verifyServer(b(v,"M2"));
            assertThrows(IllegalArgumentException.class,()->s.decryptSessionData(new byte[15]));
            assertThrows(SecurityException.class,()->s.decryptSessionData(new byte[16]));
        }
    }
    private byte[] unsigned(BigInteger n){var b=n.toByteArray();return b[0]==0?Arrays.copyOfRange(b,1,b.length):b;}
}
