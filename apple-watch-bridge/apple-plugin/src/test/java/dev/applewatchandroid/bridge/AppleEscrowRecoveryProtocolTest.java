package dev.applewatchandroid.bridge;

import org.junit.Test;
import java.nio.ByteBuffer;
import java.util.*;
import static org.junit.Assert.*;

public class AppleEscrowRecoveryProtocolTest {
    @SuppressWarnings("unchecked") private List<Map<String,Object>> fixtures()throws Exception {
        try(var input=getClass().getResourceAsStream("/accounts/escrow-recovery-pysrp.json")) {
            return (List<Map<String,Object>>)BoundedJson.decode(input.readAllBytes(),1024*1024);
        }
    }
    private static byte[] bytes(Map<String,Object> fixture,String key){return HexFormat.of().parseHex((String)fixture.get(key));}
    private static char[] passcode(Map<String,Object> fixture){return ((String)fixture.get("passcode")).toCharArray();}
    private static byte[] respond(AppleEscrowRecoveryProtocol client,Map<String,Object> fixture){
        return client.respond((String)fixture.get("dsid"),passcode(fixture),bytes(fixture,"challenge"),(Boolean)fixture.get("club"));
    }
    @Test public void matchesIndependentPysrpAndCipherFixturesIncludingUnicodeAndMinimalPublicValues()throws Exception {
        for(var fixture:fixtures())try(var client=new AppleEscrowRecoveryProtocol(bytes(fixture,"private"))) {
            assertArrayEquals(bytes(fixture,"public"),client.publicValue());
            byte[] challenge=bytes(fixture,"challenge"),before=challenge.clone();
            assertArrayEquals(bytes(fixture,"proof"),client.respond((String)fixture.get("dsid"),passcode(fixture),challenge,(Boolean)fixture.get("club")));
            assertArrayEquals(before,challenge);
            assertArrayEquals(bytes(fixture,"material"),client.finish(bytes(fixture,"response"),passcode(fixture)));
            assertThrows(IllegalStateException.class,client::publicValue);
        }
    }
    @Test public void serverProofMustVerifyBeforeOpeningAnyEncryptedLayer()throws Exception {
        for(var fixture:fixtures())try(var client=new AppleEscrowRecoveryProtocol(bytes(fixture,"private"))) {
            respond(client,fixture);byte[] response=bytes(fixture,"response");int header=(Boolean)fixture.get("club")?40:24;
            response[4+header+4*4+4]^=1;
            assertThrows(SecurityException.class,()->client.finish(response,passcode(fixture)));
            assertThrows(IllegalStateException.class,client::publicValue);
        }
    }
    @Test public void gcmTagIsVerifiedWithTheNativeSixteenByteNonce()throws Exception {
        for(var fixture:fixtures())if(((String)fixture.get("name")).startsWith("gcm"))try(var client=new AppleEscrowRecoveryProtocol(bytes(fixture,"private"))) {
            respond(client,fixture);byte[] response=bytes(fixture,"response");response[response.length-1]^=1;
            assertThrows(SecurityException.class,()->client.finish(response,passcode(fixture)));
        }
    }
    @Test public void unknownCipherVersionIsRejectedWithoutGuessing()throws Exception {
        var fixture=fixtures().get(0);
        try(var client=new AppleEscrowRecoveryProtocol(bytes(fixture,"private"))) {
            respond(client,fixture);byte[] response=bytes(fixture,"response");ByteBuffer.wrap(response).putInt(8,1);
            assertThrows(IllegalArgumentException.class,()->client.finish(response,passcode(fixture)));
            assertThrows(IllegalStateException.class,client::publicValue);
        }
    }
    @Test public void framingRejectsTruncationOverlapsAndInvalidTerminalOffsets()throws Exception {
        for(var fixture:fixtures()) {
            byte[] challenge=bytes(fixture,"challenge");
            for(int length=0;length<challenge.length;length++) {
                byte[] truncated=Arrays.copyOf(challenge,length);
                assertThrows(IllegalArgumentException.class,()->AppleEscrowRecoveryProtocol.parse(truncated,24,3));
            }
            for(int offset:new int[]{28,32,36,40}) {
                byte[] corrupt=challenge.clone();ByteBuffer.wrap(corrupt).putInt(offset,-1);
                assertThrows(IllegalArgumentException.class,()->AppleEscrowRecoveryProtocol.parse(corrupt,24,3));
            }
        }
    }
    @Test public void zeroServerPublicAndMalformedPasscodeCannotCreateAProof()throws Exception {
        var fixture=fixtures().get(0);
        try(var original=AppleEscrowRecoveryProtocol.parse(bytes(fixture,"challenge"),24,3)) {
            byte[] challenge=AppleEscrowRecoveryProtocol.frame(original.header,List.of(original.sections.get(0),original.sections.get(1),new byte[]{0}),new int[3]);
            try(var client=new AppleEscrowRecoveryProtocol(bytes(fixture,"private"))) {
                assertThrows(IllegalArgumentException.class,()->client.respond((String)fixture.get("dsid"),passcode(fixture),challenge,false));
                assertThrows(IllegalStateException.class,client::publicValue);
            }
        }
        try(var client=new AppleEscrowRecoveryProtocol(bytes(fixture,"private"))) {
            var failure=assertThrows(IllegalArgumentException.class,()->client.respond((String)fixture.get("dsid"),new char[]{'\ud800'},bytes(fixture,"challenge"),false));
            assertEquals("Invalid escrow protocol data",failure.getMessage());assertNull(failure.getCause());
        }
    }
    @Test public void sessionsAndProofsAreSingleUse()throws Exception {
        var fixture=fixtures().get(0);
        try(var client=new AppleEscrowRecoveryProtocol(bytes(fixture,"private"))) {
            respond(client,fixture);
            assertThrows(IllegalStateException.class,()->respond(client,fixture));
            assertThrows(IllegalStateException.class,client::publicValue);
        }
        assertThrows(IllegalArgumentException.class,()->new AppleEscrowRecoveryProtocol(new byte[32]));
    }
}
