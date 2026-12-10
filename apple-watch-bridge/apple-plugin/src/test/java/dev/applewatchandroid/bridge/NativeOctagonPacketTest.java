package dev.applewatchandroid.bridge;

import org.junit.Test;
import java.nio.*;
import java.util.*;
import static org.junit.Assert.*;

public class NativeOctagonPacketTest {
    @SuppressWarnings("unchecked") static Map<String,Object> fixture()throws Exception {
        try(var input=NativeOctagonPacketTest.class.getResourceAsStream("/accounts/octagon-python.json")){return (Map<String,Object>)BoundedJson.decode(input.readAllBytes(),1024*1024);}
    }
    @SuppressWarnings("unchecked") static byte[] bytes(Map<String,Object> fixture,String variant,String field){return HexFormat.of().parseHex((String)((Map<String,Object>)fixture.get(variant)).get(field));}
    static byte[] uncompressed(byte[] encoded) {
        var input=ByteBuffer.wrap(encoded).order(ByteOrder.LITTLE_ENDIAN);
        if(input.getInt()!=0x2d787662)throw new IllegalArgumentException();int length=input.getInt();
        if(length<1||length!=encoded.length-12)throw new IllegalArgumentException();byte[] result=new byte[length];input.get(result);
        if(input.getInt()!=0x24787662)throw new IllegalArgumentException();return result;
    }
    @Test public void nativeEnvelopeAndInitialVersionAreReadWithoutLoggingSessionOrPacket()throws Exception {
        var f=fixture();try(var envelope=NativeOctagonPacket.envelope(HexFormat.of().parseHex((String)f.get("envelope")))) {
            assertEquals(1,envelope.type());assertEquals(UUID.fromString((String)f.get("session")),envelope.session());
            assertArrayEquals(bytes(f,"initial","encoded"),envelope.packet());assertFalse(envelope.toString().contains((String)f.get("session")));
        }
        assertTrue(NativeOctagonPacket.initial(NativeOctagonPacket.uncompressed(bytes(f,"initial","raw")),NativeOctagonPacketTest::uncompressed));
        byte[] wrong=AppleBinaryPropertyList.encode(Map.of("o",Map.of("v","wrong")));
        assertFalse(NativeOctagonPacket.initial(NativeOctagonPacket.uncompressed(wrong),NativeOctagonPacketTest::uncompressed));
        try(var poke=NativeOctagonPacket.envelope(NativeOctagonPacket.poke())){assertEquals(3,poke.type());assertNull(poke.session());}
    }
    @Test public void epochAdvertisesOctagonAndDeclinesSosWithoutAJoinOrVoucher() {
        UUID session=UUID.randomUUID();try(var reply=NativeOctagonPacket.envelope(NativeOctagonPacket.epoch(session,7))) {
            var map=(Map<?,?>)AppleBinaryPropertyList.decode(uncompressed(reply.packet()));var message=AppleKeychainWire.fields((byte[])map.get("o"));
            assertEquals(Set.of(1,5,6),message.keySet());assertEquals(7,AppleKeychainWire.number(AppleKeychainWire.fields(AppleKeychainWire.data(message,1)),1));
            assertEquals(1,AppleKeychainWire.number(AppleKeychainWire.fields(AppleKeychainWire.data(message,5)),1));
            assertEquals(2,AppleKeychainWire.number(AppleKeychainWire.fields(AppleKeychainWire.data(message,6)),1));
        }
        assertThrows(IllegalArgumentException.class,()->NativeOctagonPacket.epoch(session,0));
    }
    @Test public void applicantRequiresPeerHashBothTypedSignaturesAndPairedHardwareIdentity()throws Exception {
        var f=fixture();String model=(String)f.get("model"),serial=(String)f.get("serial");
        for(String variant:List.of("good","large"))try(var applicant=NativeOctagonPacket.applicant(NativeOctagonPacket.uncompressed(bytes(f,variant,"raw")),NativeOctagonPacketTest::uncompressed,model,serial,1)) {
            assertEquals(f.get("peerId"),applicant.peerId);assertEquals(model,applicant.model);assertFalse(applicant.toString().contains((String)f.get("peerId")));
        }
        for(String variant:List.of("badStable","badId"))assertThrows(IllegalArgumentException.class,()->NativeOctagonPacket.applicant(NativeOctagonPacket.uncompressed(bytes(f,variant,"raw")),NativeOctagonPacketTest::uncompressed,model,serial,1));
        byte[] encoded=NativeOctagonPacket.uncompressed(bytes(f,"good","raw"));
        try(var nativeBound=NativeOctagonPacket.applicant(encoded,NativeOctagonPacketTest::uncompressed,null,null,1)){assertEquals(f.get("peerId"),nativeBound.peerId);}
        assertThrows(IllegalArgumentException.class,()->NativeOctagonPacket.applicant(encoded,NativeOctagonPacketTest::uncompressed,"Watch99,99",serial,1));
        assertThrows(IllegalArgumentException.class,()->NativeOctagonPacket.applicant(encoded,NativeOctagonPacketTest::uncompressed,model,"WRONG-SERIAL",1));
        assertThrows(IllegalArgumentException.class,()->NativeOctagonPacket.applicant(encoded,NativeOctagonPacketTest::uncompressed,model,serial,2));
    }
    @Test public void envelopeRejectsWrongTypesAndOversizeAndDiscardsRemoteErrorText() {
        assertThrows(IllegalArgumentException.class,()->NativeOctagonPacket.envelope(new byte[NativeOctagonPacket.MAX+1]));
        assertThrows(IllegalArgumentException.class,()->NativeOctagonPacket.envelope(AppleBinaryPropertyList.encode(Map.of("m","1"))));
        assertThrows(IllegalArgumentException.class,()->NativeOctagonPacket.envelope(AppleBinaryPropertyList.encode(Map.of("m",1L,"session",UUID.randomUUID().toString(),"packet",new byte[5]))));
        try(var error=NativeOctagonPacket.envelope(AppleBinaryPropertyList.encode(Map.of("m",2L,"session",UUID.randomUUID().toString(),"error","synthetic-private-text")))) {
            assertEquals(2,error.type());assertNull(error.packet());assertFalse(error.toString().contains("synthetic-private-text"));
        }
    }
}
