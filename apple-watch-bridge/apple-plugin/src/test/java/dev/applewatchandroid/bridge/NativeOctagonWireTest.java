package dev.applewatchandroid.bridge;

import org.junit.Test;
import java.util.*;
import java.security.SecureRandom;
import static org.junit.Assert.*;

public class NativeOctagonWireTest {
    @Test public void privateRoundTripRetainsPairEpochAndPeerResponseWhileRedactingToString() {
        UUID pair=UUID.randomUUID(),epoch=UUID.randomUUID(),message=UUID.randomUUID(),response=UUID.randomUUID();
        try(var frame=new NativeOctagonWire.Frame(pair,epoch,message,response,true,NativeOctagonPacket.poke());var copy=NativeOctagonWire.command(NativeOctagonWire.command(frame))) {
            assertEquals(pair,copy.pair());assertEquals(epoch,copy.epoch());assertEquals(message,copy.message());assertEquals(response,copy.responseTo());assertTrue(copy.expectsReply());
            assertArrayEquals(frame.payload(),copy.payload());assertFalse(copy.toString().contains(pair.toString()));
            assertFalse(OperationalCommandPolicy.isAllowed(NativeOctagonWire.command(frame)));
            byte[] raw=NativeOctagonWire.encode(frame);assertThrows(IllegalArgumentException.class,()->NativeOctagonWire.decode(Arrays.copyOf(raw,raw.length-1)));
            assertThrows(IllegalArgumentException.class,()->NativeOctagonWire.decode(Arrays.copyOf(raw,raw.length+1)));
        }
    }
    @Test public void onlyOneCanonicalClientUuidCanRequestCorrelatedNativeReply() {
        try(var allocator=new IdsApplicationMessageAllocator(new SecureRandom())) {
            UUID message=UUID.randomUUID(),response=UUID.randomUUID();var metadata=allocator.nextExtension(message,response,true);
            assertEquals(message.toString().toUpperCase(Locale.ROOT),metadata.messageUuid);
            assertEquals(response.toString().toUpperCase(Locale.ROOT),metadata.peerResponseIdentifier);
            assertEquals(IdsSocketPairCodec.FLAG_EXPECTS_PEER_RESPONSE,metadata.flagsWithoutTopic);
            assertThrows(IllegalArgumentException.class,()->allocator.nextExtension(message,response,true));
            var poke=allocator.nextExtension(UUID.randomUUID(),null,false);assertEquals(0,poke.flagsWithoutTopic);assertNull(poke.peerResponseIdentifier);
        }
    }

}
