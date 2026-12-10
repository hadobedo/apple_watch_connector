package dev.applewatchandroid.bridge;

import org.junit.Test;
import java.util.*;
import static org.junit.Assert.*;

public class NativeAnisetteReadTest {
    private static final UUID ID=UUID.fromString("731ab2fa-ae50-48de-9846-d49399cb2a00");
    @Test public void requestsExistingProofOnly() {
        var read=new NativeAnisetteRead();
        assertEquals(Map.of("akid",ID.toString().toUpperCase(Locale.ROOT),"aktyp",0L,"akcmd",1L,"akarg",false),
                AppleBinaryPropertyList.decode(read.begin(ID,1000,0)));
        assertFalse(OperationalCommandPolicy.isAllowed(NativeAnisetteRead.COMMAND));
        assertFalse(OperationalCommandPolicy.isAllowed(NativeAnisetteRead.COMMAND+":erase"));
        assertFalse(OperationalCommandPolicy.isAllowed(NativeAnisetteRead.COMMAND+":provision"));
    }
    @Test public void correlatesValidatedProofWithoutExposingValues() {
        var read=new NativeAnisetteRead();read.begin(ID,1000,0);
        assertNull(read.receive(reply(UUID.randomUUID(),true,proof("AKAnisetteData")),1));
        assertEquals(new NativeAnisetteRead.Status(ID,true,true,false),read.receive(reply(ID,true,proof("AKAnisetteData")),2));
        assertNull(read.receive(reply(ID,true,proof("AKAnisetteData")),3));
    }
    @Test public void rejectsWrongClassMalformedArchivesAndRequestReflection() {
        var read=new NativeAnisetteRead();byte[] request=read.begin(ID,1000,0);
        assertThrows(IllegalArgumentException.class,()->read.receive(request,1));
        assertThrows(IllegalArgumentException.class,()->read.receive(reply(ID,true,proof("UnrelatedObject")),2));
        assertThrows(IllegalArgumentException.class,()->read.receive(reply(ID,true,new byte[0]),3));
        assertThrows(IllegalArgumentException.class,()->read.receive(new byte[64*1024+1],4));
        assertEquals(new NativeAnisetteRead.Status(ID,false,false,true),read.receive(reply(ID,false,null),5));
    }
    @Test public void rejectsOverlapExpiryAndPreviousConnectionReplies() {
        var read=new NativeAnisetteRead();read.begin(ID,1000,0);
        assertThrows(IllegalArgumentException.class,()->read.begin(UUID.randomUUID(),1000,1));
        assertNull(read.receive(reply(ID,true,proof("AKAnisetteData")),1000));
        read.begin(ID,2000,1000);read.reset();
        assertNull(read.receive(reply(ID,true,proof("AKAnisetteData")),1001));
        assertThrows(IllegalArgumentException.class,()->read.begin(ID,60_001,0));
    }
    @Test public void privateCaptureOnlyReceivesTheMatchingProofAndItsBorrowedBytesAreWiped() {
        var read=new NativeAnisetteRead();read.begin(ID,1000,0);
        byte[] expected=proof("AKAnisetteData");var captured=new ArrayList<byte[]>();
        java.util.function.Consumer<byte[]> capture=bytes->{assertArrayEquals(expected,bytes);captured.add(bytes);};
        assertNull(read.receive(reply(UUID.randomUUID(),true,expected),1,capture));assertTrue(captured.isEmpty());
        assertThrows(IllegalArgumentException.class,()->read.receive(reply(ID,true,proof("UnrelatedObject")),2,capture));
        assertTrue(captured.isEmpty());
        assertTrue(read.receive(reply(ID,true,expected),3,capture).proofPresent());assertEquals(1,captured.size());
        assertArrayEquals(new byte[expected.length],captured.get(0));
        assertNull(read.receive(reply(ID,true,expected),4,capture));assertEquals(1,captured.size());
        read.begin(ID,1000,0);assertNull(read.receive(reply(ID,true,expected),1000,capture));assertEquals(1,captured.size());
    }
    private static byte[] reply(UUID request,boolean success,byte[] proof) {
        var map=new HashMap<String,Object>();map.put("akid",UUID.randomUUID().toString());map.put("aktyp",1L);
        map.put("akrid",request.toString());map.put("aksuc",success);
        if(proof!=null)map.put("akret",proof);else map.put("akerd",new byte[]{1});
        return AppleBinaryPropertyList.encode(map);
    }
    private static byte[] proof(String className) {
        // Synthetic values with field names verified against owned watchOS 10 AuthKit/akd.
        return AppleBinaryPropertyList.encode(Map.of("$version",100000L,"$archiver","NSKeyedArchiver",
                "$top",Map.of("root",new AppleBinaryPropertyList.Uid(1)),"$objects",List.of("$null",
                        Map.of("$class",new AppleBinaryPropertyList.Uid(2),"_machineID",new AppleBinaryPropertyList.Uid(3),
                                "_oneTimePassword",new AppleBinaryPropertyList.Uid(4),"_routingInfo",new AppleBinaryPropertyList.Uid(5)),
                        Map.of("$classname",className,"$classes",List.of(className,"NSObject")),"synthetic-machine","synthetic-otp",17106176L)));
    }
}
