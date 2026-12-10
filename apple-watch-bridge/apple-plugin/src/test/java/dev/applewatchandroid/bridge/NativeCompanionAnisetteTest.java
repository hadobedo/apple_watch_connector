package dev.applewatchandroid.bridge;

import org.junit.Test;
import java.util.*;
import static org.junit.Assert.*;

public class NativeCompanionAnisetteTest {
    private static final UUID ID=UUID.fromString("00000000-0000-0000-0000-000000000005"),EPOCH=UUID.randomUUID();
    private static byte[] proof(){return NativeCompanionAnisette.archive(Map.of("X-Apple-I-MD-M","synthetic-machine",
            "X-Apple-I-MD","synthetic-otp","X-Apple-I-MD-RINFO","17106176"));}
    private static byte[] request(UUID id,long command) {
        return AppleBinaryPropertyList.encode(Map.of("akid",id.toString(),"aktyp",0L,"akcmd",command,"akarg",true));
    }
    private static NativeCompanionAnisette.Request receive(NativeCompanionAnisette state,UUID id,long now) {
        String ipc=state.receive(request(id,1),now);assertNotNull(ipc);
        return NativeCompanionAnisette.request(ipc.substring(NativeCompanionAnisette.REQUEST.length()));
    }
    @Test public void followsNativeSecureArchiveAndCompletesCorrelatedPeerRead() throws Exception {
        try(var input=getClass().getResourceAsStream("/accounts/companion-anisette-ios17-native.bplist")) {
            assertTrue(NativeAnisetteRead.proof(input.readAllBytes()));
        }
        var state=new NativeCompanionAnisette();state.begin(EPOCH,60_000);
        var request=receive(state,ID,1);assertEquals(ID,request.id());assertEquals(EPOCH,request.epoch());
        var read=new NativeAnisetteRead();read.begin(ID,60_000,0);
        String command=NativeCompanionAnisette.command(request,proof());assertFalse(OperationalCommandPolicy.isAllowed(command));
        byte[] archived;
        try(var parsed=NativeCompanionAnisette.parse(command)) {
            archived=parsed.archive();byte[] reply=state.reply(parsed,2);
            assertEquals(new NativeAnisetteRead.Status(ID,true,true,false),read.receive(reply,3));
            assertThrows(IllegalArgumentException.class,()->state.reply(parsed,4));
        }
        assertArrayEquals(new byte[archived.length],archived);
    }
    @Test public void ignoresRequestsOutsideInstallationAndNeverAcceptsEraseProvisionOrLegacyReads() {
        var state=new NativeCompanionAnisette();assertNull(state.receive(request(ID,1),0));state.begin(EPOCH,60_000);
        for(long command:new long[]{0,2,3,4,5,6})assertNull(state.receive(request(ID,command),0));
        var accepted=receive(state,ID,0);
        assertNull(state.receive(request(ID,1),1));assertNull(state.receive(request(UUID.randomUUID(),1),1));
        try(var parsed=NativeCompanionAnisette.parse(NativeCompanionAnisette.command(accepted,proof()))){state.reply(parsed,2);}
        assertNull(state.receive(request(ID,1),3));state.reset();assertNull(state.receive(request(UUID.randomUUID(),1),4));
    }
    @Test public void rejectsWrongEpochExpiredProofAndRepliesAfterDisconnect() {
        var state=new NativeCompanionAnisette();state.begin(EPOCH,60_000);var accepted=receive(state,ID,0);
        var wrong=new NativeCompanionAnisette.Request(ID,UUID.randomUUID(),accepted.deadline());
        try(var parsed=NativeCompanionAnisette.parse(NativeCompanionAnisette.command(wrong,proof()))) {
            assertThrows(IllegalArgumentException.class,()->state.reply(parsed,1));
        }
        try(var parsed=NativeCompanionAnisette.parse(NativeCompanionAnisette.command(accepted,proof()))) {
            assertThrows(IllegalArgumentException.class,()->state.reply(parsed,20_000));
            state.reset();assertThrows(IllegalArgumentException.class,()->state.reply(parsed,1));
        }
        assertNull(state.receive(request(ID,1),60_000));
    }
    @Test public void boundsRequestsAndRejectsInvalidArchivesWithoutRetainingProofInLedger() throws Exception {
        var state=new NativeCompanionAnisette();state.begin(EPOCH,60_000);
        for(int i=0;i<4;i++) {
            var accepted=receive(state,UUID.randomUUID(),i);
            try(var parsed=NativeCompanionAnisette.parse(NativeCompanionAnisette.command(accepted,proof()))){state.reply(parsed,i);}
        }
        assertNull(state.receive(request(UUID.randomUUID(),1),5));
        assertFalse(OperationalCommandPolicy.isAllowed(NativeCompanionAnisette.REPLY+Base64.getEncoder().encodeToString(new byte[]{1})));
        assertThrows(IllegalArgumentException.class,()->NativeCompanionAnisette.archive(Map.of()));

    }
}
