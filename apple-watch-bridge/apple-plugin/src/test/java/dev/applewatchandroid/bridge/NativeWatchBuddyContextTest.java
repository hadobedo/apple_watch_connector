package dev.applewatchandroid.bridge;

import org.junit.Test;
import java.util.*;
import static org.junit.Assert.*;

public class NativeWatchBuddyContextTest {
    private static final String PAIR="00000000-0000-4000-8000-000000000001",EPOCH="00000000-0000-4000-8000-000000000002";
    private static final String TARGET="00000000-0000-4000-8000-000000000003",PROOF="00000000-0000-4000-8000-000000000004";
    static final String DEVICE="00000000-0000-4000-8000-000000000005";
    static NativeWatchBuddyContext context(){return context(DEVICE,EPOCH,0,"synthetic-watch-otp");}
    static NativeWatchBuddyContext context(String otp){return context(DEVICE,EPOCH,0,otp);}
    private static Map<String,Object> target(String device,String epoch) {
        return new HashMap<>(Map.of("version",1L,"pair",PAIR,"epoch",epoch,"request",TARGET,"expiresAt",20_000L,
                "fields",Map.of("UDID",device,"productType","Watch5,10"),
                "software",Map.of("systemName","Watch OS","systemVersion","10.1","buildVersion","21S71")));
    }
    private static Map<String,Object> proof(String epoch,String otp) {
        return new HashMap<>(Map.of("version",1L,"pair",PAIR,"epoch",epoch,"request",PROOF,"expiresAt",20_000L,
                "proof",NativeCompanionAnisette.archive(Map.of("X-Apple-I-MD-M","synthetic-watch-machine","X-Apple-I-MD",otp,"X-Apple-I-MD-RINFO","17106176"))));
    }
    private static NativeWatchBuddyContext context(String device,String epoch,long elapsed,String otp) {
        return read(target(device,epoch),proof(epoch,otp),epoch,10_000,elapsed);
    }
    private static NativeWatchBuddyContext read(Map<String,Object> target,Map<String,Object> proof,String epoch,long wall,long elapsed) {
        return NativeWatchBuddyContext.read(AppleBinaryPropertyList.encode(target),AppleBinaryPropertyList.encode(proof),PAIR,epoch,TARGET,PROOF,wall,elapsed);
    }
    @Test public void separatesNativeHttpProofFromClientDataAndNeverFormatsPrivateValues() {
        try(var context=context()) {
            var headers=context.headers(Map.of("X-Apple-I-MD","synthetic-host-otp"),0);
            assertEquals("synthetic-host-otp",headers.get("X-Apple-I-MD"));
            assertEquals("synthetic-watch-otp",headers.get("X-Apple-I-Proxied-MD"));
            assertEquals(DEVICE,headers.get("X-Mme-Proxied-Device-Id"));
            assertEquals("<Watch5,10> <Watch OS;10.1;21S71> <com.apple.AuthKit/1 (com.apple.accountsd/113)>",headers.get("X-MMe-Proxied-Client-Info"));
            var cpd=new HashMap<String,Object>(headers);context.clientData(cpd,0);
            assertEquals(0L,cpd.get("at"));assertEquals(DEVICE,cpd.get("X-Mme-Proxied-Device-Id"));
            assertEquals("synthetic-watch-machine",cpd.get("X-Apple-I-Proxied-MD-M"));
            for(String key:List.of("X-Apple-I-Proxied-MD","X-Apple-I-Proxied-MD-RINFO","X-MMe-Proxied-Client-Info","X-Apple-I-Auth-Type"))assertFalse(cpd.containsKey(key));
            assertFalse(context.toString().contains("synthetic"));assertFalse(context.toString().contains(DEVICE));
        }
    }
    @Test public void rejectsStaleFutureForeignAndMissingSoftwareReads() {
        assertThrows(IllegalArgumentException.class,()->read(target(DEVICE,EPOCH),proof(EPOCH,"synthetic"),EPOCH,20_000,0));
        var target=target(DEVICE,EPOCH);target.put("expiresAt",140_001L);
        assertThrows(IllegalArgumentException.class,()->read(target,proof(EPOCH,"synthetic"),EPOCH,10_000,0));
        target.put("expiresAt",20_000L);target.put("request",PROOF);
        assertThrows(IllegalArgumentException.class,()->read(target,proof(EPOCH,"synthetic"),EPOCH,10_000,0));
        target.put("request",TARGET);target.remove("software");
        assertThrows(IllegalArgumentException.class,()->read(target,proof(EPOCH,"synthetic"),EPOCH,10_000,0));
    }
    @Test public void rejectsMetadataInjectionAndConflictingProofScope() {
        var target=target(DEVICE,EPOCH);target.put("software",Map.of("systemName","Watch OS\r\nInjected: x","systemVersion","10.1","buildVersion","21S71"));
        assertThrows(IllegalArgumentException.class,()->read(target,proof(EPOCH,"synthetic"),EPOCH,10_000,0));
        var proof=proof("00000000-0000-4000-8000-000000000099","synthetic");
        assertThrows(IllegalArgumentException.class,()->read(target(DEVICE,EPOCH),proof,EPOCH,10_000,0));
    }
    @Test public void refreshesProofWithoutRetargetingTheSessionOrChangingItsRequestIdentity() {
        try(var context=context();var next=context("fresh-synthetic-watch-otp")) {
            String request=context.headers(Map.of(),0).get("X-Apple-I-Request-UUID");context.refresh(next,1);
            assertEquals("fresh-synthetic-watch-otp",context.headers(Map.of(),1).get("X-Apple-I-Proxied-MD"));
            assertEquals(request,context.headers(Map.of(),1).get("X-Apple-I-Request-UUID"));
            try(var other=context("00000000-0000-4000-8000-000000000099",EPOCH,0,"synthetic")) {
                assertThrows(IllegalArgumentException.class,()->context.refresh(other,1));
            }
            assertThrows(IllegalStateException.class,()->context.headers(Map.of(),10_000));
            context.close();assertThrows(IllegalStateException.class,()->context.headers(Map.of(),1));
        }
    }
    @Test public void consumesAndWipesThePrivateReadBuffers() {
        byte[] target=AppleBinaryPropertyList.encode(target(DEVICE,EPOCH)),proof=AppleBinaryPropertyList.encode(proof(EPOCH,"synthetic"));
        try(var context=NativeWatchBuddyContext.read(target,proof,PAIR,EPOCH,TARGET,PROOF,10_000,0)) {
            assertArrayEquals(new byte[target.length],target);assertArrayEquals(new byte[proof.length],proof);
        }
    }
}
