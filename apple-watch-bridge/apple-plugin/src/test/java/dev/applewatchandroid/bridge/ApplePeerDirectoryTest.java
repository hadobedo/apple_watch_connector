package dev.applewatchandroid.bridge;

import org.junit.Test;
import java.util.*;
import static org.junit.Assert.*;

public class ApplePeerDirectoryTest {
    private static byte[] changes(byte[]... peers) {
        var changes=new AppleKeychainWire().text(1,"synthetic-change-token");
        for(byte[] peer:peers)changes.data(2,new AppleKeychainWire().data(3,peer).bytes());
        return new AppleKeychainWire().data(1,changes.bytes()).bytes();
    }
    @Test public void permanentHashAndTypedSignatureMustBothVerifyBeforeBottleLookup()throws Exception {
        var f=AppleRecoveryOptionsTest.fixture();var options=AppleRecoveryOptions.read(AppleRecoveryOptionsTest.viable(f),AppleRecoveryOptionsTest.listing((String)f.get("bottleId")));
        try(var directory=new ApplePeerDirectory()) {
            var page=directory.apply(changes(AppleRecoveryOptionsTest.bytes(f,"badPeerHashWire"),AppleRecoveryOptionsTest.bytes(f,"badPeerSignatureWire"),AppleRecoveryOptionsTest.bytes(f,"peerWire")),null);
            assertEquals(3,page.changes());assertEquals(1,page.accepted());assertEquals(2,page.rejected());
            assertThrows(IllegalStateException.class,()->directory.forBottle(options.get(0)));
            directory.markComplete();var anchor=directory.forBottle(options.get(0));assertNotNull(anchor);assertEquals(f.get("peerId"),anchor.id);assertEquals(1,anchor.epoch);
        }finally{options.forEach(AppleRecoveryOptions.Option::close);}
    }
    @Test public void aPageWithOnlyUnknownChangesIsNotAnEmptyEndOfFeed() {
        byte[] change=new AppleKeychainWire().data(91,new byte[]{1}).bytes();
        byte[] page=new AppleKeychainWire().data(1,new AppleKeychainWire().text(1,"synthetic-token").data(2,change).bytes()).bytes();
        try(var directory=new ApplePeerDirectory()) {
            var result=directory.apply(page,null);assertEquals(1,result.changes());assertEquals(0,result.accepted());assertEquals("synthetic-token",result.token());
            var end=directory.apply(new AppleKeychainWire().data(1,new byte[0]).bytes(),result.token());assertEquals(0,end.changes());assertEquals(result.token(),end.token());
        }
    }
}
