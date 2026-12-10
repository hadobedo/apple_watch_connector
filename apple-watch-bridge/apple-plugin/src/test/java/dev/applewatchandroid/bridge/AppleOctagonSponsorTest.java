package dev.applewatchandroid.bridge;

import org.junit.Test;
import java.util.*;
import static org.junit.Assert.*;

public class AppleOctagonSponsorTest {
    private static ApplePeerDirectory directory(byte[] peer) {
        var directory=new ApplePeerDirectory();directory.apply(new AppleKeychainWire().data(1,new AppleKeychainWire().data(2,new AppleKeychainWire().data(3,peer).bytes()).bytes()).bytes(),null);directory.markComplete();return directory;
    }
    private static AppleEscrowBottle.RecoveredPeer recovered(Map<String,Object> f) {
        return AppleEscrowBottle.open(AppleRecoveryOptionsTest.bytes(f,"good"),AppleRecoveryOptionsTest.bytes(f,"entropy"),List.of((String)f.get("salt")),(String)f.get("bottleId"),(String)f.get("peerId"),AppleRecoveryOptionsTest.bytes(f,"trustedSigningSpki"),AppleRecoveryOptionsTest.bytes(f,"trustedEncryptionSpki"));
    }
    @Test public void nativeVoucherUsesSecureChannelReasonAndBothExactPeerIdsWithTypedSignature()throws Exception {
        var f=AppleRecoveryOptionsTest.fixture();var watch=NativeOctagonPacketTest.fixture();long[] time={0};UUID session=UUID.randomUUID();
        try(var directory=directory(AppleRecoveryOptionsTest.bytes(f,"fullPeerWire"));var peer=recovered(f);
                var applicant=NativeOctagonPacket.applicant(NativeOctagonPacket.uncompressed(NativeOctagonPacketTest.bytes(watch,"good","raw")),NativeOctagonPacketTest::uncompressed,(String)watch.get("model"),(String)watch.get("serial"),1)) {
            var sponsor=new AppleOctagonSponsor(peer,directory,()->time[0],1000);
            try(var envelope=NativeOctagonPacket.envelope(sponsor.vouch(session,applicant))) {
                var root=(Map<?,?>)AppleBinaryPropertyList.decode(NativeOctagonPacketTest.uncompressed(envelope.packet()));
                var message=AppleKeychainWire.fields((byte[])root.get("o"));var signed=AppleKeychainWire.fields(AppleKeychainWire.data(message,3));
                byte[] raw=AppleKeychainWire.data(signed,1),signature=AppleKeychainWire.data(signed,2);var voucher=AppleKeychainWire.fields(raw);
                assertEquals(4,AppleKeychainWire.number(voucher,1));assertEquals(watch.get("peerId"),AppleRecoveryOptions.utf8(AppleKeychainWire.data(voucher,2),1024));assertEquals(f.get("peerId"),AppleRecoveryOptions.utf8(AppleKeychainWire.data(voucher,3),1024));
                assertTrue(AppleEscrowBottle.verifyTypedInfo("TPPB.Voucher",raw,signature,peer.signingPublic()));assertFalse(AppleEscrowBottle.verifyPermanentInfo(raw,signature,peer.signingPublic()));
            }
            time[0]=1000;assertThrows(SecurityException.class,()->sponsor.vouch(session,applicant));
        }
    }
    @Test public void missingDynamicBadSignatureAndExcludedSponsorNeverAuthorizeAVoucher()throws Exception {
        var f=AppleRecoveryOptionsTest.fixture();
        for(String variant:List.of("peerWire","badDynamicPeerWire","selfExcludedPeerWire"))try(var peer=recovered(f);var directory=directory(AppleRecoveryOptionsTest.bytes(f,variant))) {
            assertThrows(RuntimeException.class,()->new AppleOctagonSponsor(peer,directory,()->0,1000));
        }
    }
    @Test public void anotherTrustedPeersExclusionCannotBeDismissedUsingAnUnrelatedClock()throws Exception {
        var f=AppleRecoveryOptionsTest.fixture();
        try(var peer=recovered(f)) {
            var original=AppleKeychainWire.fields(AppleRecoveryOptionsTest.bytes(f,"fullPeerWire"));
            var signed=AppleKeychainWire.fields(AppleKeychainWire.data(original,2));
            byte[] permanent=AppleKeychainWire.data(signed,1),extra=new AppleKeychainWire().text(99,"second-synthetic-peer").bytes();
            byte[] otherPermanent=Arrays.copyOf(permanent,permanent.length+extra.length);System.arraycopy(extra,0,otherPermanent,permanent.length,extra.length);
            byte[] signature=typed(peer,"TPPB.PeerPermanentInfo",otherPermanent);
            String otherId="SHA256:"+Base64.getEncoder().encodeToString(AppleAuthenticationSrp.hash(otherPermanent,signature));
            byte[] otherSigned=new AppleKeychainWire().data(1,otherPermanent).data(2,signature).bytes();
            byte[] stable=AppleKeychainWire.data(original,3),sponsorDynamic=new AppleKeychainWire().number(1,1000).text(2,peer.peerId()).text(2,otherId).bytes();
            byte[] sponsor=new AppleKeychainWire().text(1,peer.peerId()).data(2,AppleKeychainWire.data(original,2)).data(3,stable).data(4,signedDynamic(peer,sponsorDynamic)).bytes();
            for(boolean excludes:new boolean[]{false,true})try(var directory=new ApplePeerDirectory()) {
                var dynamic=new AppleKeychainWire().number(1,1).text(2,otherId);
                if(excludes)dynamic.text(3,peer.peerId());
                byte[] other=new AppleKeychainWire().text(1,otherId).data(2,otherSigned).data(3,stable).data(4,signedDynamic(peer,dynamic.bytes())).bytes();
                var changes=new AppleKeychainWire().data(2,new AppleKeychainWire().data(3,sponsor).bytes()).data(2,new AppleKeychainWire().data(3,other).bytes());
                directory.apply(new AppleKeychainWire().data(1,changes.bytes()).bytes(),null);directory.markComplete();
                if(excludes)assertThrows(SecurityException.class,()->new AppleOctagonSponsor(peer,directory,()->0,1000));
                else assertEquals(1,new AppleOctagonSponsor(peer,directory,()->0,1000).epoch());
            }
        }
    }
    private static byte[] typed(AppleEscrowBottle.RecoveredPeer peer,String type,byte[] data) {
        byte[] prefix=type.getBytes(java.nio.charset.StandardCharsets.US_ASCII),input=Arrays.copyOf(prefix,prefix.length+data.length);
        System.arraycopy(data,0,input,prefix.length,data.length);return peer.signSha384(input);
    }
    private static byte[] signedDynamic(AppleEscrowBottle.RecoveredPeer peer,byte[] data) {
        return new AppleKeychainWire().data(1,data).data(2,typed(peer,"TPPB.PeerDynamicInfo",data)).bytes();
    }
}
