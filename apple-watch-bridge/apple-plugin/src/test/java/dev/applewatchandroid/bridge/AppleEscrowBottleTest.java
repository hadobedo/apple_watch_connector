package dev.applewatchandroid.bridge;

import org.junit.Test;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.security.spec.X509EncodedKeySpec;
import java.util.*;
import static org.junit.Assert.*;

public class AppleEscrowBottleTest {
    @SuppressWarnings("unchecked") private List<Map<String,Object>> fixtures()throws Exception {
        try(var input=getClass().getResourceAsStream("/accounts/escrow-bottle-python.json")) {
            return (List<Map<String,Object>>)BoundedJson.decode(input.readAllBytes(),1024*1024);
        }
    }
    private static byte[] bytes(Map<String,Object> f,String key){return HexFormat.of().parseHex((String)f.get(key));}
    private static AppleEscrowBottle.RecoveredPeer open(Map<String,Object> f,String variant) {
        return AppleEscrowBottle.open(bytes(f,variant),bytes(f,"entropy"),List.of("synthetic-wrong-salt",(String)f.get("salt")),
                (String)f.get("bottleId"),(String)f.get("peerId"),bytes(f,"trustedSigningSpki"),bytes(f,"trustedEncryptionSpki"));
    }
    @Test public void independentPythonBottlesVerifyRawSignaturesAndOpenWithThirtyTwoByteNonces()throws Exception {
        for(var f:fixtures())try(var peer=open(f,"good")) {
            assertEquals(f.get("peerId"),peer.peerId());
            assertArrayEquals(bytes(f,"signingPublic"),peer.signingPublic());assertArrayEquals(bytes(f,"encryptionPublic"),peer.encryptionPublic());
            byte[] payload="synthetic-voucher-type:synthetic-content".getBytes(StandardCharsets.UTF_8);
            Signature verifier=Signature.getInstance("SHA384withECDSA");verifier.initVerify(KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(bytes(f,"trustedSigningSpki"))));verifier.update(payload);
            assertTrue(verifier.verify(peer.signSha384(payload)));
            peer.close();assertThrows(IllegalStateException.class,peer::signingPublic);
        }
    }
    @Test public void bothBottleSignaturesAreMandatory()throws Exception {
        for(var f:fixtures())for(String variant:List.of("badEscrowSignature","badSponsorSignature")) {
            var failure=assertThrows(AppleEscrowBottle.Failure.class,()->open(f,variant));
            assertEquals(AppleEscrowBottle.Stage.SIGNATURE,failure.stage);assertNull(failure.getCause());
        }
    }
    @Test public void correctlySignedButUnauthenticatedCiphertextIsRejected()throws Exception {
        for(var f:fixtures()) {
            var failure=assertThrows(AppleEscrowBottle.Failure.class,()->open(f,"badTag"));
            assertEquals(AppleEscrowBottle.Stage.DECRYPTION,failure.stage);
        }
    }
    @Test public void privateHalvesAndDirectoryKeysMustAllAgree()throws Exception {
        for(var f:fixtures())for(String variant:List.of("mismatchedPrivatePair","wrongRecoveredSigning","unsupportedKeyType")) {
            var failure=assertThrows(AppleEscrowBottle.Failure.class,()->open(f,variant));
            assertEquals(AppleEscrowBottle.Stage.PRIVATE_KEY,failure.stage);
        }
    }
    @Test public void unknownPeerWrongBottleAndWrongEntropyCannotProduceASigner()throws Exception {
        for(var f:fixtures()) {
            var peer=assertThrows(AppleEscrowBottle.Failure.class,()->AppleEscrowBottle.open(bytes(f,"good"),bytes(f,"entropy"),List.of((String)f.get("salt")),
                    (String)f.get("bottleId"),"SHA256:synthetic-unknown-peer",bytes(f,"trustedSigningSpki"),bytes(f,"trustedEncryptionSpki")));
            assertEquals(AppleEscrowBottle.Stage.IDENTITY,peer.stage);
            var bottle=assertThrows(AppleEscrowBottle.Failure.class,()->AppleEscrowBottle.open(bytes(f,"good"),bytes(f,"entropy"),List.of((String)f.get("salt")),
                    "synthetic-other-bottle",(String)f.get("peerId"),bytes(f,"trustedSigningSpki"),bytes(f,"trustedEncryptionSpki")));
            assertEquals(AppleEscrowBottle.Stage.IDENTITY,bottle.stage);
            byte[] entropy=bytes(f,"entropy");entropy[0]^=1;
            var key=assertThrows(AppleEscrowBottle.Failure.class,()->AppleEscrowBottle.open(bytes(f,"good"),entropy,List.of((String)f.get("salt")),
                    (String)f.get("bottleId"),(String)f.get("peerId"),bytes(f,"trustedSigningSpki"),bytes(f,"trustedEncryptionSpki")));
            assertEquals(AppleEscrowBottle.Stage.DERIVATION,key.stage);
            assertFalse(key.toString().contains((String)f.get("peerId")));assertNull(key.getCause());
        }
    }
}
