package dev.applewatchandroid.bridge;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.util.*;
import javax.crypto.*;
import javax.crypto.spec.*;
import org.bouncycastle.crypto.digests.SHA384Digest;
import org.bouncycastle.crypto.ec.CustomNamedCurves;
import org.bouncycastle.crypto.generators.HKDFBytesGenerator;
import org.bouncycastle.crypto.params.*;
import org.bouncycastle.crypto.signers.*;
import org.bouncycastle.crypto.util.PublicKeyFactory;
import org.bouncycastle.math.ec.ECPoint;

/** Offline bottled-peer verification. Both signatures, account-derived keys and recovered peer keys must match.
 * Reference: parawanderer/FindMy.py 8ecfae6cb34b29caf0bd8176ee73155ca81415a8 (MIT), bottle.py.
 * See findmy-keychain-NOTICE.txt. No network, persistence, passcodes or diagnostic output. */
final class AppleEscrowBottle {
    enum Stage { FORMAT, IDENTITY, DERIVATION, SIGNATURE, DECRYPTION, PRIVATE_KEY }
    static final class Failure extends SecurityException {
        final Stage stage;
        Failure(Stage stage){super("Escrow bottle rejected during "+stage.name());this.stage=stage;}
    }
    private static final int MAX=512*1024;
    private static final ECDomainParameters DOMAIN=domain();
    private static ECDomainParameters domain(){var p=CustomNamedCurves.getByName("secp384r1");return new ECDomainParameters(p.getCurve(),p.getG(),p.getN(),p.getH());}

    static RecoveredPeer open(byte[] encoded,byte[] entropy,List<String> accountSalts,String expectedBottleId,
            String trustedPeerId,byte[] trustedSigning,byte[] trustedEncryption) {
        Map<Integer,List<Object>> outer=null,inner=null,sealed=null,contents=null,signing=null,encryption=null;
        Derived derived=null;byte[] plaintext=null,signScalar=null,encScalar=null;
        Stage stage=Stage.FORMAT;
        try {
            if(encoded==null||encoded.length<1||encoded.length>MAX||entropy==null||entropy.length<1||entropy.length>1024
                    ||accountSalts==null||accountSalts.isEmpty()||accountSalts.size()>4||expectedBottleId==null||expectedBottleId.isBlank()||expectedBottleId.length()>128
                    ||trustedPeerId==null||trustedPeerId.isBlank()||trustedPeerId.length()>1024)throw rejected();
            ECPoint sponsorSigning=publicPoint(trustedSigning),sponsorEncryption=publicPoint(trustedEncryption);
            outer=AppleKeychainWire.fields(encoded);byte[] wire=AppleKeychainWire.data(outer,2);inner=AppleKeychainWire.fields(wire);
            stage=Stage.IDENTITY;
            if(!matches(inner,2,expectedBottleId)||outer.containsKey(7)&&!matches(outer,7,expectedBottleId))throw rejected();
            if(!matches(outer,6,trustedPeerId)&&!matches(inner,1,trustedPeerId))throw rejected();
            if(!publicPoint(AppleKeychainWire.data(inner,10)).equals(sponsorSigning)||!publicPoint(AppleKeychainWire.data(inner,11)).equals(sponsorEncryption))throw rejected();
            byte[] escrowSigning=AppleKeychainWire.data(inner,8),escrowEncryption=AppleKeychainWire.data(inner,9);
            stage=Stage.DERIVATION;
            ECPoint expectedEscrowSigning=publicPoint(escrowSigning),expectedEscrowEncryption=publicPoint(escrowEncryption);
            Set<String> seen=new HashSet<>();
            for(String salt:accountSalts) {
                if(salt==null||salt.isBlank()||salt.length()>320||!seen.add(salt))continue;
                Derived candidate=derive(entropy,salt);
                if(candidate.signing.equals(expectedEscrowSigning)&&candidate.encryption.equals(expectedEscrowEncryption)){derived=candidate;break;}
                candidate.close();
            }
            if(derived==null)throw rejected();
            if(outer.containsKey(3)&&!publicPoint(AppleKeychainWire.data(outer,3)).equals(derived.signing))throw rejected();
            stage=Stage.SIGNATURE;
            if(!verify(wire,AppleKeychainWire.data(outer,4),derived.signing)||!verify(wire,AppleKeychainWire.data(outer,5),sponsorSigning))throw rejected();
            sealed=AppleKeychainWire.fields(AppleKeychainWire.data(inner,12));byte[] ciphertext=AppleKeychainWire.data(sealed,1),tag=AppleKeychainWire.data(sealed,2),iv=AppleKeychainWire.data(sealed,3);
            stage=Stage.DECRYPTION;
            if(ciphertext.length<1||ciphertext.length>MAX-16||tag.length!=16||iv.length<8||iv.length>128)throw rejected();
            byte[] authenticated=Arrays.copyOf(ciphertext,ciphertext.length+16);System.arraycopy(tag,0,authenticated,ciphertext.length,16);
            try {
                Cipher cipher=Cipher.getInstance("AES/GCM/NoPadding");cipher.init(Cipher.DECRYPT_MODE,new SecretKeySpec(derived.symmetric,"AES"),new GCMParameterSpec(128,iv));plaintext=cipher.doFinal(authenticated);
            }finally{wipe(authenticated);}
            stage=Stage.PRIVATE_KEY;
            contents=AppleKeychainWire.fields(plaintext);signing=AppleKeychainWire.fields(AppleKeychainWire.data(contents,3));encryption=AppleKeychainWire.fields(AppleKeychainWire.data(contents,4));
            if(AppleKeychainWire.number(signing,1)!=1||AppleKeychainWire.number(encryption,1)!=1)throw rejected();
            signScalar=privateScalar(AppleKeychainWire.data(signing,2));encScalar=privateScalar(AppleKeychainWire.data(encryption,2));
            if(!point(signScalar).equals(sponsorSigning)||!point(encScalar).equals(sponsorEncryption))throw rejected();
            return new RecoveredPeer(trustedPeerId,signScalar,encScalar);
        }catch(GeneralSecurityException|IllegalArgumentException|SecurityException failure){throw new Failure(stage);}
        finally {
            if(derived!=null)derived.close();wipe(plaintext);wipe(signScalar);wipe(encScalar);
            for(Object value:List.of(outer==null?Map.of():outer,inner==null?Map.of():inner,sealed==null?Map.of():sealed,contents==null?Map.of():contents,signing==null?Map.of():signing,encryption==null?Map.of():encryption))IdsMessageProtectionIdentity.wipeValues(value);
        }
    }
    private static boolean matches(Map<Integer,List<Object>> fields,int number,String expected) {
        return fields.containsKey(number)&&MessageDigest.isEqual(AppleKeychainWire.data(fields,number),expected.getBytes(StandardCharsets.UTF_8));
    }
    private static final class Derived implements AutoCloseable {
        final byte[] symmetric;final ECPoint signing,encryption;
        Derived(byte[] symmetric,ECPoint signing,ECPoint encryption){this.symmetric=symmetric;this.signing=signing;this.encryption=encryption;}
        public void close(){wipe(symmetric);}
    }
    private static Derived derive(byte[] entropy,String salt) {
        byte[] symmetric=null,signing=null,encryption=null,signScalar=null,encScalar=null;
        try {
            symmetric=hkdf(entropy,salt,"Escrow Symmetric Key",32);signing=hkdf(entropy,salt,"Escrow Signing Private Key",56);encryption=hkdf(entropy,salt,"Escrow Encryption Private Key",56);
            signScalar=extraScalar(signing);encScalar=extraScalar(encryption);
            Derived result=new Derived(symmetric,point(signScalar),point(encScalar));symmetric=null;return result;
        }finally{wipe(symmetric);wipe(signing);wipe(encryption);wipe(signScalar);wipe(encScalar);}
    }
    private static byte[] hkdf(byte[] entropy,String salt,String info,int length) {
        var generator=new HKDFBytesGenerator(new SHA384Digest());generator.init(new HKDFParameters(entropy,salt.getBytes(StandardCharsets.UTF_8),info.getBytes(StandardCharsets.US_ASCII)));
        byte[] output=new byte[length];generator.generateBytes(output,0,length);return output;
    }
    private static byte[] extraScalar(byte[] bytes) {
        BigInteger scalar=new BigInteger(1,bytes).mod(DOMAIN.getN().subtract(BigInteger.ONE)).add(BigInteger.ONE);byte[] encoded=scalar.toByteArray();
        byte[] fixed=new byte[48];int count=Math.min(48,encoded.length);System.arraycopy(encoded,encoded.length-count,fixed,48-count,count);wipe(encoded);return fixed;
    }
    private static ECPoint point(byte[] scalar) {
        if(scalar==null||scalar.length!=48)throw rejected();BigInteger value=new BigInteger(1,scalar);
        if(value.signum()==0||value.compareTo(DOMAIN.getN())>=0)throw rejected();return DOMAIN.getG().multiply(value).normalize();
    }
    private static ECPoint publicPoint(byte[] encoded) {
        try {
            if(encoded==null||encoded.length<1||encoded.length>256)throw rejected();
            ECPoint point;
            if(encoded.length==97&&encoded[0]==4||encoded.length==49&&(encoded[0]==2||encoded[0]==3))point=DOMAIN.getCurve().decodePoint(encoded).normalize();
            else {
                var key=PublicKeyFactory.createKey(encoded);if(!(key instanceof ECPublicKeyParameters ec))throw rejected();
                var params=ec.getParameters();
                if(params==null||!params.getCurve().equals(DOMAIN.getCurve())||!params.getN().equals(DOMAIN.getN())||!params.getG().normalize().equals(DOMAIN.getG().normalize()))throw rejected();point=ec.getQ().normalize();
            }
            if(point.isInfinity()||!point.isValid())throw rejected();return point;
        }catch(java.io.IOException|IllegalArgumentException failure){throw rejected();}
    }
    private static boolean verify(byte[] data,byte[] signature,ECPoint publicKey) {
        if(signature.length<1||signature.length>128)return false;
        var verifier=new DSADigestSigner(new ECDSASigner(),new SHA384Digest());verifier.init(false,new ECPublicKeyParameters(publicKey,DOMAIN));verifier.update(data,0,data.length);
        return verifier.verifySignature(signature);
    }
    static boolean verifyPermanentInfo(byte[] data,byte[] signature,byte[] publicKey) {
        return verifyTypedInfo("TPPB.PeerPermanentInfo",data,signature,publicKey);
    }
    static boolean verifyTypedInfo(String type,byte[] data,byte[] signature,byte[] publicKey) {
        if(data==null||data.length>MAX||signature==null)return false;
        byte[] prefix=type.getBytes(StandardCharsets.US_ASCII),signed=Arrays.copyOf(prefix,prefix.length+data.length);
        System.arraycopy(data,0,signed,prefix.length,data.length);
        try{return verify(signed,signature,publicPoint(publicKey));}catch(SecurityException|IllegalArgumentException failure){return false;}
        finally{wipe(signed);}
    }
    static boolean samePublicKey(byte[] left,byte[] right) {
        try{return publicPoint(left).equals(publicPoint(right));}catch(SecurityException|IllegalArgumentException failure){return false;}
    }
    private static byte[] privateScalar(byte[] encoded) {
        if(encoded.length!=145)throw rejected();
        for(boolean pointFirst:new boolean[]{true,false}) {
            byte[] publicPart=Arrays.copyOfRange(encoded,pointFirst?0:48,pointFirst?97:145);
            byte[] scalar=Arrays.copyOfRange(encoded,pointFirst?97:0,pointFirst?145:48);
            try {
                if(MessageDigest.isEqual(publicPart,point(scalar).getEncoded(false))){byte[] result=scalar;scalar=null;return result;}
            }catch(SecurityException ignored){ }
            finally{wipe(publicPart);wipe(scalar);}
        }
        throw rejected();
    }
    static final class RecoveredPeer implements AutoCloseable {
        private final String peerId;private byte[] signing,encryption;
        private RecoveredPeer(String peerId,byte[] signing,byte[] encryption){this.peerId=peerId;this.signing=signing.clone();this.encryption=encryption.clone();}
        String peerId(){requireOpen();return peerId;}
        byte[] signingPublic(){requireOpen();return point(signing).getEncoded(false);}
        byte[] encryptionPublic(){requireOpen();return point(encryption).getEncoded(false);}
        byte[] signSha384(byte[] data) {
            requireOpen();if(data==null||data.length>MAX)throw rejected();
            var signer=new DSADigestSigner(new ECDSASigner(new HMacDSAKCalculator(new SHA384Digest())),new SHA384Digest());
            signer.init(true,new ECPrivateKeyParameters(new BigInteger(1,signing),DOMAIN));signer.update(data,0,data.length);
            return signer.generateSignature();
        }
        private void requireOpen(){if(signing==null)throw new IllegalStateException("Recovered peer closed");}
        public void close(){wipe(signing);wipe(encryption);signing=encryption=null;}
    }
    private static SecurityException rejected(){return new SecurityException("Escrow bottle rejected");}
    private static void wipe(byte[] bytes){if(bytes!=null)Arrays.fill(bytes,(byte)0);}
}
