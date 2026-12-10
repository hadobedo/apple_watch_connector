package dev.applewatchandroid.bridge;

import java.math.BigInteger;
import java.nio.*;
import java.nio.charset.*;
import java.security.*;
import java.util.*;
import javax.crypto.*;
import javax.crypto.spec.*;
import org.bouncycastle.crypto.agreement.srp.SRP6StandardGroups;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.generators.PKCS5S2ParametersGenerator;
import org.bouncycastle.crypto.params.KeyParameter;

/** Apple's SHA-256 SRP-6a variant. No network, persistence, or diagnostic output. */
final class AppleAuthenticationSrp implements AutoCloseable {
    private static final BigInteger N=SRP6StandardGroups.rfc5054_2048.getN(), G=BigInteger.TWO;
    private static final int WIDTH=256;
    private byte[] secret,publicValue,key,serverProof;
    private boolean challenged,verified,closed;

    AppleAuthenticationSrp(SecureRandom random) {
        secret=randomSecret(random);publicValue=unsigned(G.modPow(new BigInteger(1,secret),N));
    }
    // Deterministic private exponent is for independent synthetic protocol fixtures.
    AppleAuthenticationSrp(byte[] exponent) {
        if(exponent==null || exponent.length!=32 || new BigInteger(1,exponent).signum()==0)
            throw new IllegalArgumentException("Invalid SRP private exponent");
        secret=exponent.clone();publicValue=unsigned(G.modPow(new BigInteger(1,secret),N));
    }
    private static byte[] randomSecret(SecureRandom random) {
        Objects.requireNonNull(random);byte[] value=new byte[32];
        do { random.nextBytes(value); } while(new BigInteger(1,value).signum()==0);
        return value;
    }
    byte[] publicValue() { requireOpen();return publicValue.clone(); }

    byte[] challenge(String username,char[] password,byte[] salt,int iterations,String protocol,byte[] serverPublic) {
        byte[] digest=null;
        try {digest=passwordDigest(password);return challengeDigest(username,digest,salt,iterations,protocol,serverPublic);}
        catch(RuntimeException invalid){close();throw invalid;}
        finally {wipe(digest);}
    }
    static byte[] passwordDigest(char[] password) {
        return secretDigest(password,16384);
    }
    static byte[] passwordlessDigest(char[] token) {
        return secretDigest(token,32768);
    }
    private static byte[] secretDigest(char[] password,int max) {
        if(password==null || password.length==0 || password.length>max)throw new IllegalArgumentException("Invalid authentication secret length");
        byte[] bytes=utf8(password);try{return hash(bytes);}finally{wipe(bytes);}
    }
    byte[] challengeDigest(String username,byte[] passwordDigest,byte[] salt,int iterations,String protocol,byte[] serverPublic) {
        requireOpen();
        if(challenged){close();throw new IllegalStateException("SRP challenge already consumed");}
        challenged=true;
        if(username==null || username.isBlank() || username.length()>320 || passwordDigest==null || passwordDigest.length!=32
                || salt==null || salt.length==0 || salt.length>64 || iterations<1 || iterations>1_000_000
                || !("s2k".equals(protocol)||"s2k_fo".equals(protocol))
                || serverPublic==null || serverPublic.length==0 || serverPublic.length>WIDTH) {
            close();throw new IllegalArgumentException("Invalid Apple SRP challenge");
        }
        byte[] hashed=null,stretched=null,identity=null,shared=null,proof=null;
        try {
            BigInteger b=new BigInteger(1,serverPublic);
            if(b.signum()==0 || b.compareTo(N)>=0)throw new IllegalArgumentException("Invalid SRP server public value");
            hashed=passwordDigest.clone();
            if("s2k_fo".equals(protocol)) {byte[] hex=hex(hashed);wipe(hashed);hashed=hex;}
            var kdf=new PKCS5S2ParametersGenerator(new SHA256Digest());kdf.init(hashed,salt,iterations);
            stretched=((KeyParameter)kdf.generateDerivedParameters(256)).getKey();
            identity=hash(new byte[]{':'},stretched);
            BigInteger x=new BigInteger(1,hash(salt,identity));
            BigInteger multiplier=new BigInteger(1,hash(pad(N),pad(G)));
            BigInteger u=new BigInteger(1,hash(pad(new BigInteger(1,publicValue)),pad(b)));
            if(u.signum()==0)throw new IllegalArgumentException("Invalid SRP scrambling parameter");
            BigInteger base=b.subtract(multiplier.multiply(G.modPow(x,N))).mod(N);
            if(base.signum()==0)throw new IllegalArgumentException("Invalid SRP shared-secret base");
            shared=unsigned(base.modPow(new BigInteger(1,secret).add(u.multiply(x)),N));key=hash(shared);
            byte[] xor=hash(pad(N)),gh=hash(pad(G));for(int i=0;i<xor.length;i++)xor[i]^=gh[i];
            proof=hash(xor,hash(username.getBytes(StandardCharsets.UTF_8)),salt,publicValue,unsigned(b),key);
            serverProof=hash(publicValue,proof,key);return proof.clone();
        } catch(RuntimeException invalid) {close();throw invalid;}
        finally {wipe(hashed);wipe(stretched);wipe(identity);wipe(shared);wipe(proof);wipe(secret);secret=null;}
    }

    void verifyServer(byte[] received) {
        requireOpen();
        if(serverProof==null || verified)throw new IllegalStateException("No pending SRP server proof");
        if(received==null || !MessageDigest.isEqual(serverProof,received)) {
            close();throw new SecurityException("Apple SRP server proof rejected");
        }
        verified=true;wipe(serverProof);serverProof=null;
    }
    byte[] decryptSessionData(byte[] encrypted) {
        requireOpen();
        if(!verified)throw new IllegalStateException("Apple server has not been authenticated");
        if(encrypted==null || encrypted.length==0 || encrypted.length>512*1024 || encrypted.length%16!=0)
            throw new IllegalArgumentException("Invalid encrypted Apple session data");
        byte[] aes=null,iv=null;
        try {
            aes=hmac(key,"extra data key:".getBytes(StandardCharsets.US_ASCII));
            iv=Arrays.copyOf(hmac(key,"extra data iv:".getBytes(StandardCharsets.US_ASCII)),16);
            Cipher cipher=Cipher.getInstance("AES/CBC/PKCS5Padding");
            cipher.init(Cipher.DECRYPT_MODE,new SecretKeySpec(aes,"AES"),new IvParameterSpec(iv));
            return cipher.doFinal(encrypted);
        } catch(GeneralSecurityException invalid) {close();throw new SecurityException("Apple session data rejected");}
        finally {wipe(aes);wipe(iv);}
    }
    static byte[] hash(byte[]... values) {
        try {MessageDigest d=MessageDigest.getInstance("SHA-256");for(byte[] v:values)d.update(v);return d.digest();}
        catch(NoSuchAlgorithmException impossible){throw new AssertionError(impossible);}
    }
    static byte[] hmac(byte[] key,byte[] value) {
        try {Mac m=Mac.getInstance("HmacSHA256");m.init(new SecretKeySpec(key,"HmacSHA256"));return m.doFinal(value);}
        catch(GeneralSecurityException impossible){throw new IllegalStateException("HMAC unavailable");}
    }
    private static byte[] utf8(char[] chars) {
        ByteBuffer buffer=null;
        try {
            buffer=StandardCharsets.UTF_8.newEncoder().onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT).encode(CharBuffer.wrap(chars));
            byte[] result=new byte[buffer.remaining()];buffer.get(result);return result;
        } catch(CharacterCodingException invalid){throw new IllegalArgumentException("Invalid password encoding");}
        finally {if(buffer!=null && buffer.hasArray())wipe(buffer.array());}
    }
    private static byte[] hex(byte[] bytes) {
        byte[] result=new byte[bytes.length*2],digits="0123456789abcdef".getBytes(StandardCharsets.US_ASCII);
        for(int i=0;i<bytes.length;i++){result[2*i]=digits[(bytes[i]&255)>>>4];result[2*i+1]=digits[bytes[i]&15];}return result;
    }
    private static byte[] unsigned(BigInteger number) {
        byte[] bytes=number.toByteArray();return bytes[0]==0?Arrays.copyOfRange(bytes,1,bytes.length):bytes;
    }
    private static byte[] pad(BigInteger number) {
        byte[] bytes=unsigned(number),out=new byte[WIDTH];System.arraycopy(bytes,0,out,WIDTH-bytes.length,bytes.length);return out;
    }
    private void requireOpen(){if(closed)throw new IllegalStateException("SRP session closed");}
    static void wipe(byte[] value){if(value!=null)Arrays.fill(value,(byte)0);}
    @Override public void close(){closed=true;wipe(secret);wipe(publicValue);wipe(key);wipe(serverProof);secret=publicValue=key=serverProof=null;}
}
