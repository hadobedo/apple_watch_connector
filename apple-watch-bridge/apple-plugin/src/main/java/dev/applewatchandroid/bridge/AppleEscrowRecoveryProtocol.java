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

/** Offline escrow SRP/framing/cipher protocol. Recovered material still requires bottle/signature validation.
 * Protocol reference: parawanderer/FindMy.py 8ecfae6cb34b29caf0bd8176ee73155ca81415a8 (MIT).
 * See findmy-keychain-NOTICE.txt. No network, passcode persistence or diagnostic output. */
final class AppleEscrowRecoveryProtocol implements AutoCloseable {
    private static final BigInteger N=SRP6StandardGroups.rfc5054_2048.getN(),G=BigInteger.TWO;
    private static final int WIDTH=256,MAX=512*1024,MAX_ITERATIONS=10_000_000;
    private byte[] secret,publicValue,key,serverProof;
    private boolean challenged,closed,club;
    AppleEscrowRecoveryProtocol(SecureRandom random) {
        Objects.requireNonNull(random);secret=new byte[32];
        do{random.nextBytes(secret);}while(new BigInteger(1,secret).signum()==0);
        publicValue=unsigned(G.modPow(new BigInteger(1,secret),N));
    }
    AppleEscrowRecoveryProtocol(byte[] exponent) {
        if(exponent==null||exponent.length!=32||new BigInteger(1,exponent).signum()==0)throw invalid();
        secret=exponent.clone();publicValue=unsigned(G.modPow(new BigInteger(1,secret),N));
    }
    byte[] publicValue(){requireOpen();return publicValue.clone();}
    static byte[] blob(Object value) {
        byte[] bytes;
        if(value instanceof byte[] raw)bytes=raw.clone();
        else if(value instanceof String text&&!text.isBlank()&&text.length()<=MAX*2)bytes=Base64.getDecoder().decode(text.replaceAll("[\\t\\r\\n ]",""));
        else throw invalid();
        if(bytes.length<1||bytes.length>MAX){wipe(bytes);throw invalid();}return bytes;
    }

    /** DSID is the identity returned by srp_init. Unlike GSA, escrow hashes identity and raw passcode. */
    byte[] respond(String dsid,char[] passcode,byte[] challenge,boolean clubTypeOne) {
        requireOpen();if(challenged){close();throw new IllegalStateException("Escrow challenge already consumed");}
        challenged=true;club=clubTypeOne;
        byte[] password=null,identity=null,shared=null,proof=null,xor=null,gh=null;
        try(var frame=parse(challenge,24,3)) {
            if(dsid==null||!dsid.matches("[0-9]{1,32}"))throw invalid();
            byte[] token=frame.sections.get(0),salt=frame.sections.get(1),server=frame.sections.get(2);
            if(token.length<1||token.length>16||salt.length<1||salt.length>128||server.length<1||server.length>WIDTH)throw invalid();
            BigInteger b=new BigInteger(1,server);if(b.signum()==0||b.compareTo(N)>=0)throw invalid();
            password=utf8(passcode);identity=hash(dsid.getBytes(StandardCharsets.UTF_8),new byte[]{':'},password);
            BigInteger x=new BigInteger(1,hash(salt,identity));
            BigInteger multiplier=new BigInteger(1,hash(pad(N),pad(G)));
            BigInteger u=new BigInteger(1,hash(pad(new BigInteger(1,publicValue)),pad(b)));if(u.signum()==0)throw invalid();
            BigInteger base=b.subtract(multiplier.multiply(G.modPow(x,N))).mod(N);if(base.signum()==0)throw invalid();
            shared=unsigned(base.modPow(new BigInteger(1,secret).add(u.multiply(x)),N));key=hash(shared);
            xor=hash(pad(N));gh=hash(pad(G));for(int i=0;i<xor.length;i++)xor[i]^=gh[i];
            proof=hash(xor,hash(dsid.getBytes(StandardCharsets.UTF_8)),salt,publicValue,unsigned(b),key);
            serverProof=hash(publicValue,proof,key);
            ByteBuffer.wrap(frame.header).putInt(165).putInt(club?2:0);
            return frame(frame.header,List.of(token,proof),new int[]{20,0});
        }catch(RuntimeException failure){close();throw failure;}
        finally{wipe(password);wipe(identity);wipe(shared);wipe(proof);wipe(xor);wipe(gh);wipe(secret);secret=null;}
    }

    /** Server proof is verified before either encrypted layer is opened. Single use, including failure. */
    byte[] finish(byte[] response,char[] passcode) {
        requireOpen();if(!challenged)throw new IllegalStateException("No escrow challenge");
        byte[] outer=null,innerKey=null,password=null,plain=null;
        try(var frame=parse(response,club?40:24,3)) {
            if(!MessageDigest.isEqual(serverProof,frame.sections.get(0)))throw new SecurityException("Escrow server proof rejected");
            int version=ByteBuffer.wrap(frame.header).getInt(4);byte[] iv=frame.sections.get(1),ciphertext=frame.sections.get(2);
            if(iv.length!=16)throw invalid();
            if(version==0)outer=cbc(ciphertext,key,iv);
            else if(version==2) {
                if(ciphertext.length<16)throw invalid();
                Cipher cipher=Cipher.getInstance("AES/GCM/NoPadding");cipher.init(Cipher.DECRYPT_MODE,new SecretKeySpec(key,"AES"),new GCMParameterSpec(128,iv));outer=cipher.doFinal(ciphertext);
            }else throw new IllegalArgumentException("Unsupported escrow blob version");
            try(var inner=parse(outer,16,6)) {
                long iterations=Integer.toUnsignedLong(ByteBuffer.wrap(inner.header).getInt(8));
                if(iterations<1||iterations>MAX_ITERATIONS)throw new IllegalArgumentException("Unsupported escrow derivation cost");
                byte[] salt=inner.sections.get(1);if(salt.length<16||salt.length>1024)throw invalid();
                password=utf8(passcode);var kdf=new PKCS5S2ParametersGenerator(new SHA256Digest());kdf.init(password,salt,(int)iterations);
                innerKey=((KeyParameter)kdf.generateDerivedParameters(128)).getKey();
                plain=cbc(inner.sections.get(3),innerKey,Arrays.copyOf(salt,16));
                byte[] material=plain;plain=null;return material;
            }
        }catch(GeneralSecurityException rejected){throw new SecurityException("Escrow encrypted reply rejected");}
        finally{wipe(outer);wipe(innerKey);wipe(password);wipe(plain);close();}
    }
    private static byte[] cbc(byte[] encrypted,byte[] key,byte[] iv)throws GeneralSecurityException {
        if(encrypted.length<16||encrypted.length>MAX||encrypted.length%16!=0)throw invalid();
        Cipher cipher=Cipher.getInstance("AES/CBC/NoPadding");cipher.init(Cipher.DECRYPT_MODE,new SecretKeySpec(key,"AES"),new IvParameterSpec(iv));
        byte[] plain=cipher.doFinal(encrypted);
        int count=plain[plain.length-1]&255;
        if(count>=1&&count<=16) {
            int different=0;for(int i=1;i<=count;i++)different|=(plain[plain.length-i]&255)^count;
            if(different==0){byte[] unpadded=Arrays.copyOf(plain,plain.length-count);wipe(plain);return unpadded;}
        }
        return plain; // Apple also uses unpadded CBC; the enclosing framing/bottle must validate it.
    }

    static final class Frame implements AutoCloseable {
        final byte[] header;final List<byte[]> sections;
        Frame(byte[] header,List<byte[]> sections){this.header=header;this.sections=sections;}
        public void close(){wipe(header);sections.forEach(AppleEscrowRecoveryProtocol::wipe);}
    }
    static Frame parse(byte[] data,int headerLength,int count) {
        if(data==null||data.length>MAX||headerLength<1||headerLength>40||count<1||count>6)throw invalid();
        int offsets=4+headerLength,base=offsets+4*(count+1);
        if(data.length<base||ByteBuffer.wrap(data).getInt()!=data.length)throw invalid();
        ByteBuffer input=ByteBuffer.wrap(data);int prior=input.getInt(offsets);
        if(prior!=0||input.getInt(offsets+4*count)!=data.length-base)throw invalid();
        List<byte[]> sections=new ArrayList<>();byte[] header=Arrays.copyOfRange(data,4,offsets);
        try {
            for(int i=0;i<count;i++) {
                int end=input.getInt(offsets+4*(i+1));
                if(prior<0||end<prior||end>data.length-base||end-prior<4)throw invalid();
                int length=input.getInt(base+prior);if(length<0||length>end-prior-4)throw invalid();
                sections.add(Arrays.copyOfRange(data,base+prior+4,base+prior+4+length));prior=end;
            }
            return new Frame(header,sections);
        }catch(RuntimeException failure){wipe(header);sections.forEach(AppleEscrowRecoveryProtocol::wipe);throw failure;}
    }
    static byte[] frame(byte[] header,List<byte[]> sections,int[] footprints) {
        if(header==null||header.length<1||header.length>40||sections==null||sections.isEmpty()||sections.size()>6||footprints.length!=sections.size())throw invalid();
        int base=4+header.length+4*(sections.size()+1),total=base;int[] sizes=new int[sections.size()];
        for(int i=0;i<sizes.length;i++) {
            byte[] bytes=sections.get(i);if(bytes==null||bytes.length>MAX||footprints[i]<0)throw invalid();
            sizes[i]=footprints[i]==0?bytes.length+4:footprints[i];if(sizes[i]<bytes.length+4||sizes[i]>MAX-total)throw invalid();total+=sizes[i];
        }
        ByteBuffer output=ByteBuffer.allocate(total);output.putInt(total).put(header);int offset=0;
        for(int size:sizes){output.putInt(offset);offset+=size;}output.putInt(offset);
        for(int i=0;i<sizes.length;i++){int end=output.position()+sizes[i];byte[] bytes=sections.get(i);output.putInt(bytes.length).put(bytes);output.position(end);}
        return output.array();
    }
    private static byte[] utf8(char[] chars) {
        if(chars==null||chars.length<1||chars.length>1024)throw invalid();ByteBuffer buffer=null;
        try {
            buffer=StandardCharsets.UTF_8.newEncoder().onMalformedInput(CodingErrorAction.REPORT).onUnmappableCharacter(CodingErrorAction.REPORT).encode(CharBuffer.wrap(chars));
            byte[] bytes=new byte[buffer.remaining()];buffer.get(bytes);return bytes;
        }catch(CharacterCodingException malformed){throw invalid();}
        finally{if(buffer!=null&&buffer.hasArray())wipe(buffer.array());}
    }
    private static byte[] unsigned(BigInteger value){byte[] bytes=value.toByteArray();return bytes[0]==0?Arrays.copyOfRange(bytes,1,bytes.length):bytes;}
    private static byte[] pad(BigInteger value){byte[] bytes=unsigned(value),out=new byte[WIDTH];System.arraycopy(bytes,0,out,WIDTH-bytes.length,bytes.length);return out;}
    private static byte[] hash(byte[]... bytes){return AppleAuthenticationSrp.hash(bytes);}
    private static IllegalArgumentException invalid(){return new IllegalArgumentException("Invalid escrow protocol data");}
    private void requireOpen(){if(closed)throw new IllegalStateException("Escrow session closed");}
    private static void wipe(byte[] bytes){if(bytes!=null)Arrays.fill(bytes,(byte)0);}
    public void close(){closed=true;wipe(secret);wipe(publicValue);wipe(key);wipe(serverProof);secret=publicValue=key=serverProof=null;}
}
