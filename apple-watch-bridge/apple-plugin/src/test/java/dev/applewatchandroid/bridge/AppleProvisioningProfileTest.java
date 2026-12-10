package dev.applewatchandroid.bridge;

import static org.junit.Assert.*;
import java.security.*;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.math.BigInteger;
import java.util.*;
import org.bouncycastle.asn1.*;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.*;
import org.bouncycastle.cert.jcajce.*;
import org.bouncycastle.cms.*;
import org.bouncycastle.cms.jcajce.*;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.jcajce.*;
import org.bouncycastle.util.CollectionStore;
import org.junit.*;

public final class AppleProvisioningProfileTest {
    private static final Provider BC=new BouncyCastleProvider();
    private static final Instant NOW=Instant.now();
    private static KeyPair rootKey,intermediateKey,profileKey,developerKey;
    private static X509Certificate root,intermediate,profileSigner,developer;
    private static final String TEAM="TESTTEAM01",BUNDLE="dev.example.probe",DEVICE="0123456789abcdef0123456789abcdef01234567";
    @BeforeClass public static void keys() throws Exception {
        var generator=KeyPairGenerator.getInstance("RSA");generator.initialize(2048);
        rootKey=generator.generateKeyPair();intermediateKey=generator.generateKeyPair();profileKey=generator.generateKeyPair();developerKey=generator.generateKeyPair();
        root=certificate("CN=Synthetic root",rootKey,"CN=Synthetic root",rootKey,true,null);
        intermediate=certificate("CN=Apple iPhone Certification Authority",intermediateKey,"CN=Synthetic root",rootKey,true,"1.2.840.113635.100.6.2.1");
        profileSigner=certificate("CN=Apple iPhone OS Provisioning Profile Signing",profileKey,intermediate.getSubjectX500Principal().getName(),intermediateKey,false,null);
        developer=certificate("CN=Synthetic development,OU="+TEAM,developerKey,intermediate.getSubjectX500Principal().getName(),intermediateKey,false,"1.2.840.113635.100.6.1.2");
    }
    private static X509Certificate certificate(String subject,KeyPair key,String issuer,KeyPair issuerKey,boolean ca,String marker) throws Exception {
        var builder=new JcaX509v3CertificateBuilder(new X500Name(issuer),new BigInteger(120,new SecureRandom()),Date.from(NOW.minusSeconds(60)),Date.from(NOW.plusSeconds(86400)),new X500Name(subject),key.getPublic());
        builder.addExtension(Extension.basicConstraints,true,new BasicConstraints(ca));
        builder.addExtension(Extension.keyUsage,true,new KeyUsage(ca?KeyUsage.keyCertSign|KeyUsage.cRLSign:KeyUsage.digitalSignature));
        if(!ca)builder.addExtension(Extension.extendedKeyUsage,false,new ExtendedKeyUsage(KeyPurposeId.id_kp_codeSigning));
        if(marker!=null)builder.addExtension(new ASN1ObjectIdentifier(marker),true,DERNull.INSTANCE);
        return new JcaX509CertificateConverter().setProvider(BC).getCertificate(builder.build(new JcaContentSignerBuilder("SHA256withRSA").setProvider(BC).build(issuerKey.getPrivate())));
    }
    private static Map<String,Object> profile() throws Exception {
        var values=new LinkedHashMap<String,Object>();values.put("TeamIdentifier",List.of(TEAM));values.put("ProvisionedDevices",List.of(DEVICE));
        values.put("Entitlements",Map.of("application-identifier",TEAM+"."+BUNDLE,"com.apple.developer.team-identifier",TEAM,"get-task-allow",true));
        values.put("ExpirationDate",date(NOW.plusSeconds(3600)));values.put("CreationDate",date(NOW.minusSeconds(10)));values.put("UUID",UUID.randomUUID().toString());
        values.put("DeveloperCertificates",List.of(developer.getEncoded()));return values;
    }
    private static AppleBinaryPropertyList.CocoaDate date(Instant value){return new AppleBinaryPropertyList.CocoaDate(value.toEpochMilli()/1000.0-978307200);}
    private static byte[] cms(Map<String,Object> values,X509Certificate signer,KeyPair identity) throws Exception {
        var builder=new CMSSignedDataGenerator();
        builder.addSignerInfoGenerator(new JcaSignerInfoGeneratorBuilder(new JcaDigestCalculatorProviderBuilder().setProvider(BC).build())
                .build(new JcaContentSignerBuilder("SHA256withRSA").setProvider(BC).build(identity.getPrivate()),signer));
        var converter=new JcaX509CertificateHolder(signer);
        builder.addCertificates(new CollectionStore<>(List.of(converter,new JcaX509CertificateHolder(intermediate))));
        return builder.generate(new CMSProcessableByteArray(AppleBinaryPropertyList.encode(values)),true).getEncoded();
    }
    private static AppleProvisioningProfile.Verified verify(byte[] cms,String device) throws Exception {
        return AppleProvisioningProfile.verify(cms,developer.getEncoded(),developerKey.getPrivate(),TEAM,BUNDLE,device,List.of(root),List.of(intermediate),NOW);
    }
    @Test public void verifiesCmsAndExactProfileScope() throws Exception {
        var values=profile();assertEquals(values.get("UUID"),verify(cms(values,profileSigner,profileKey),DEVICE).uuid());
    }
    @Test public void wrongDeviceAppExpiryOrCertificateAreRejected() throws Exception {
        assertThrows(Exception.class,()->verify(cms(profile(),profileSigner,profileKey),"different-device"));
        for(String key:List.of("ExpirationDate","Entitlements","DeveloperCertificates")) {
            var value=profile();
            value.put(key,switch(key){case "ExpirationDate"->date(NOW.minusSeconds(1));case "Entitlements"->Map.of("application-identifier",TEAM+".*","com.apple.developer.team-identifier",TEAM,"get-task-allow",true);default->List.of(profileSigner.getEncoded());});
            assertThrows(Exception.class,()->verify(cms(value,profileSigner,profileKey),DEVICE));
        }
    }
    @Test public void developerCertificateCannotForgeProvisioningAuthorization() throws Exception {
        assertThrows(Exception.class,()->verify(cms(profile(),developer,developerKey),DEVICE));
        byte[] valid=cms(profile(),profileSigner,profileKey);valid[valid.length-8]^=1;
        assertThrows(Exception.class,()->verify(valid,DEVICE));
        assertThrows(Exception.class,()->AppleProvisioningProfile.verify(cms(profile(),profileSigner,profileKey),developer.getEncoded(),developerKey.getPrivate(),TEAM,BUNDLE,DEVICE,List.of(developer),List.of(intermediate),NOW));
    }
}
