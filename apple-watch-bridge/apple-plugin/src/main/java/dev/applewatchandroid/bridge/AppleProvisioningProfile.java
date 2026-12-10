package dev.applewatchandroid.bridge;

import java.io.ByteArrayInputStream;
import java.security.*;
import java.security.cert.*;
import java.security.interfaces.RSAPrivateCrtKey;
import java.time.Instant;
import java.util.*;
import org.bouncycastle.asn1.ASN1InputStream;
import org.bouncycastle.asn1.cms.CMSObjectIdentifiers;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x500.style.BCStyle;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cms.CMSSignedData;
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoVerifierBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

/** Verifies Apple's profile signature and its exact device/team/application authorization. */
final class AppleProvisioningProfile {
    private static final Provider BC = new BouncyCastleProvider();
    record Verified(String uuid, Instant expiry) { }

    static Verified verify(byte[] cms, byte[] developerCertificate, PrivateKey key, String team,
                           String bundle, String device, Collection<X509Certificate> roots,
                           Collection<X509Certificate> intermediates, Instant now) throws Exception {
        if (cms == null || cms.length < 32 || cms.length > 2 * 1024 * 1024) throw invalid();
        try (var asn = new ASN1InputStream(cms)) {
            if (asn.readObject() == null || asn.readObject() != null) throw invalid();
        }
        var signed = new CMSSignedData(cms);
        if (!CMSObjectIdentifiers.data.getId().equals(signed.getSignedContentTypeOID())
                || signed.getSignedContent() == null || signed.getSignerInfos().size() != 1
                || signed.getCertificates().getMatches(null).size() > 64) throw invalid();
        var signer = signed.getSignerInfos().getSigners().iterator().next();
        Collection<X509CertificateHolder> matching = signed.getCertificates().getMatches(signer.getSID());
        if (matching.size() != 1) throw invalid();
        var holder = matching.iterator().next();
        if (!signer.verify(new JcaSimpleSignerInfoVerifierBuilder().setProvider(BC).build(holder))) throw invalid();
        var converter = new JcaX509CertificateConverter().setProvider(BC);
        X509Certificate profileSigner = converter.getCertificate(holder);
        if (!"Apple iPhone OS Provisioning Profile Signing".equals(rdn(profileSigner, BCStyle.CN))
                || !"Apple iPhone Certification Authority".equals(rdn(profileSigner.getIssuerX500Principal().getEncoded(), BCStyle.CN))) throw invalid();
        var certificates = new ArrayList<X509Certificate>(intermediates);
        for (var certificate : signed.getCertificates().getMatches(null)) certificates.add(converter.getCertificate(certificate));
        chain(profileSigner, roots, certificates, now);
        X509Certificate developer = certificate(developerCertificate);
        developer.checkValidity(Date.from(now));
        if (!(key instanceof RSAPrivateCrtKey rsa) || !(developer.getPublicKey() instanceof java.security.interfaces.RSAPublicKey publicKey)
                || !rsa.getModulus().equals(publicKey.getModulus()) || !rsa.getPublicExponent().equals(publicKey.getPublicExponent())
                || !team.equals(rdn(developer, BCStyle.OU))
                || developer.getExtensionValue("1.2.840.113635.100.6.1.2") == null
                || developer.getExtendedKeyUsage() == null || !developer.getExtendedKeyUsage().contains("1.3.6.1.5.5.7.3.3")) throw invalid();
        var developerChain = chain(developer, roots, certificates, now);
        if (((X509Certificate)developerChain.getCertPath().getCertificates().get(1)).getExtensionValue("1.2.840.113635.100.6.2.1") == null) throw invalid();
        if (!(signed.getSignedContent().getContent() instanceof byte[] contents)) throw invalid();
        var profile = AppleAuthenticationPlist.decode(contents);
        Instant expiry=date(profile.get("ExpirationDate")),created=date(profile.get("CreationDate"));
        if (!(profile.get("TeamIdentifier") instanceof List<?> teams) || !teams.equals(List.of(team))
                || !(profile.get("ProvisionedDevices") instanceof List<?> devices) || !devices.contains(device)
                || Boolean.TRUE.equals(profile.get("ProvisionsAllDevices"))
                || !(profile.get("Entitlements") instanceof Map<?,?> entitlements)
                || !Boolean.TRUE.equals(entitlements.get("get-task-allow"))
                || !(team + "." + bundle).equals(entitlements.get("application-identifier"))
                || !team.equals(entitlements.get("com.apple.developer.team-identifier"))
                || expiry == null || !expiry.isAfter(now)
                || created == null || created.isAfter(now.plusSeconds(300))
                || !(profile.get("UUID") instanceof String uuid) || !uuid.matches("[A-Fa-f0-9-]{36}")
                || !(profile.get("DeveloperCertificates") instanceof List<?> allowed)
                || allowed.stream().noneMatch(value -> value instanceof byte[] bytes && MessageDigest.isEqual(bytes, developerCertificate))) throw invalid();
        return new Verified(uuid, expiry);
    }

    private static Instant date(Object value) {
        if(value instanceof Instant instant)return instant;
        if(value instanceof AppleBinaryPropertyList.CocoaDate date && Math.abs(date.secondsSince2001())<1e11)
            return Instant.ofEpochMilli(Math.round((date.secondsSince2001()+978307200)*1000));
        return null;
    }
    static X509Certificate certificate(byte[] der) throws CertificateException {
        return (X509Certificate)CertificateFactory.getInstance("X.509").generateCertificate(new ByteArrayInputStream(der));
    }
    private static PKIXCertPathBuilderResult chain(X509Certificate leaf, Collection<X509Certificate> roots,
                   Collection<X509Certificate> certificates, Instant now) throws Exception {
        var anchors = new HashSet<TrustAnchor>();for (var root : roots) anchors.add(new TrustAnchor(root, null));
        var selector = new X509CertSelector();selector.setCertificate(leaf);
        var parameters = new PKIXBuilderParameters(anchors, selector);parameters.setDate(Date.from(now));
        // Offline chain/signature authorization; revocation remains enforced by the Watch at install.
        parameters.setRevocationEnabled(false);parameters.setMaxPathLength(1);
        parameters.addCertPathChecker(new PKIXCertPathChecker() {
            public void init(boolean forward) { }
            public boolean isForwardCheckingSupported(){return false;}
            public Set<String> getSupportedExtensions(){return Set.of("1.2.840.113635.100.6.1.2","1.2.840.113635.100.6.2.1","1.2.840.113635.100.6.2.2.1");}
            public void check(java.security.cert.Certificate certificate,Collection<String> unresolved) {
                // These Apple marker OIDs are checked explicitly in the profile/developer policies above.
                if(unresolved!=null)unresolved.removeAll(getSupportedExtensions());
            }
        });
        var all = new ArrayList<>(certificates);all.add(leaf);
        parameters.addCertStore(CertStore.getInstance("Collection", new CollectionCertStoreParameters(all)));
        var result = (PKIXCertPathBuilderResult)CertPathBuilder.getInstance("PKIX").build(parameters);
        if (result.getCertPath().getCertificates().size() != 2) throw invalid();
        return result;
    }
    private static String rdn(X509Certificate certificate, org.bouncycastle.asn1.ASN1ObjectIdentifier oid) {
        return rdn(certificate.getSubjectX500Principal().getEncoded(), oid);
    }
    private static String rdn(byte[] name, org.bouncycastle.asn1.ASN1ObjectIdentifier oid) {
        var values = X500Name.getInstance(name).getRDNs(oid);
        return values.length == 1 ? values[0].getFirst().getValue().toString() : "";
    }
    private static GeneralSecurityException invalid() { return new GeneralSecurityException("Apple provisioning authorization failed"); }
}
