package dev.applewatchandroid.bridge;

import java.io.IOException;
import java.io.StringWriter;
import java.security.KeyPair;
import java.util.*;
import java.util.function.Consumer;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.openssl.jcajce.JcaPEMWriter;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.pkcs.jcajce.JcaPKCS10CertificationRequestBuilder;

/** Small idempotent developer workflow. Never revokes certificates or deletes account resources. */
final class WatchAppProvisioning {
    record Team(String id, String name) { }
    record Result(String bundleIdentifier, byte[] certificate, byte[] profile) { }
    static List<Team> teams(AppleDeveloperPortal portal) throws IOException {
        var result = new ArrayList<Team>();
        for (var team : list(portal.request(AppleDeveloperPortal.Operation.TEAMS, Map.of()), "teams")) {
            String id = text(team, "teamId");
            if (!id.matches("[A-Z0-9]{10}")) throw invalid();
            Object status = team.get("status");
            if (status instanceof String value && !value.equalsIgnoreCase("active")) continue;
            String name = team.get("name") instanceof String value && !value.isBlank() && value.length() <= 255 ? value : "Apple development team";
            result.add(new Team(id, name));
        }
        if (result.size() > 64) throw invalid();
        return List.copyOf(result);
    }

    static Result provision(AppleDeveloperPortal portal, String team, String device, String originalBundle,
                            KeyPair identity, String machine, Runnable beforeCsr, Runnable rejectedCsr, Consumer<String> stage) throws Exception {
        if (!team.matches("[A-Z0-9]{10}") || !device.matches("[A-Fa-f0-9-]{16,128}")) throw invalid();
        String bundle = originalBundle + "." + team.toLowerCase(Locale.ROOT);
        if (bundle.length() > 255) throw invalid();
        stage.accept("REGISTERING_WATCH");
        boolean registered = list(portal.request(AppleDeveloperPortal.Operation.DEVICES, Map.of("teamId", team)), "devices")
                .stream().anyMatch(value -> device.equals(value.get("deviceNumber")) && !"disabled".equalsIgnoreCase(String.valueOf(value.get("status"))));
        if (!registered) portal.request(AppleDeveloperPortal.Operation.ADD_DEVICE,
                Map.of("teamId", team, "name", "Apple Watch via AWC", "deviceNumber", device));
        stage.accept("SIGNING_CERTIFICATE");
        byte[] certificate = matchingCertificate(portal, team, identity);
        if (certificate == null) {
            beforeCsr.run();
            StringWriter writer = new StringWriter();
            var request = new JcaPKCS10CertificationRequestBuilder(new X500Name("CN=AWC Android"), identity.getPublic())
                    .build(new JcaContentSignerBuilder("SHA256withRSA").setProvider(new org.bouncycastle.jce.provider.BouncyCastleProvider()).build(identity.getPrivate()));
            try (var pem = new JcaPEMWriter(writer)) { pem.writeObject(request); }
            try {
                portal.request(AppleDeveloperPortal.Operation.SUBMIT_CSR, Map.of("teamId", team, "csrContent", writer.toString(),
                        "machineName", "AWC Android", "machineId", machine));
            } catch(AppleDeveloperPortal.Failure refused) {
                if(refused.appleCode!=null)rejectedCsr.run();
                // A previous timed-out request can have issued this key's certificate already.
                if(!Long.valueOf(7460).equals(refused.appleCode) || matchingCertificate(portal,team,identity)==null)throw refused;
            }
            certificate = matchingCertificate(portal, team, identity);
            if (certificate == null) throw new IOException("Development certificate is not available yet");
        }
        stage.accept("REGISTERING_APP");
        String app = null;
        for (var value : list(portal.request(AppleDeveloperPortal.Operation.APP_IDS, Map.of("teamId", team)), "appIds")) {
            if (bundle.equals(value.get("identifier"))) { app = text(value, "appIdId");break; }
        }
        if (app == null) {
            var reply = portal.request(AppleDeveloperPortal.Operation.ADD_APP_ID,
                    Map.of("teamId", team, "identifier", bundle, "name", registrationName(originalBundle)));
            app = text(map(reply.get("appId")), "appIdId");
        }
        stage.accept("PROVISIONING_PROFILE");
        var reply = portal.request(AppleDeveloperPortal.Operation.PROFILE, Map.of("teamId", team, "appIdId", app));
        Object encoded = map(reply.get("provisioningProfile")).get("encodedProfile");
        if (!(encoded instanceof byte[] profile) || profile.length == 0 || profile.length > 2 * 1024 * 1024) throw invalid();
        return new Result(bundle, certificate, profile);
    }

    static String registrationName(String originalBundle) {
        String name=("AWC "+originalBundle.replaceAll("[^A-Za-z0-9]", " ")).replaceAll(" +", " ").strip();
        return name.substring(0,Math.min(name.length(),50)).strip();
    }

    private static byte[] matchingCertificate(AppleDeveloperPortal portal, String team, KeyPair identity) throws Exception {
        for (var value : list(portal.request(AppleDeveloperPortal.Operation.CERTIFICATES, Map.of("teamId", team)), "certificates")) {
            if (!(value.get("certContent") instanceof byte[] der)) continue;
            var certificate = AppleProvisioningProfile.certificate(der);
            if (identity.getPublic() instanceof java.security.interfaces.RSAPublicKey expected
                    && certificate.getPublicKey() instanceof java.security.interfaces.RSAPublicKey actual
                    && expected.getModulus().equals(actual.getModulus()) && expected.getPublicExponent().equals(actual.getPublicExponent())
                    && certificate.getNotAfter().getTime() > System.currentTimeMillis()
                    && !"revoked".equalsIgnoreCase(String.valueOf(value.get("status")))) return der;
        }
        return null;
    }
    static List<Map<?,?>> list(Map<?,?> value, String key) throws IOException {
        if (!(value.get(key) instanceof List<?> entries) || entries.size() > 4096) throw invalid();
        var result = new ArrayList<Map<?,?>>();for (Object entry : entries) result.add(map(entry));return result;
    }
    private static Map<?,?> map(Object value) throws IOException { if (!(value instanceof Map<?,?> map)) throw invalid();return map; }
    private static String text(Map<?,?> map, String key) throws IOException {
        if (!(map.get(key) instanceof String value) || value.isBlank() || value.length() > 1024 || value.chars().anyMatch(c -> c < 32 || c == 127)) throw invalid();
        return value;
    }
    private static IOException invalid() { return new IOException("Invalid Apple developer response"); }
}
