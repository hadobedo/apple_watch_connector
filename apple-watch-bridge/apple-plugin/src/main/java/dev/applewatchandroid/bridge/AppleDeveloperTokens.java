package dev.applewatchandroid.bridge;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import org.bouncycastle.crypto.InvalidCipherTextException;
import org.bouncycastle.crypto.engines.AESEngine;
import org.bouncycastle.crypto.modes.GCMBlockCipher;
import org.bouncycastle.crypto.params.AEADParameters;
import org.bouncycastle.crypto.params.KeyParameter;

/** Developer authorization only; does not register devices, create certificates or change Watch login. */
final class AppleDeveloperTokens {
    static final String SERVICE = "com.apple.gs.xcode.auth";
    // Apparition Claim::after_sign_in, d10e2fd: developer-only claim after Android SRP.
    static final String CLIENT_INFO = "<Mac15,7> <macOS;27.0;26A5378j> <com.apple.AuthKit/1 (com.apple.akd/1.0)>";

    static final class Token implements AutoCloseable {
        private char[] value;
        private final long expiry;
        private Token(String value, long expiry) { this.value = value.toCharArray(); this.expiry = expiry; }
        /** Caller owns and must wipe the returned copy. Never expose it through public IPC. */
        synchronized char[] copyToken() {
            if (value == null) throw new IllegalStateException("Developer token is closed");
            return value.clone();
        }
        long expirySeconds() { return expiry; }
        @Override public synchronized void close() {
            if (value != null) Arrays.fill(value, '\0');
            value = null;
        }
        @Override public String toString() { return "AppleDeveloperToken[REDACTED]"; }
    }

    /** The exchange must resolve its URL bag with the original Android profile before this call. */
    static Token fetch(AppleAccountCredentials account, AppleAuthenticationClient.Anisette anisette,
                       AppleAuthenticationClient.Exchange exchange, long nowSeconds) throws IOException {
        return fetch(account,anisette,exchange,nowSeconds,false);
    }

    /** A Mac-provenance sign-in retains its own model/agent for token issuance. */
    static Token fetchMac(AppleAccountCredentials account, AppleAuthenticationClient.Anisette anisette,
                          AppleAuthenticationClient.Exchange exchange, long nowSeconds) throws IOException {
        return fetch(account,anisette,exchange,nowSeconds,true);
    }

    private static Token fetch(AppleAccountCredentials account, AppleAuthenticationClient.Anisette anisette,
                               AppleAuthenticationClient.Exchange exchange, long nowSeconds,boolean nativeMac) throws IOException {
        if (nowSeconds < 0) throw new IllegalArgumentException("Invalid developer-token clock");
        byte[] stored = account.encode(), checksum = null, body = null, plain = null;
        Map<String, Object> credentials = null, envelope = null, issued = null;
        try {
            credentials = AppleAuthenticationPlist.decode(stored);
            if (!(credentials.get("sk") instanceof byte[] key) || key.length != 32
                    || !(credentials.get("c") instanceof byte[] context) || context.length == 0
                    || !(credentials.get("idmsToken") instanceof String idms) || idms.isBlank())
                throw new IOException("Saved authentication session cannot request developer authorization");
            var deviceHeaders = new LinkedHashMap<>(anisette.headers());
            String clientInfo=nativeMac?macClientInfo(deviceHeaders):CLIENT_INFO;
            deviceHeaders.keySet().removeIf(name -> name.equalsIgnoreCase("X-MMe-Client-Info"));
            deviceHeaders.put("X-MMe-Client-Info", clientInfo);
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(key, "HmacSHA256"));
            mac.update("apptokens".getBytes(StandardCharsets.UTF_8));
            mac.update(account.accountIdentifier().getBytes(StandardCharsets.UTF_8));
            checksum = mac.doFinal(SERVICE.getBytes(StandardCharsets.UTF_8));
            var cpd = new LinkedHashMap<String, Object>();
            cpd.put("icscrec", true); cpd.put("pbe", false); cpd.put("prkgen", true); cpd.put("svct", "iCloud");
            cpd.putAll(deviceHeaders);
            var request = Map.of("app", List.of(SERVICE), "c", context, "checksum", checksum,
                    "cpd", cpd, "o", "apptokens", "u", account.accountIdentifier(), "t", idms);
            body = AppleAuthenticationPlist.encode(Map.of("Header", Map.of("Version", "1.0.1"), "Request", request));
            var headers = new LinkedHashMap<>(deviceHeaders);
            headers.keySet().removeIf(name -> name.equalsIgnoreCase("User-Agent")
                    || name.equalsIgnoreCase("Content-Type") || name.equalsIgnoreCase("Accept"));
            headers.put("User-Agent", anisette.userAgent());
            headers.put("Content-Type", AppleAuthenticationProfile.CONTENT_TYPE);
            headers.put("Accept", "*/*");
            try (var reply = exchange.execute(AppleAuthenticationClient.Endpoint.GSA, headers, body)) {
                try { envelope = AppleAuthenticationPlist.decode(reply.body()); }
                catch (IllegalArgumentException malformed) {
                    throw new AppleAuthenticationClient.Failure(reply.status, null, AppleAuthenticationClient.Operation.APP_TOKENS);
                }
                if (!(envelope.get("Response") instanceof Map<?, ?> response)
                        || !(response.get("Status") instanceof Map<?, ?> status)
                        || !(status.get("ec") instanceof Long code)) throw new IOException("Invalid developer-token response");
                if (code != 0 || reply.status < 200 || reply.status >= 300)
                    throw new AppleAuthenticationClient.Failure(reply.status, code, AppleAuthenticationClient.Operation.APP_TOKENS);
                if (!(response.get("et") instanceof byte[] encrypted)) throw new IOException("Encrypted developer token unavailable");
                plain = decrypt(encrypted, key);
                try { issued = AppleAuthenticationPlist.decode(plain); }
                catch (IllegalArgumentException malformed) { throw new IOException("Invalid developer-token content"); }
                if (!Long.valueOf(200).equals(issued.get("status-code"))
                        || !(issued.get("t") instanceof Map<?, ?> tokens)
                        || !(tokens.get(SERVICE) instanceof Map<?, ?> selected)
                        || !(selected.get("token") instanceof String value) || value.isBlank() || value.length() > 32768
                        || value.chars().anyMatch(c -> c < 32 || c == 127)
                        || !(selected.get("expiry") instanceof Long expiry) || expiry <= nowSeconds)
                    throw new IOException("Requested developer token was not issued or has expired");
                return new Token(value, expiry);
            }
        } catch (GeneralSecurityException invalid) {
            throw new IOException("Developer-token authentication failed", invalid);
        } finally {
            for (byte[] bytes : new byte[][]{stored, checksum, body, plain}) if (bytes != null) Arrays.fill(bytes, (byte) 0);
            IdsMessageProtectionIdentity.wipeValues(credentials);
            IdsMessageProtectionIdentity.wipeValues(envelope);
            IdsMessageProtectionIdentity.wipeValues(issued);
        }
    }

    static String macClientInfo(Map<String,String> headers) throws IOException {
        String value=null;
        for(var entry:headers.entrySet())if(entry.getKey().equalsIgnoreCase("X-MMe-Client-Info")) {
            if(value!=null)throw new IOException("Ambiguous local Mac authentication profile");
            value=entry.getValue();
        }
        if(value==null || !value.startsWith("<Mac") || !value.contains("<macOS;") || value.length()>2048
                || value.indexOf('\r')>=0 || value.indexOf('\n')>=0)throw new IOException("Local Mac authentication profile missing");
        return value;
    }

    private static byte[] decrypt(byte[] encrypted, byte[] key) throws IOException {
        if (encrypted.length < 36 || encrypted.length > 65536
                || encrypted[0] != 'X' || encrypted[1] != 'Y' || encrypted[2] != 'Z')
            throw new IOException("Invalid developer-token ciphertext");
        byte[] iv = Arrays.copyOfRange(encrypted, 3, 19), plain = new byte[encrypted.length - 35];
        boolean verified = false;
        try {
            var cipher = GCMBlockCipher.newInstance(AESEngine.newInstance());
            cipher.init(false, new AEADParameters(new KeyParameter(key), 128, iv, new byte[]{'X', 'Y', 'Z'}));
            int count = cipher.processBytes(encrypted, 19, encrypted.length - 19, plain, 0);
            count += cipher.doFinal(plain, count);
            if (count != plain.length) throw new IOException("Invalid developer-token plaintext length");
            verified = true;
            return plain;
        } catch (InvalidCipherTextException invalid) {
            throw new IOException("Developer-token authentication failed", invalid);
        } finally {
            Arrays.fill(iv, (byte) 0);
            if (!verified) Arrays.fill(plain, (byte) 0);
        }
    }
}
