package dev.applewatchandroid.bridge;

import java.io.IOException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.function.LongSupplier;

/** One temporary same-account login, including 2FA, immediately followed by read-only recovery eligibility. */
final class AppleTrustAuthorization implements AutoCloseable {
    private final String username,accountId;
    private final AppleAuthenticationClient client;
    private final AppleAuthenticationClient.Anisette anisette;
    private final AppleTrustRecoveryRead.Exchange recovery;
    AppleTrustAuthorization(AppleAccountCredentials saved,AppleAuthenticationClient.Anisette anisette,
            AppleAuthenticationClient.Exchange authentication,AppleTrustRecoveryRead.Exchange recovery,
            LongSupplier elapsed,SecureRandom random) {
        username=saved.username();accountId=saved.accountIdentifier();this.anisette=anisette;this.recovery=recovery;
        client=new AppleAuthenticationClient(anisette,authentication,elapsed,random);
    }
    AppleTrustRecoveryRead.Result start(char[] password)throws IOException {
        try{return advance(client.login(username,password));}catch(IOException|RuntimeException failure){close();throw failure;}
    }
    AppleTrustRecoveryRead.Result verify(char[] code)throws IOException {
        try{return advance(client.verifyTrustedDeviceCode(code));}catch(IOException|RuntimeException failure){close();throw failure;}
    }
    void requestCode()throws IOException {
        try{client.requestTrustedDeviceCode();}catch(IOException|RuntimeException failure){close();throw failure;}
    }
    private AppleTrustRecoveryRead.Result advance(AppleAuthenticationClient.State state)throws IOException {
        if(state==AppleAuthenticationClient.State.TWO_FACTOR_REQUIRED)return null;
        if(state!=AppleAuthenticationClient.State.AUTHENTICATED || !accountId.equals(client.accountIdentifier()))
            throw new SecurityException("Temporary authorization account mismatch");
        byte[] encoded=client.accountForStorage();
        try(var fresh=AppleAccountCredentials.decode(encoded)) {
            return AppleTrustRecoveryRead.check(fresh,anisette,recovery);
        }finally{Arrays.fill(encoded,(byte)0);close();}
    }
    public void close(){client.close();}
}
