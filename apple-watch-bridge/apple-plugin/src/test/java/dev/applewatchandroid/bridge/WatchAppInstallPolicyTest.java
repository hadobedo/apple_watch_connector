package dev.applewatchandroid.bridge;

import static org.junit.Assert.*;
import org.junit.Test;

public final class WatchAppInstallPolicyTest {
    @Test public void externalCompanionCanReadCertificatesButCannotRequestRevocation() {
        assertTrue(AppleAuthenticationBroker.handles("watchAppCertificates"));
        assertFalse(AppleAuthenticationBroker.handles("watchAppRevokeCertificate"));
    }
}
