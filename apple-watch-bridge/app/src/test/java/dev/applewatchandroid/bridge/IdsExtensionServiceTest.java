package dev.applewatchandroid.bridge;

import android.content.pm.PackageManager;
import dev.applewatchandroid.bridge.plugin.IdsExtension;
import org.junit.Test;

import static org.junit.Assert.*;
import static org.mockito.Mockito.*;

public final class IdsExtensionServiceTest {
    @Test public void watchAccountReadsRequireNewEpochOrExplicitRefreshAndRespectCooldown() {
        long minimum = 600_000;
        assertTrue(WatchAccountMonitor.mayRead(false, false, Long.MAX_VALUE));
        assertFalse(WatchAccountMonitor.mayRead(true, false, minimum));
        assertFalse(WatchAccountMonitor.mayRead(true, true, minimum - 1));
        assertFalse(WatchAccountMonitor.mayRead(false, false, minimum - 1));
        assertTrue(WatchAccountMonitor.mayRead(false, false, minimum));
        assertTrue(WatchAccountMonitor.mayRead(true, true, minimum));
    }

    @Test public void onlyInstalledPluginWithMatchingUidAndSignatureIsAuthorized() throws Exception {
        PackageManager packages = mock(PackageManager.class);
        when(packages.getPackageUid(IdsExtension.PACKAGE, 0)).thenReturn(10400);
        when(packages.checkSignatures(IdsExtension.BRIDGE, IdsExtension.PACKAGE))
                .thenReturn(PackageManager.SIGNATURE_MATCH);
        assertTrue(IdsExtensionService.authorizedPlugin(packages, IdsExtension.BRIDGE, 10400));
        assertFalse(IdsExtensionService.authorizedPlugin(packages, IdsExtension.BRIDGE, 10401));

        when(packages.checkSignatures(IdsExtension.BRIDGE, IdsExtension.PACKAGE))
                .thenReturn(PackageManager.SIGNATURE_NO_MATCH);
        assertFalse(IdsExtensionService.authorizedPlugin(packages, IdsExtension.BRIDGE, 10400));

        when(packages.getPackageUid(IdsExtension.PACKAGE, 0)).thenThrow(PackageManager.NameNotFoundException.class);
        assertFalse(IdsExtensionService.authorizedPlugin(packages, IdsExtension.BRIDGE, 10400));
    }

    @Test public void builtInMessagesAndUnrelatedRawStreamsAreOutsidePluginScope() {
        assertFalse(IdsExtensionService.allows(IdsApplicationRoute.HEALTH_SYNC_SERVICE,
                IdsSocketPairCodec.COMMAND_DATA, -1, false));
        assertFalse(IdsExtensionService.allows(NanoRegistryPropertyCodec.CLASS_C_SERVICE,
                IdsSocketPairCodec.COMMAND_PROTOBUF, NanoRegistryPropertyCodec.TYPE_PROPERTIES_CHANGED, true));
        assertFalse(IdsExtensionService.allows("com.apple.private.alloy.companionproxy",
                IdsExtensionFrame.RAW_OPEN, -1, false));
        assertTrue(IdsExtensionService.allows("com.apple.private.alloy.companionproxy",
                IdsExtensionFrame.RAW_OPEN, -1, true));
    }
}
