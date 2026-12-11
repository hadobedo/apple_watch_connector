package dev.applewatchandroid.bridge;

import android.content.SharedPreferences;
import android.content.pm.PackageInfo;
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

    @Test public void bridgeBindsPluginOnlyAfterOptInForTheSameSignedInstall() throws Exception {
        var prefs = mock(SharedPreferences.class);
        var editor = mock(SharedPreferences.Editor.class, RETURNS_SELF);
        when(prefs.edit()).thenReturn(editor);
        PackageManager packages = mock(PackageManager.class);
        var info = new PackageInfo();
        info.firstInstallTime = 1234L;
        when(packages.checkSignatures(IdsExtension.BRIDGE, IdsExtension.PACKAGE))
                .thenReturn(PackageManager.SIGNATURE_MATCH);
        when(packages.getPackageInfo(eq(IdsExtension.PACKAGE), nullable(PackageManager.PackageInfoFlags.class)))
                .thenReturn(info);

        // Installed but never registered: no opt-in, no PackageManager work, no binding.
        when(prefs.getLong("enabledInstall", 0)).thenReturn(0L);
        assertFalse(IdsExtensionService.optInValid(prefs, packages, IdsExtension.BRIDGE));
        verifyNoInteractions(packages);

        when(prefs.getLong("enabledInstall", 0)).thenReturn(1234L);
        assertTrue(IdsExtensionService.optInValid(prefs, packages, IdsExtension.BRIDGE));
        verify(editor, never()).remove(any());

        // Reinstalled plugin must opt in again.
        info.firstInstallTime = 5678L;
        assertFalse(IdsExtensionService.optInValid(prefs, packages, IdsExtension.BRIDGE));
        verify(editor).remove("enabledInstall");

        // Uninstalled or re-signed plugin clears the opt-in.
        info.firstInstallTime = 1234L;
        when(packages.checkSignatures(IdsExtension.BRIDGE, IdsExtension.PACKAGE))
                .thenReturn(PackageManager.SIGNATURE_UNKNOWN_PACKAGE);
        assertFalse(IdsExtensionService.optInValid(prefs, packages, IdsExtension.BRIDGE));
        assertEquals(0L, IdsExtensionService.pluginInstall(packages, IdsExtension.BRIDGE));
    }
}
