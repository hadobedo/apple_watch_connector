package dev.applewatchandroid.bridge;

import android.content.SharedPreferences;
import android.os.Bundle;
import java.util.UUID;
import org.junit.Test;
import static org.junit.Assert.*;
import static org.mockito.Mockito.*;

public final class WatchAccountMonitorTest {
    @Test public void statusReplyStaysInBridgeAndLateDuplicatesAreDropped() {
        var prefs = mock(SharedPreferences.class);
        var editor = mock(SharedPreferences.Editor.class, RETURNS_SELF);
        when(prefs.edit()).thenReturn(editor);
        var monitor = new WatchAccountMonitor(prefs, 1);
        var epoch = UUID.randomUUID();
        var scope = mock(Bundle.class);
        when(scope.getString("epoch")).thenReturn(epoch.toString());
        when(scope.getString("pair")).thenReturn("pair");
        try (var service = mockStatic(OperationalWatchService.class);
                var parser = mockStatic(WatchAccountQuery.class, CALLS_REAL_METHODS);
                var response = new IdsExtensionFrame(epoch, WatchAccountQuery.TOPIC, IdsSocketPairCodec.COMMAND_DATA,
                        -1, null, null, false, 0, 2, new byte[1])) {
            service.when(OperationalWatchService::extensionContext).thenReturn(scope);
            service.when(OperationalWatchService::extensionSupported).thenReturn(true);
            service.when(() -> OperationalWatchService.sendExtension(eq(IdsExtensionFrame.SEND), any()))
                    .thenAnswer(call -> {
                        IdsExtensionFrame outbound = call.getArgument(1);
                        UUID request = WatchAccountQuery.inspect(outbound.payload()).id();
                        parser.when(() -> WatchAccountQuery.inspect(response.payload())).thenReturn(
                                new WatchAccountQuery.Message(request, true, false, WatchAccountQuery.State.SIGNED_IN));
                        assertFalse(monitor.receive(response, "pair"));
                        return true;
                    });
            monitor.read(epoch.toString(), false);
            verify(editor).putString("state", "SIGNED_IN");
            assertFalse(monitor.receive(response, "pair"));
            verify(editor, times(1)).putString("source", "ACCOUNT_LIST");
        }
    }

    @Test public void failedEnqueueDoesNotLockRefreshOutForTheFullInterval() {
        assertFalse(WatchAccountMonitor.mayRead(true, true, 30_000 - 1, true));
        assertTrue(WatchAccountMonitor.mayRead(true, true, 30_000, true));
        assertTrue(WatchAccountMonitor.mayRead(false, false, 30_000, true));
        assertFalse(WatchAccountMonitor.mayRead(true, false, Long.MAX_VALUE, true));
        assertFalse(WatchAccountMonitor.mayRead(true, true, 30_000, false));
        assertTrue(WatchAccountMonitor.failedSource("ACCOUNT_LIST_UNAVAILABLE"));
        assertTrue(WatchAccountMonitor.failedSource("ACCOUNT_LIST_TIMEOUT"));
        assertTrue(WatchAccountMonitor.failedSource("ACCOUNT_LIST_PENDING"));
        assertFalse(WatchAccountMonitor.failedSource("ACCOUNT_LIST"));
        assertFalse(WatchAccountMonitor.failedSource(null));
    }

    @Test public void legacySessionReportsUnsupportedWithoutSendingOrBlocking() {
        var prefs = mock(SharedPreferences.class);
        var monitor = new WatchAccountMonitor(prefs, 1);
        var epoch = UUID.randomUUID();
        var scope = mock(Bundle.class);
        when(scope.getString("epoch")).thenReturn(epoch.toString());
        when(scope.getString("pair")).thenReturn("pair");
        try (var service = mockStatic(OperationalWatchService.class)) {
            service.when(OperationalWatchService::extensionContext).thenReturn(scope);
            service.when(OperationalWatchService::extensionSupported).thenReturn(false);
            assertSame(scope, monitor.read(epoch.toString(), true));
            verify(scope).putString("watchAccountSource", "UNSUPPORTED");
            service.verify(() -> OperationalWatchService.sendExtension(any(), any()), never());
            verify(prefs, never()).edit();
        }
    }
}
