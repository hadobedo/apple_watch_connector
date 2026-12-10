import 'dart:async';

import 'package:apple_watch_companion/l10n/generated/app_localizations.dart';
import 'package:apple_watch_companion/providers/watch_connection_provider.dart';
import 'package:apple_watch_companion/screens/my_watch/apple_account_screen.dart';
import 'package:apple_watch_companion/screens/my_watch/apple_plugin_settings.dart';
import 'package:apple_watch_companion/services/watch_bridge_service.dart';
import 'package:flutter/cupertino.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:provider/provider.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  const platform = MethodChannel(
    'dev.applewatchandroid.companion/apple_plugin',
  );
  final messenger =
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;

  tearDown(() => messenger.setMockMethodCallHandler(platform, null));

  Widget settings(ValueChanged<Widget> onPushScreen) => CupertinoApp(
    localizationsDelegates: AppLocalizations.localizationsDelegates,
    supportedLocales: AppLocalizations.supportedLocales,
    home: ApplePluginSettings(onPushScreen: onPushScreen),
  );

  testWidgets('hides Apple services when the plugin is unavailable', (
    tester,
  ) async {
    messenger.setMockMethodCallHandler(platform, (_) async => false);
    await tester.pumpWidget(settings((_) => fail('unexpected route')));
    await tester.pump();
    expect(find.text('Apple Account'), findsNothing);
    expect(find.text('Watch apps'), findsNothing);
    expect(find.text('Find My'), findsNothing);
  });

  testWidgets('shows signed plugin services and opens Apple Account', (
    tester,
  ) async {
    messenger.setMockMethodCallHandler(platform, (_) async => true);
    Widget? opened;
    await tester.pumpWidget(settings((screen) => opened = screen));
    await tester.pump();
    expect(find.text('Watch apps'), findsOneWidget);
    expect(find.text('Find My'), findsOneWidget);
    await tester.tap(find.text('Apple Account'));
    expect(opened, isA<AppleAccountScreen>());
  });

  testWidgets('checks local setup status after sign-in and Watch reconnect', (
    tester,
  ) async {
    final events = StreamController<dynamic>.broadcast();
    final bridge = WatchBridgeService(events: events.stream);
    final connection = WatchConnectionProvider(bridge: bridge);
    final methods = <String>[];
    var connected = false;
    messenger.setMockMethodCallHandler(platform, (call) async {
      methods.add(call.method);
      return {
        'status': switch (call.method) {
          'appleAuthStatus' => 'ANDROID_AUTHENTICATED_WATCH_PENDING',
          'appleAuthWatchStatus' =>
            connected ? 'WATCH_ACCOUNT_SAVED' : 'WATCH_NOT_CONNECTED',
          'appleAuthRecoveryStatus' => 'RECOVERY_DEVICE_REQUIRED',
          _ => fail('Unexpected request'),
        },
      };
    });

    await tester.pumpWidget(
      ChangeNotifierProvider.value(
        value: connection,
        child: const CupertinoApp(
          localizationsDelegates: AppLocalizations.localizationsDelegates,
          supportedLocales: AppLocalizations.supportedLocales,
          home: AppleAccountScreen(),
        ),
      ),
    );
    await tester.pumpAndSettle();
    expect(find.text('Signed in on Android'), findsOneWidget);
    expect(find.text('Connect Watch to check sign-in'), findsOneWidget);
    expect(find.text('Trusted device passcode required'), findsOneWidget);

    connected = true;
    events.add({
      'type': 'connection',
      'data': {'connected': true},
    });
    await tester.pumpAndSettle();
    expect(find.text('Signed in on Watch'), findsOneWidget);
    const statusReads = [
      'appleAuthStatus',
      'appleAuthWatchStatus',
      'appleAuthRecoveryStatus',
    ];
    expect(methods, [...statusReads, ...statusReads]);

    messenger.setMockMethodCallHandler(platform, (_) async => {'status': 'OK'});
    await tester.pumpWidget(const SizedBox());
    connection.dispose();
    bridge.dispose();
    unawaited(events.close());
  });

  testWidgets('keeps a Watch refusal visible during a local status refresh', (
    tester,
  ) async {
    var signIns = 0;
    messenger.setMockMethodCallHandler(platform, (call) async {
      if (call.method == 'appleAuthWatchBuddyStart') signIns++;
      return {
        'status': switch (call.method) {
          'appleAuthStatus' => 'ANDROID_AUTHENTICATED_WATCH_PENDING',
          'appleAuthWatchStatus' => 'WATCH_ACCOUNT_PENDING',
          'appleAuthRecoveryStatus' => 'RECOVERY_AUTH_REQUIRED',
          'appleAuthWatchBuddyStart' => 'WATCH_BUDDY_REFUSED_SRP_INIT_HTTP_403',
          _ => fail('Unexpected request'),
        },
      };
    });
    await tester.pumpWidget(
      const CupertinoApp(
        localizationsDelegates: AppLocalizations.localizationsDelegates,
        supportedLocales: AppLocalizations.supportedLocales,
        home: AppleAccountScreen(),
      ),
    );
    await tester.pumpAndSettle();
    expect(signIns, 0);
    await tester.tap(find.text('Sign in on Watch'));
    await tester.pumpAndSettle();
    expect(find.text('Apple refused Watch sign-in'), findsOneWidget);
    await tester.tap(find.text('Refresh setup status'));
    await tester.pumpAndSettle();
    expect(find.text('Apple refused Watch sign-in'), findsOneWidget);
    expect(signIns, 1);
    messenger.setMockMethodCallHandler(platform, (_) async => {'status': 'OK'});
    await tester.pumpWidget(const SizedBox());
  });
}
