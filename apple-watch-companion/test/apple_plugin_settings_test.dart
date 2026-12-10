import 'package:apple_watch_companion/l10n/generated/app_localizations.dart';
import 'package:apple_watch_companion/screens/my_watch/apple_account_screen.dart';
import 'package:apple_watch_companion/screens/my_watch/apple_plugin_settings.dart';
import 'package:flutter/cupertino.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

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
}
