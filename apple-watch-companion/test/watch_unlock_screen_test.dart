import 'package:apple_watch_companion/l10n/strings.dart';
import 'package:apple_watch_companion/providers/watch_provider.dart';
import 'package:apple_watch_companion/screens/my_watch/watch_unlock_screen.dart';
import 'package:flutter/cupertino.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:provider/provider.dart';

class _UnlockProvider extends ChangeNotifier implements WatchProvider {
  bool available = false;
  final prompts = <String>[];
  final commands = <String>[];
  Map<String, dynamic> state = {
    'watchUnlockSupported': true,
    'androidUnlockPrivilege': true,
    'watchUnlockPermission': true,
    'watchConnected': true,
    'watchUnlockEnrolled': true,
    'watchUnlockEnabled': false,
    'unlockWatchReady': true,
    'unlockWatchEnabled': false,
    'unlockWatchSetupPending': false,
    'unlockWatchWhenWorn': false,
  };

  @override
  Future<bool> openWatchUnlockPrompt(String action) async {
    prompts.add(action);
    return available;
  }

  @override
  Future<Map<String, dynamic>> watchUnlockCommand(
    String method, [
    Map<String, dynamic>? arguments,
  ]) async {
    commands.add(method);
    switch (method) {
      case 'startUnlockWatchWithPhone':
        state['unlockWatchSetupPending'] = true;
      case 'stopUnlockWatchWithPhone':
        state['unlockWatchEnabled'] = false;
      case 'setUnlockWatchWhenWorn':
        state['unlockWatchWhenWorn'] = arguments?['value'] == true;
    }
    return {...state, 'status': 'OK'};
  }

  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}

Future<_UnlockProvider> _pump(WidgetTester tester, Locale locale) async {
  final provider = _UnlockProvider();
  await tester.pumpWidget(
    ChangeNotifierProvider<WatchProvider>.value(
      value: provider,
      child: CupertinoApp(
        locale: locale,
        localizationsDelegates: AppLocalizations.localizationsDelegates,
        supportedLocales: Strings.supportedLocales,
        home: const WatchUnlockScreen(),
      ),
    ),
  );
  await tester.pumpAndSettle();
  return provider;
}

Finder _switchFor(String title) => find.descendant(
  of: find.ancestor(of: find.text(title), matching: find.byType(Row)).first,
  matching: find.byType(CupertinoSwitch),
);

void main() {
  for (final locale in Strings.supportedLocales) {
    testWidgets(
      'Unlock screen shows both directions in ${locale.languageCode}',
      (tester) async {
        final provider = await _pump(tester, locale);
        final strings = lookupAppLocalizations(locale);
        expect(find.text(strings.unlockWatchWithPhone), findsOneWidget);
        expect(find.text(strings.androidWatchUnlock), findsOneWidget);
        expect(find.text(strings.unlockWatchOff), findsOneWidget);
        expect(find.text(strings.unlockEnrolled), findsOneWidget);
        expect(provider.commands, ['getWatchUnlockStatus']);
      },
    );
  }

  testWidgets('Turning on Watch unlock asks the Watch and waits', (
    tester,
  ) async {
    final provider = await _pump(tester, const Locale('en'));
    final strings = lookupAppLocalizations(const Locale('en'));
    await tester.tap(_switchFor(strings.unlockWatchWithPhone));
    await tester.pump();
    await tester.pump();
    expect(provider.commands.last, 'startUnlockWatchWithPhone');
    expect(find.text(strings.unlockWatchEnterPasscode), findsOneWidget);
    provider.state['unlockWatchEnabled'] = true;
    provider.state['unlockWatchSetupPending'] = false;
    await tester.pump(const Duration(seconds: 1));
    await tester.pumpAndSettle();
    expect(find.text(strings.unlockWatchEnterPasscode), findsNothing);
    expect(
      tester.widget<CupertinoSwitch>(_switchFor(strings.unlockWatchWithPhone)).value,
      isTrue,
    );
    expect(find.text(strings.unlockWatchOn), findsWidgets);
  });

  testWidgets('Watch setup that times out says so', (tester) async {
    final provider = await _pump(tester, const Locale('en'));
    final strings = lookupAppLocalizations(const Locale('en'));
    await tester.tap(_switchFor(strings.unlockWatchWithPhone));
    await tester.pump();
    await tester.pump();
    provider.state['unlockWatchSetupPending'] = false;
    await tester.pump(const Duration(seconds: 1));
    await tester.pumpAndSettle();
    expect(find.text(strings.unlockWatchSetupFailed), findsOneWidget);
  });

  testWidgets('Phone unlock goes through the Bridge credential prompt', (
    tester,
  ) async {
    final provider = await _pump(tester, const Locale('en'));
    final strings = lookupAppLocalizations(const Locale('en'));
    await tester.tap(_switchFor(strings.androidWatchUnlock));
    await tester.pumpAndSettle();
    expect(provider.prompts, ['enable']);
    expect(find.text(strings.bridgeUnavailable), findsOneWidget);
    await tester.tap(find.text(strings.ok));
    await tester.pumpAndSettle();
    provider.available = true;
    await tester.tap(find.text(strings.unlockCheckWatch));
    await tester.pumpAndSettle();
    expect(provider.prompts, ['enable', 'check']);
    expect(find.byType(CupertinoAlertDialog), findsNothing);
  });
}
