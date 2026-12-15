import 'dart:async';

import 'package:flutter/cupertino.dart';
import 'package:flutter/services.dart';
import 'package:provider/provider.dart';

import '../../l10n/strings.dart';
import '../../providers/watch_provider.dart';
import '../../theme/ios_colors.dart';
import '../../widgets/ios_list_section.dart';
import '../../widgets/ios_list_tile.dart';
import '../../widgets/ios_nav_bar.dart';
import '../../widgets/liquid_glass/liquid_glass_tab_bar.dart';

/// Both unlock directions: this phone by the Watch, and the Watch by this phone.
class WatchUnlockScreen extends StatefulWidget {
  const WatchUnlockScreen({super.key});

  @override
  State<WatchUnlockScreen> createState() => _WatchUnlockScreenState();
}

class _WatchUnlockScreenState extends State<WatchUnlockScreen>
    with WidgetsBindingObserver {
  Map<String, dynamic> _state = const {};
  Timer? _setupPoll;
  bool _busy = false;
  bool _failed = false;
  // Set while the Bridge's credential prompt is open, so its result is shown once.
  bool _awaitingPrompt = false;
  String? _promptResult;
  // Set while the Watch shows its passcode prompt for Unlock Watch with this phone.
  bool _watchSetupRunning = false;
  bool _watchSetupFailed = false;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (mounted) _run();
    });
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    if (state == AppLifecycleState.resumed && mounted) _run();
  }

  @override
  void dispose() {
    _setupPoll?.cancel();
    WidgetsBinding.instance.removeObserver(this);
    super.dispose();
  }

  Future<void> _run([String? method, Map<String, dynamic>? arguments]) async {
    if (_busy) return;
    final bridge = context.read<WatchProvider>();
    setState(() {
      _busy = true;
      _failed = false;
    });
    try {
      final result = await bridge.watchUnlockCommand(
        method ?? 'getWatchUnlockStatus',
        arguments,
      );
      if (!mounted) return;
      if (!const {'OK', 'UNAVAILABLE'}.contains(result['status'])) {
        throw PlatformException(code: 'UNAVAILABLE');
      }
      setState(() {
        _state = result;
        if (_awaitingPrompt) {
          _awaitingPrompt = false;
          _promptResult = result['lastPromptResult'] as String?;
        }
        if (method == 'startUnlockWatchWithPhone') {
          _watchSetupRunning = result['status'] == 'OK';
          _watchSetupFailed = false;
        }
        _trackWatchSetup();
      });
    } on PlatformException {
      if (mounted) setState(() => _failed = true);
    } on MissingPluginException {
      if (mounted) setState(() => _failed = true);
    } finally {
      if (mounted) {
        setState(() => _busy = false);
        _scheduleSetupPoll();
      }
    }
  }

  /// Keeps polling while setup runs, even after a failed poll or one that found the screen busy.
  void _scheduleSetupPoll() {
    if (!_watchSetupRunning || (_setupPoll?.isActive ?? false)) return;
    _setupPoll = Timer(const Duration(seconds: 1), () {
      if (mounted) _run();
    });
  }

  void _trackWatchSetup() {
    if (!_watchSetupRunning) return;
    if (_state['unlockWatchEnabled'] == true) {
      _watchSetupRunning = false;
    } else if (_state['unlockWatchSetupPending'] != true) {
      _watchSetupRunning = false;
      _watchSetupFailed = true;
    }
    if (!_watchSetupRunning) _setupPoll?.cancel();
  }

  Future<void> _prompt(String action) async {
    if (_busy) return;
    setState(() {
      _promptResult = null;
      _awaitingPrompt = true;
    });
    final opened = await context.read<WatchProvider>().openWatchUnlockPrompt(
      action,
    );
    if (opened || !mounted) return;
    setState(() => _awaitingPrompt = false);
    final s = Strings.of(context);
    await showCupertinoDialog<void>(
      context: context,
      builder: (context) => CupertinoAlertDialog(
        title: Text(s.bridgeUnavailable),
        content: Text(s.bridgeUnavailableHint),
        actions: [
          CupertinoDialogAction(
            onPressed: () => Navigator.pop(context),
            child: Text(s.ok),
          ),
        ],
      ),
    );
  }

  bool _flag(String key) => _state[key] == true;

  String? _phoneStatus(AppLocalizations s) {
    final result = switch (_promptResult) {
      'ENABLED' => s.unlockEnabled,
      'VERIFIED' => s.unlockVerified,
      'FAILED' => s.unlockCheckFailed,
      'CREDENTIAL' => s.unlockCredentialNeeded,
      'PRIVILEGE' => s.unlockNeedsPrivilege,
      'CONNECT' => s.unlockConnectWatch,
      'RESET_DONE' => s.unlockResetDone,
      _ => null,
    };
    if (result != null) return result;
    if (_state.isEmpty) return null;
    if (!_flag('watchUnlockSupported')) return s.unlockUnsupportedAndroid;
    if (!_phonePrivileged) return s.unlockNeedsPrivilege;
    if (!_flag('watchConnected')) return s.unlockConnectWatch;
    if (!_flag('watchUnlockEnrolled')) return s.unlockEnrollHint;
    if (_flag('watchUnlockEnabled') && _flag('phoneCredentialRequired')) {
      return s.unlockCredentialNeeded;
    }
    return s.unlockEnrolled;
  }

  bool get _phonePrivileged =>
      _flag('watchUnlockSupported') &&
      _flag('androidUnlockPrivilege') &&
      _flag('watchUnlockPermission');

  String? _watchStatus(AppLocalizations s) {
    if (_state.isEmpty) return null;
    if (_watchSetupRunning) return s.unlockWatchEnterPasscode;
    if (_watchSetupFailed) return s.unlockWatchSetupFailed;
    if (!_flag('unlockWatchReady')) return s.unlockWatchConnect;
    return _flag('unlockWatchEnabled') ? s.unlockWatchOn : s.unlockWatchOff;
  }

  @override
  Widget build(BuildContext context) {
    final s = Strings.of(context);
    final bottomClearance = LiquidGlassChromeScope.bottomClearanceOf(context);
    final loaded = _state.isNotEmpty;
    final phoneOn = _flag('watchUnlockEnabled');
    final watchOn = _flag('unlockWatchEnabled');

    return CupertinoPageScaffold(
      backgroundColor: IosColors.systemBackground,
      navigationBar: iosNavigationBar(
        title: s.unlockScreenTitle,
        previousPageTitle: s.myWatch,
      ),
      child: SafeArea(
        bottom: false,
        child: CustomScrollView(
          physics: const BouncingScrollPhysics(
            parent: AlwaysScrollableScrollPhysics(),
          ),
          slivers: [
            CupertinoSliverRefreshControl(onRefresh: () => _run()),
            SliverList.list(
              children: [
                if (_failed)
                  IosListSection(
                    children: [
                      IosListTile(
                        title: s.bridgeUnavailable,
                        subtitle: s.bridgeUnavailableHint,
                        onTap: () => _run(),
                      ),
                    ],
                  ),
                IosListSection(
                  footer: s.unlockWatchWithPhoneDetails,
                  children: [
                    IosListTile(
                      title: s.unlockWatchWithPhone,
                      subtitle: _watchStatus(s),
                      showChevron: false,
                      trailing: CupertinoSwitch(
                        value: watchOn || _watchSetupRunning,
                        onChanged:
                            !loaded ||
                                _busy ||
                                _watchSetupRunning ||
                                !_flag('unlockWatchReady')
                            ? null
                            : (value) => _run(
                                value
                                    ? 'startUnlockWatchWithPhone'
                                    : 'stopUnlockWatchWithPhone',
                              ),
                      ),
                    ),
                  ],
                ),
                IosListSection(
                  footer: s.unlockWatchWhenWornHint,
                  children: [
                    IosListTile(
                      title: s.unlockWatchWhenWorn,
                      showChevron: false,
                      enabled: watchOn,
                      trailing: CupertinoSwitch(
                        value: _flag('unlockWatchWhenWorn'),
                        onChanged: !watchOn || _busy
                            ? null
                            : (value) => _run('setUnlockWatchWhenWorn', {
                                'value': value,
                              }),
                      ),
                    ),
                  ],
                ),
                IosListSection(
                  footer: s.androidWatchUnlockDetails,
                  children: [
                    IosListTile(
                      title: s.androidWatchUnlock,
                      subtitle: _phoneStatus(s),
                      showChevron: false,
                      trailing: CupertinoSwitch(
                        value: phoneOn,
                        onChanged:
                            !loaded || _busy || !(phoneOn || _phonePrivileged)
                            ? null
                            : (value) => value
                                  ? _prompt('enable')
                                  : _run('disableWatchUnlock'),
                      ),
                    ),
                    if (_flag('watchUnlockEnrolled'))
                      IosListTile(
                        title: s.unlockCheckWatch,
                        showChevron: false,
                        isAccentAction: true,
                        enabled: !_busy && _flag('watchUnlockSupported'),
                        onTap: () => _prompt('check'),
                      ),
                  ],
                ),
                if (loaded && _flag('watchUnlockSupported'))
                  IosListSection(
                    children: [
                      IosListTile(
                        title: s.unlockReset,
                        showChevron: false,
                        isDestructive: true,
                        enabled: !_busy,
                        onTap: () => _prompt('reset'),
                      ),
                    ],
                  ),
                SizedBox(height: bottomClearance),
              ],
            ),
          ],
        ),
      ),
    );
  }
}
