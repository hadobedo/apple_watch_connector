import 'dart:async';
import 'dart:convert';

import 'package:flutter/cupertino.dart';

import '../../l10n/strings.dart';
import '../../services/apple_plugin_client.dart';
import '../../theme/ios_colors.dart';
import '../../widgets/ios_list_section.dart';
import '../../widgets/ios_list_tile.dart';
import '../../widgets/ios_nav_bar.dart';
import '../../widgets/liquid_glass/liquid_glass_tab_bar.dart';
import 'apple_account_screen.dart';

class WatchAppsScreen extends StatefulWidget {
  const WatchAppsScreen({super.key});
  @override
  State<WatchAppsScreen> createState() => _WatchAppsScreenState();
}

class _WatchAppsScreenState extends State<WatchAppsScreen>
    with WidgetsBindingObserver {
  bool _started = false,
      _busy = false,
      _accountSaved = false,
      _readingInstallation = false,
      _resumed = true;
  String? _message;
  Map<String, dynamic> _installation = const {}, _app = const {};
  List<Map<String, dynamic>> _teams = const [];
  String? _team, _pendingJob;
  Timer? _installPoll;

  @override
  void didChangeDependencies() {
    super.didChangeDependencies();
    if (_started) return;
    _started = true;
    WidgetsBinding.instance.addObserver(this);
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (!mounted) return;
      _readAccount();
      _readInstallation();
      _installPoll = Timer.periodic(
        const Duration(seconds: 1),
        (_) => _readInstallation(),
      );
    });
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    _resumed = state == AppLifecycleState.resumed;
    if (_resumed) _readInstallation();
  }

  @override
  void dispose() {
    _installPoll?.cancel();
    WidgetsBinding.instance.removeObserver(this);
    super.dispose();
  }

  bool get _hasInstallation => _installation['appName'] is String;
  bool get _activeInstallation =>
      _pendingJob != null ||
      (_hasInstallation &&
          !const {
            'INSTALLED',
            'FAILED',
            'CANCELLED',
          }.contains(_installation['status']));
  Future<void> _readInstallation() async {
    if (!mounted || !_resumed || _readingInstallation) return;
    _readingInstallation = true;
    try {
      final value = await ApplePluginClient.watchAppInstallStatus();
      if (!mounted ||
          (_pendingJob != null && value['installJob'] != _pendingJob)) {
        return;
      }
      setState(() {
        _installation = value;
        _pendingJob = null;
      });
    } catch (_) {
      /* Retain the last observation during Binder reconnect. */
    } finally {
      _readingInstallation = false;
    }
  }

  AppLocalizations get _s => Strings.of(context);

  String _failure(Map result) {
    final s = _s;
    final status = result['status'];
    if (const {
      'APPLE_SIGN_IN_REQUIRED',
      'DEVELOPER_SIGN_IN_REQUIRED',
      'ACCOUNT_CONFLICT',
    }.contains(status)) {
      return status == 'ACCOUNT_CONFLICT'
          ? s.applePluginAppsConflict
          : s.applePluginAppsFreshSignIn;
    }
    final code = result['serverCode'];
    if (code == 7460) {
      return s.applePluginCertificateLimit;
    }
    return code == null
        ? s.applePluginStepFailed
        : s.applePluginStepFailedCode('$code');
  }

  Future<void> _readAccount() async {
    if (!mounted || _busy) return;
    setState(() {
      _busy = true;
      _message = null;
    });
    try {
      final status = await ApplePluginClient.appleAuthentication(
        'appleAuthDeveloperStatus',
      );
      if (!mounted) return;
      _accountSaved = status == 'DEVELOPER_AUTHENTICATED';
      if (!_accountSaved) {
        setState(
          () => _message = status == 'ACCOUNT_CONFLICT'
              ? _failure({'status': status})
              : _s.applePluginAppsSignInOnce,
        );
        return;
      }
      final reply = await ApplePluginClient.watchAppOperation(
        'appleAuthDeveloperTeams',
      );
      if (!mounted) return;
      if (reply['status'] != 'DEVELOPER_TEAMS_READY') {
        setState(() {
          _teams = const [];
          _team = null;
          _message = _failure(reply);
        });
        return;
      }
      final decoded = jsonDecode(reply['developerTeams'] as String);
      final teams = (decoded as List)
          .map((e) => Map<String, dynamic>.from(e as Map))
          .toList();
      setState(() {
        _teams = teams;
        _team = teams.length == 1 ? teams.single['id'] as String : null;
        _message = _s.applePluginAppsAccountReady;
      });
    } catch (_) {
      if (mounted) {
        setState(() => _message = _s.applePluginAppsBridgeUnavailable);
      }
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _signIn() async {
    final saved = await Navigator.of(context).push<bool>(
      CupertinoPageRoute(
        builder: (_) => const AppleAccountScreen(signingMode: true),
      ),
    );
    if (mounted && saved == true) await _readAccount();
  }

  Future<void> _choose() async {
    setState(() => _busy = true);
    try {
      final result = await ApplePluginClient.watchAppOperation(
        'chooseWatchApp',
      );
      if (!mounted || result['status'] == 'CANCELLED') return;
      setState(() {
        if (result['status'] == 'APP_READY_FOR_SIGNING') {
          _app = result;
          _message = _s.applePluginAppsReview;
        } else {
          _message = _failure(result);
        }
      });
    } catch (_) {
      if (mounted) {
        setState(() => _message = _s.applePluginAppsPickerFailed);
      }
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _chooseTeam() async {
    final value = await showCupertinoModalPopup<String>(
      context: context,
      builder: (sheet) => CupertinoActionSheet(
        title: Text(Strings.of(context).applePluginDevelopmentTeam),
        actions: _teams
            .map(
              (team) => CupertinoActionSheetAction(
                onPressed: () => Navigator.pop(sheet, team['id']),
                child: Text(team['name'] as String),
              ),
            )
            .toList(),
        cancelButton: CupertinoActionSheetAction(
          onPressed: () => Navigator.pop(sheet),
          child: Text(Strings.of(context).cancel),
        ),
      ),
    );
    if (mounted && value != null) setState(() => _team = value);
  }

  Future<void> _install() async {
    if (_team == null || _app['installJob'] is! String) return;
    setState(() => _busy = true);
    try {
      final result =
          await ApplePluginClient.watchAppOperation('installWatchApp', {
            'installJob': _app['installJob'],
            'teamId': _team,
            'developerModeAcknowledged': true,
          });
      if (!mounted) return;
      setState(() {
        if (result['status'] == 'QUEUED') {
          _pendingJob = _app['installJob'] as String;
          _installation = {
            'status': 'CHECKING_WATCH',
            'appName': _app['appName'],
            'installJob': _pendingJob,
          };
          _app = const {};
        } else {
          _message = result['status'] == 'WATCH_NOT_CONNECTED'
              ? _s.applePluginAppsConnectWatch
              : _failure(result);
        }
      });
      await _readInstallation();
    } catch (_) {
      if (mounted) {
        setState(() => _message = _s.applePluginAppsInstallUnconfirmed);
      }
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _cancel() async {
    try {
      await ApplePluginClient.watchAppOperation('cancelWatchAppInstall', {
        'installJob': _installation['installJob'],
      });
      await _readInstallation();
    } catch (_) {
      if (mounted) {
        setState(() => _message = _s.applePluginAppsCancelUnconfirmed);
      }
    }
  }

  Widget _installationProgress(AppLocalizations s) {
    final phase = _installation['status'];
    final transferring = phase == 'TRANSFERRING_DEVELOPER';
    final sent = _installation['bytesSent'],
        total = _installation['totalBytes'];
    final nativePercent = _installation['installPercent'];
    final int? percent =
        transferring && sent is int && total is int && total > 0
        ? (sent * 100 ~/ total).clamp(0, 100)
        : phase == 'INSTALLING' &&
              nativePercent is int &&
              nativePercent >= 0 &&
              nativePercent <= 100
        ? nativePercent
        : null;
    String withPercent(String message) => percent == null
        ? message
        : s.applePluginInstallPercent(message, percent);
    final message = switch (phase) {
      'TRANSFERRING_DEVELOPER' => withPercent(s.applePluginInstallSending),
      'INSTALLING' => withPercent(s.applePluginInstallInstalling),
      'VERIFYING_INSTALL' => s.applePluginInstallVerifying,
      'INSTALLED' => s.applePluginInstallDone,
      'FAILED' => _failure({
        'status': _installation['code'],
        'serverCode': _installation['serverCode'],
      }),
      'CANCELLED' => s.applePluginInstallCancelled,
      'TRUST_REQUIRED' => s.applePluginInstallTrust,
      'CONNECTING_DEVELOPER' ||
      'DEVELOPER_CONNECTED' ||
      'SIGNED_READY' => s.applePluginInstallConnecting,
      _ => s.applePluginInstallPreparing,
    };
    final rate = _installation['bytesPerSecond'];
    final details = [
      if (transferring && sent is int && total is int)
        [
          s.applePluginInstallBytes(
            (sent / 1000000).toStringAsFixed(2),
            (total / 1000000).toStringAsFixed(2),
          ),
          if (rate is int)
            s.applePluginInstallRate((rate / 1000).toStringAsFixed(1)),
        ].join(' · '),
      if (transferring) s.applePluginInstallBluetoothSlow,
    ];
    return IosListTile(
      key: const Key('watch-app-install-progress'),
      title: _installation['appName'] as String,
      subtitle: [message, ...details].join('\n'),
      showChevron: false,
      trailing: !_activeInstallation
          ? null
          : percent == null
          ? const CupertinoActivityIndicator()
          : CupertinoActivityIndicator.partiallyRevealed(
              progress: percent / 100,
            ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final s = Strings.of(context);
    final bottomClearance = LiquidGlassChromeScope.bottomClearanceOf(context);
    return CupertinoPageScaffold(
      backgroundColor: IosColors.systemBackground,
      navigationBar: iosNavigationBar(
        title: s.applePluginWatchApps,
        previousPageTitle: s.myWatch,
      ),
      child: SafeArea(
        bottom: false,
        child: CustomScrollView(
          physics: const BouncingScrollPhysics(
            parent: AlwaysScrollableScrollPhysics(),
          ),
          slivers: [
            SliverList.list(
              children: [
                IosListSection(
                  header: s.applePluginAccount,
                  footer: _message ?? s.applePluginCheckingAccount,
                  children: [
                    IosListTile(
                      title: _accountSaved
                          ? s.applePluginAccountSaved
                          : s.applePluginSignInWithAccount,
                      subtitle: s.applePluginSharedWithFindMy,
                      icon: CupertinoIcons.person_crop_circle_fill,
                      enabled: !_busy,
                      onTap: _signIn,
                    ),
                    IosListTile(
                      title: s.applePluginRefreshAuthorization,
                      enabled: !_busy && _accountSaved,
                      onTap: _readAccount,
                      showChevron: false,
                      isAccentAction: true,
                      trailing: _busy
                          ? const CupertinoActivityIndicator()
                          : null,
                    ),
                  ],
                ),
                if (_hasInstallation)
                  IosListSection(
                    header: s.applePluginInstallation,
                    children: [
                      _installationProgress(s),
                      if (_installation['status'] == 'FAILED' &&
                          const {
                            'APPLE_SIGN_IN_REQUIRED',
                            'DEVELOPER_SIGN_IN_REQUIRED',
                            'ACCOUNT_CONFLICT',
                          }.contains(_installation['code']))
                        IosListTile(
                          title: s.applePluginRefreshAccount,
                          onTap: _signIn,
                        ),
                      if (const {
                            'TRANSFERRING_DEVELOPER',
                            'INSTALLING',
                            'VERIFYING_INSTALL',
                          }.contains(_installation['status']) &&
                          _installation['installJob'] is String)
                        IosListTile(
                          title: s.applePluginCancelInstallation,
                          isDestructive: true,
                          showChevron: false,
                          onTap: _cancel,
                        ),
                    ],
                  ),
                IosListSection(
                  header: s.applePluginInstallApp,
                  footer: s.applePluginInstallAppFooter,
                  children: [
                    IosListTile(
                      title: s.applePluginChooseIpa,
                      subtitle: s.applePluginImportPrivateCopy,
                      icon: CupertinoIcons.doc_fill,
                      iconBackgroundColor: IosColors.systemIndigo,
                      enabled: _accountSaved && !_busy && !_activeInstallation,
                      onTap: _choose,
                    ),
                    IosListTile(
                      title: s.applePluginDevelopmentTeam,
                      trailingText: _team == null
                          ? s.applePluginChooseTeam
                          : _teams.firstWhere((t) => t['id'] == _team)['name']
                                as String,
                      enabled:
                          !_busy && !_activeInstallation && _teams.isNotEmpty,
                      onTap: _chooseTeam,
                    ),
                    if (_app.isNotEmpty) ...[
                      IosListTile(
                        title: _app['appName'] as String,
                        subtitle:
                            '${_app['bundleIdentifier']}\n'
                            '${s.applePluginRequiresWatchOs('${_app['minimumWatchOs']}')}',
                        showChevron: false,
                      ),
                      IosListTile(
                        title: s.applePluginSignInstall,
                        showChevron: false,
                        isAccentAction: true,
                        enabled:
                            !_busy && !_activeInstallation && _team != null,
                        onTap: _install,
                      ),
                    ],
                  ],
                ),
                IosListSection(
                  footer: s.applePluginCertificatesFooter,
                  children: [
                    IosListTile(
                      title: s.applePluginManageCertificates,
                      enabled: !_busy && !_activeInstallation && _accountSaved,
                      onTap: () => ApplePluginClient.openWatchAppInstaller(),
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
