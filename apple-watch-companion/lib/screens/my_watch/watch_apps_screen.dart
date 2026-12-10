import 'dart:async';
import 'dart:convert';
import 'package:flutter/cupertino.dart';
import '../../services/apple_plugin_client.dart';
import '../../l10n/strings.dart';
import '../../widgets/ios_list_section.dart';
import '../../widgets/ios_list_tile.dart';
import '../../theme/ios_colors.dart';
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
  String _message = 'Checking Apple Account…';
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

  String _failure(Map result) {
    final status = result['status'];
    if (const {
      'APPLE_SIGN_IN_REQUIRED',
      'DEVELOPER_SIGN_IN_REQUIRED',
      'ACCOUNT_CONFLICT',
    }.contains(status)) {
      return status == 'ACCOUNT_CONFLICT'
          ? 'Saved accounts differ. Sign in once to choose the shared Apple Account.'
          : 'Apple needs a fresh sign-in. Refresh your Apple Account below.';
    }
    final code = result['serverCode'];
    if (code == 7460) {
      return 'Apple’s certificate limit was reached. Review signing certificates before retrying.';
    }
    return 'Could not complete this step${code == null ? '' : ' (Apple $code)'}. Try again.';
  }

  Future<void> _readAccount() async {
    if (!mounted || _busy) return;
    setState(() {
      _busy = true;
      _message = 'Checking Apple Account…';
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
              : 'Sign in once for Watch apps and Find My setup.',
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
        _message =
            'One saved Apple Account. Signing authorization refreshes when needed.';
      });
    } catch (_) {
      if (mounted) {
        setState(
          () =>
              _message = 'Bridge unavailable. Check the connection and retry.',
        );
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
          _message =
              'Review the app and development team, then sign and install.';
        } else {
          _message = _failure(result);
        }
      });
    } catch (_) {
      if (mounted) {
        setState(
          () => _message =
              'Could not open the IPA picker. Update Bridge and retry.',
        );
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
          child: const Text('Cancel'),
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
              ? 'Connect Watch before installing.'
              : _failure(result);
        }
      });
      await _readInstallation();
    } catch (_) {
      if (mounted) {
        setState(
          () => _message =
              'Install request could not be confirmed. Check progress before retrying.',
        );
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
        setState(
          () => _message =
              'Cancellation could not be confirmed. Check the connection.',
        );
      }
    }
  }

  Widget _installationProgress() {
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
    final suffix = percent == null ? '' : ' $percent%';
    final message = switch (phase) {
      'TRANSFERRING_DEVELOPER' => 'Sending app to Watch…$suffix',
      'INSTALLING' => 'Installing on Watch…$suffix',
      'VERIFYING_INSTALL' => 'Checking installed version on Watch…',
      'INSTALLED' => 'Installed and verified on Watch.',
      'FAILED' => _failure({
        'status': _installation['code'],
        'serverCode': _installation['serverCode'],
      }),
      'CANCELLED' => 'Installation canceled.',
      'TRUST_REQUIRED' => 'Unlock Watch and accept its Trust request.',
      'CONNECTING_DEVELOPER' ||
      'DEVELOPER_CONNECTED' ||
      'SIGNED_READY' => 'Connecting to Watch’s developer installer…',
      _ => 'Preparing and signing the app…',
    };
    final rate = _installation['bytesPerSecond'];
    return Padding(
      key: const Key('watch-app-install-progress'),
      padding: const EdgeInsets.only(bottom: 20),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text(
            _installation['appName'] as String,
            style: const TextStyle(fontWeight: FontWeight.w600),
          ),
          const SizedBox(height: 8),
          Row(
            children: [
              if (_activeInstallation) ...[
                if (percent == null)
                  const CupertinoActivityIndicator()
                else
                  CupertinoActivityIndicator.partiallyRevealed(
                    progress: percent / 100,
                  ),
                const SizedBox(width: 10),
              ],
              Expanded(child: Text(message)),
            ],
          ),
          if (transferring && sent is int && total is int)
            Text(
              '${(sent / 1000000).toStringAsFixed(2)} / ${(total / 1000000).toStringAsFixed(2)} MB'
              '${rate is int ? ' · ${(rate / 1000).toStringAsFixed(1)} KB/s' : ''}',
            ),
          if (transferring)
            const Text('Bluetooth transfers can take several minutes.'),
        ],
      ),
    );
  }

  @override
  Widget build(BuildContext context) => CupertinoPageScaffold(
    backgroundColor: IosColors.groupedBackground,
    navigationBar: CupertinoNavigationBar(
      middle: Text(Strings.of(context).applePluginWatchApps),
    ),
    child: SafeArea(
      child: ListView(
        keyboardDismissBehavior: ScrollViewKeyboardDismissBehavior.onDrag,
        padding: const EdgeInsets.symmetric(vertical: 12),
        children: [
          IosListSection(
            header: 'Apple Account',
            footer: _message,
            children: [
              IosListTile(
                title: _accountSaved
                    ? 'Apple Account saved'
                    : 'Sign in with Apple Account',
                subtitle: 'Shared with Find My and Watch setup',
                icon: CupertinoIcons.person_crop_circle,
                enabled: !_busy,
                onTap: _signIn,
              ),
              IosListTile(
                title: 'Refresh authorization',
                enabled: !_busy && _accountSaved,
                onTap: _readAccount,
                showChevron: false,
              ),
              if (_busy)
                const Padding(
                  padding: EdgeInsets.all(16),
                  child: CupertinoActivityIndicator(),
                ),
            ],
          ),
          if (_hasInstallation)
            IosListSection(
              header: 'Installation',
              children: [
                Padding(
                  padding: const EdgeInsets.all(16),
                  child: _installationProgress(),
                ),
                if (_installation['status'] == 'FAILED' &&
                    const {
                      'APPLE_SIGN_IN_REQUIRED',
                      'DEVELOPER_SIGN_IN_REQUIRED',
                      'ACCOUNT_CONFLICT',
                    }.contains(_installation['code']))
                  IosListTile(title: 'Refresh Apple Account', onTap: _signIn),
                if (const {
                      'TRANSFERRING_DEVELOPER',
                      'INSTALLING',
                      'VERIFYING_INSTALL',
                    }.contains(_installation['status']) &&
                    _installation['installJob'] is String)
                  IosListTile(
                    title: Strings.of(context).applePluginCancelInstallation,
                    isDestructive: true,
                    onTap: _cancel,
                  ),
              ],
            ),
          IosListSection(
            header: 'Install an app',
            footer:
                'Choose a standalone watchOS 10 IPA. Keep Watch nearby and unlocked, with Developer Mode enabled. Personal-team apps need signing again when their provisioning expires.',
            children: [
              IosListTile(
                title: Strings.of(context).applePluginChooseIpa,
                subtitle: 'Import a private copy for signing',
                icon: CupertinoIcons.doc,
                enabled: _accountSaved && !_busy && !_activeInstallation,
                onTap: _choose,
              ),
              IosListTile(
                title: Strings.of(context).applePluginDevelopmentTeam,
                subtitle: _team == null
                    ? 'Choose a team'
                    : _teams.firstWhere((t) => t['id'] == _team)['name']
                          as String,
                enabled: !_busy && !_activeInstallation && _teams.isNotEmpty,
                onTap: _chooseTeam,
              ),
              if (_app.isNotEmpty) ...[
                IosListTile(
                  title: _app['appName'] as String,
                  subtitle:
                      '${_app['bundleIdentifier']}\nRequires watchOS ${_app['minimumWatchOs']}',
                  showChevron: false,
                ),
                IosListTile(
                  title: Strings.of(context).applePluginSignInstall,
                  icon: CupertinoIcons.arrow_down_circle,
                  enabled: !_busy && !_activeInstallation && _team != null,
                  onTap: _install,
                ),
              ],
            ],
          ),
          IosListSection(
            footer:
                'Certificates affect other apps using the same signing identity. Revoke only certificates you no longer need.',
            children: [
              IosListTile(
                title: Strings.of(context).applePluginManageCertificates,
                enabled: !_busy && !_activeInstallation && _accountSaved,
                onTap: () => ApplePluginClient.openWatchAppInstaller(),
              ),
            ],
          ),
        ],
      ),
    ),
  );
}
