import 'dart:async';

import 'package:flutter/cupertino.dart';
import 'package:provider/provider.dart';

import '../../l10n/strings.dart';
import '../../providers/watch_connection_provider.dart';
import '../../services/apple_plugin_client.dart';
import '../../theme/companion_spacing.dart';
import '../../theme/ios_colors.dart';
import '../../widgets/ios_list_section.dart';
import '../../widgets/ios_list_tile.dart';
import '../../widgets/ios_nav_bar.dart';
import '../../widgets/liquid_glass/liquid_glass_tab_bar.dart';
import 'find_items_recovery_screen.dart';

class AppleAccountScreen extends StatefulWidget {
  const AppleAccountScreen({super.key, this.signingMode = false});
  final bool signingMode;
  @override
  State<AppleAccountScreen> createState() => _AppleAccountScreenState();
}

class _AppleAccountScreenState extends State<AppleAccountScreen> {
  final _username = TextEditingController();
  final _password = TextEditingController();
  final _code = TextEditingController();
  WatchConnectionProvider? _connection;
  String? _pairId;
  bool? _connected;
  bool _loaded = false;
  bool _busy = false;
  bool _refreshOnConnectionChange = false;
  String _status = 'NOT_PREPARED';
  String _watchStatus = 'CHECKING';
  String? _watchAttempt;
  String? _keychainStatus;
  String? _librarySource;
  String _recoveryStatus = 'CHECKING';

  bool get _signedIn =>
      _status == 'ANDROID_AUTHENTICATED_WATCH_PENDING' ||
      _status == 'DEVELOPER_AUTHENTICATED';

  @override
  void didChangeDependencies() {
    super.didChangeDependencies();
    if (_loaded) return;
    _loaded = true;
    if (!widget.signingMode) {
      _connection = context.read<WatchConnectionProvider?>();
      _pairId = _connection?.state.pairId;
      _connected = _connection?.state.connected;
      _connection?.addListener(_connectionChanged);
    }
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (mounted) {
        unawaited(
          _send(
            widget.signingMode ? 'appleAuthDeveloperStatus' : 'appleAuthStatus',
          ),
        );
      }
    });
  }

  void _connectionChanged() {
    final state = _connection!.state;
    final pairChanged = _pairId != state.pairId;
    if (!pairChanged && _connected == state.connected) return;
    _pairId = state.pairId;
    _connected = state.connected;
    if (pairChanged || !state.connected) {
      setState(() {
        _watchStatus = state.connected ? 'CHECKING' : 'WATCH_NOT_CONNECTED';
        _watchAttempt = null;
        _keychainStatus = null;
      });
    }
    if (ModalRoute.of(context)?.isCurrent == true) {
      if (_busy) {
        _refreshOnConnectionChange = true;
      } else {
        unawaited(_send('appleAuthStatus'));
      }
    }
  }

  Future<void> _loadSetupStatus(bool refresh) async {
    final pair = _pairId;
    final connected = _connected;
    final results = await Future.wait([
      ApplePluginClient.appleAuthentication(
        'appleAuthWatchStatus',
        refresh ? {'refresh': true} : null,
      ),
      if (_signedIn)
        ApplePluginClient.appleAuthentication('appleAuthRecoveryStatus'),
    ]);
    final libraries = await ApplePluginClient.request('appleAuthLibraryStatus');
    if (!mounted || pair != _pairId || connected != _connected) return;
    setState(() {
      _watchStatus = results[0];
      _librarySource = libraries['status'] == 'OK'
          ? (libraries['librarySource'] as String? ?? '')
          : null;
      if (results.length > 1) _recoveryStatus = results[1];
      if (_watchSignedIn ||
          _watchCanRetry && _watchAttempt == 'WATCH_NOT_CONNECTED') {
        _watchAttempt = null;
      }
    });
  }

  Future<void> _send(
    String method, [
    Map<String, dynamic>? args,
    bool refresh = false,
  ]) async {
    if (_busy) return;
    final keychainOperation = method == 'appleAuthWatchEnableKeychain';
    final watchOperation = method.startsWith('appleAuthWatchBuddy');
    final pair = _pairId;
    setState(() => _busy = true);
    try {
      final result = await ApplePluginClient.appleAuthentication(method, args);
      if (!mounted) return;
      if (keychainOperation) {
        if (pair == _pairId) setState(() => _keychainStatus = result);
      } else if (watchOperation) {
        if (pair == _pairId) {
          setState(() {
            if (result == 'WATCH_ACCOUNT_SAVED' ||
                result == 'WATCH_ACCOUNT_SIGNED_IN') {
              _watchStatus = result;
              _watchAttempt = null;
            } else {
              _watchAttempt = result;
            }
          });
        }
      } else {
        setState(() => _status = result);
        if (_signedIn &&
            widget.signingMode &&
            (method == 'appleAuthLogin' || method == 'appleAuthVerifyCode')) {
          Navigator.of(context).pop(true);
        }
      }
      if (!widget.signingMode) await _loadSetupStatus(refresh);
    } catch (_) {
      if (mounted) {
        setState(() {
          if (keychainOperation) {
            _keychainStatus = 'KEYCHAIN_SYNC_UNAVAILABLE';
          } else if (watchOperation) {
            _watchAttempt = 'WATCH_SIGN_IN_FAILED';
          } else {
            _status = 'UNAVAILABLE';
          }
        });
      }
    } finally {
      args?.clear();
      if (mounted) {
        setState(() => _busy = false);
        if (_refreshOnConnectionChange) {
          _refreshOnConnectionChange = false;
          unawaited(_send('appleAuthStatus'));
        }
      }
    }
  }

  void _login() {
    if (_username.text.trim().isEmpty || _password.text.isEmpty) return;
    final args = {'appleId': _username.text.trim(), 'password': _password.text};
    _password.clear();
    _send('appleAuthLogin', args);
  }

  void _verify() {
    if (!RegExp(r'^\d{6}$').hasMatch(_code.text)) return;
    final args = {'verificationCode': _code.text};
    _code.clear();
    _send('appleAuthVerifyCode', args);
  }

  void _signInWatch() {
    _password.clear();
    _code.clear();
    _send('appleAuthWatchBuddyStart');
  }

  void _verifyWatch() {
    if (!RegExp(r'^\d{6}$').hasMatch(_code.text)) return;
    final args = {'verificationCode': _code.text};
    _code.clear();
    _send('appleAuthWatchBuddyVerifyCode', args);
  }

  Future<void> _openRecovery() async {
    await Navigator.of(context).push(
      CupertinoPageRoute<void>(builder: (_) => const FindItemsRecoveryScreen()),
    );
    if (mounted) await _send('appleAuthStatus');
  }

  bool get _watchSignedIn =>
      _watchStatus == 'WATCH_ACCOUNT_SAVED' ||
      _watchStatus == 'WATCH_ACCOUNT_SIGNED_IN';
  bool get _watchCanRetry => const {
    'WATCH_ACCOUNT_SIGNED_OUT',
    'WATCH_ACCOUNT_UNKNOWN',
    'WATCH_ACCOUNT_PENDING',
  }.contains(_watchStatus);

  String _watchMessage(AppLocalizations s) {
    if (_watchSignedIn) return s.applePluginWatchSignedIn;
    if (_watchStatus == 'CHECKING' ||
        _watchStatus == 'WATCH_SIGN_IN_IN_PROGRESS' ||
        _busy &&
            _watchAttempt == null &&
            _watchStatus == 'WATCH_ACCOUNT_PENDING') {
      return s.applePluginWatchChecking;
    }
    if (_watchStatus == 'WATCH_NOT_CONNECTED' ||
        _watchAttempt == 'WATCH_NOT_CONNECTED') {
      return s.applePluginWatchConnectToCheck;
    }
    if (_watchAttempt == 'WATCH_BUDDY_TWO_FACTOR_REQUIRED') {
      return s.applePluginAppleCodeRequired;
    }
    if (_watchAttempt?.startsWith('WATCH_BUDDY_REFUSED_') ?? false) {
      return s.applePluginWatchRefused;
    }
    return switch (_watchAttempt ?? _watchStatus) {
      'WATCH_ACCOUNT_PENDING' ||
      'WATCH_ACCOUNT_UNKNOWN' => s.applePluginWatchUnknown,
      'WATCH_ACCOUNT_SIGNED_OUT' => s.applePluginWatchSignedOut,
      'WATCH_BUDDY_EXPIRED' => s.applePluginWatchAuthExpired,
      'WATCH_CONTEXT_UNAVAILABLE' => s.applePluginWatchAuthUnavailable,
      'WATCH_PASSWORD_SOURCE_UNAVAILABLE' ||
      'WATCH_PASSWORD_REQUIRED' ||
      'WATCH_ANDROID_SIGN_IN_REQUIRED' => s.applePluginAppleAuthRequired,
      'UNAVAILABLE' || 'TIMEOUT' => s.applePluginWatchStatusUnavailable,
      _ => s.applePluginWatchSignInIncomplete,
    };
  }

  String _recoveryMessage(AppLocalizations s) => switch (_recoveryStatus) {
    'CHECKING' => s.applePluginRecoveryChecking,
    'RECOVERY_DEVICE_REQUIRED' => s.applePluginRecoveryDeviceRequired,
    'RECOVERY_APPLE_CODE_REQUIRED' => s.applePluginAppleCodeRequired,
    'RECOVERY_VERIFIED' => s.applePluginRecoveryVerifiedShort,
    'RECOVERY_REPLY_PENDING' => s.applePluginRecoveryNeedsVerification,
    'RECOVERY_AUTH_REQUIRED' => s.applePluginRecoveryAuthRequired,
    'BUSY' => s.applePluginRecoveryInProgress,
    _ => s.applePluginRecoveryStatusUnavailable,
  };

  @override
  void dispose() {
    _username.dispose();
    _password.dispose();
    _code.dispose();
    _connection?.removeListener(_connectionChanged);
    ApplePluginClient.appleAuthentication(
      widget.signingMode ? 'appleAuthDeveloperCancel' : 'appleAuthCancel',
    ).catchError((_) => 'UNAVAILABLE');
    super.dispose();
  }

  String _message(AppLocalizations s) {
    if (_busy) return s.applePluginWorking;
    if (_status == 'DEVELOPER_AUTHENTICATED') {
      return s.applePluginAuthDeveloperAuthenticated;
    }
    if (widget.signingMode && _status == 'ACCOUNT_STORAGE_UNAVAILABLE') {
      return s.applePluginAuthStorageRefresh;
    }
    if (_status.startsWith('APPLE_REFUSED')) {
      return s.applePluginAuthRefused(
        _status.substring('APPLE_REFUSED'.length).replaceFirst('_', ''),
      );
    }
    return switch (_status) {
      'ACCOUNT_CONFLICT' => s.applePluginAuthConflict,
      'APPLE_SIGN_IN_REQUIRED' => s.applePluginAuthFreshRequired,
      'DEVICE_READY' => s.applePluginAuthDeviceReady,
      'DEVELOPER_SIGN_IN_REQUIRED' => s.applePluginAuthDeveloperSignIn,
      'TWO_FACTOR_REQUIRED' => s.applePluginAuthTwoFactor,
      'ANDROID_AUTHENTICATED_WATCH_PENDING' => s.applePluginAuthSavedOnAndroid,
      'ACCOUNT_STORAGE_UNAVAILABLE' => s.applePluginAuthStorageRemove,
      'LOCAL_DEVICE_DATA_FAILED' => s.applePluginAuthLocalDeviceFailed,
      'AUTHENTICATION_FAILED' => s.applePluginAuthFailed,
      'AUTH_PROCESS_UNAVAILABLE' => s.applePluginAuthProcessStopped,
      'EXPIRED' => s.applePluginAuthExpired,
      'UNAVAILABLE' || 'TIMEOUT' => s.applePluginAuthServiceUnavailable,
      _ => s.applePluginAuthPrepare,
    };
  }

  Future<void> _importMacAdi() async {
    final result = await ApplePluginClient.request('importMacAdi');
    if (!mounted) return;
    final status = result['status'];
    if (status == 'MAC_ADI_IMPORTED') {
      await _send(
        widget.signingMode ? 'appleAuthDeveloperPrepare' : 'appleAuthPrepare',
      );
    } else if (status == 'MAC_ADI_INVALID') {
      setState(() => _status = 'MAC_ADI_INVALID');
    }
  }

  Widget _action(
    String title,
    VoidCallback onTap, {
    String? subtitle,
    bool destructive = false,
  }) => IosListTile(
    title: title,
    subtitle: subtitle,
    showChevron: false,
    isAccentAction: !destructive,
    isDestructive: destructive,
    enabled: !_busy,
    onTap: onTap,
  );

  Widget _codeField(AppLocalizations s, {Key? key}) =>
      CupertinoTextField.borderless(
        key: key,
        controller: _code,
        padding: const EdgeInsets.all(CompanionSpacing.cardInset),
        placeholder: s.applePluginVerificationCode,
        keyboardType: TextInputType.number,
        autofillHints: const [AutofillHints.oneTimeCode],
        maxLength: 6,
        autocorrect: false,
        enableSuggestions: false,
        enabled: !_busy,
      );

  static const _checkmark = Icon(
    CupertinoIcons.check_mark,
    color: IosColors.systemOrange,
    size: 18,
  );

  @override
  Widget build(BuildContext context) {
    final s = Strings.of(context);
    final verify = _status == 'TWO_FACTOR_REQUIRED';
    final ready = _status == 'DEVICE_READY';
    final signedIn = _signedIn;
    final watchVerify =
        signedIn &&
        !_watchSignedIn &&
        _watchAttempt == 'WATCH_BUDDY_TWO_FACTOR_REQUIRED';
    final watchSaved = _watchStatus == 'WATCH_ACCOUNT_SAVED';
    final canSignInWatch = signedIn && !watchVerify && _watchCanRetry;
    final storageUnavailable = _status == 'ACCOUNT_STORAGE_UNAVAILABLE';
    final bottomClearance = LiquidGlassChromeScope.bottomClearanceOf(context);
    return CupertinoPageScaffold(
      backgroundColor: IosColors.systemBackground,
      navigationBar: iosNavigationBar(
        title: s.applePluginAccount,
        previousPageTitle: widget.signingMode
            ? s.applePluginWatchApps
            : s.myWatch,
      ),
      child: SafeArea(
        bottom: false,
        child: CustomScrollView(
          keyboardDismissBehavior: ScrollViewKeyboardDismissBehavior.onDrag,
          physics: const BouncingScrollPhysics(
            parent: AlwaysScrollableScrollPhysics(),
          ),
          slivers: [
            SliverList.list(
              children: [
                if (!signedIn && !ready && !verify)
                  IosListSection(
                    children: [
                      IosListTile(
                        title: s.applePluginImportAdi,
                        subtitle: _status == 'MAC_ADI_INVALID'
                            ? s.applePluginAdiInvalid
                            : null,
                        enabled: !_busy,
                        onTap: _importMacAdi,
                      ),
                    ],
                  ),
                if (!signedIn || widget.signingMode)
                  IosListSection(
                    header: s.applePluginOneAccount,
                    footer: s.applePluginOneAccountFooter,
                    children: [
                      IosListTile(
                        key: const Key('apple-auth-status'),
                        icon: CupertinoIcons.person_crop_circle_fill,
                        title: signedIn
                            ? s.applePluginAccountSaved
                            : s.applePluginSignInWithAccount,
                        subtitle: _message(s),
                        showChevron: false,
                        trailing: _busy
                            ? const CupertinoActivityIndicator()
                            : signedIn
                            ? _checkmark
                            : null,
                      ),
                      if (!_busy && widget.signingMode && signedIn)
                        _action(
                          s.applePluginUseSavedSignIn,
                          () => Navigator.of(context).pop(true),
                        ),
                      if (!_busy && !verify && !ready)
                        _action(
                          signedIn
                              ? s.applePluginRefreshSignIn
                              : s.applePluginContinueSignIn,
                          () => _send('appleAuthDeveloperPrepare'),
                        ),
                    ],
                  ),
                if (ready)
                  IosListSection(
                    header: s.applePluginSignIn,
                    footer: s.applePluginSignInFooter,
                    children: [
                      CupertinoTextField.borderless(
                        controller: _username,
                        padding: const EdgeInsets.all(
                          CompanionSpacing.cardInset,
                        ),
                        placeholder: s.applePluginAccountLogin,
                        keyboardType: TextInputType.emailAddress,
                        textInputAction: TextInputAction.next,
                        autofillHints: const [AutofillHints.username],
                        autocorrect: false,
                        enabled: !_busy,
                      ),
                      CupertinoTextField.borderless(
                        controller: _password,
                        padding: const EdgeInsets.all(
                          CompanionSpacing.cardInset,
                        ),
                        placeholder: s.applePluginPassword,
                        obscureText: true,
                        autofillHints: const [AutofillHints.password],
                        textInputAction: TextInputAction.done,
                        onSubmitted: (_) => _login(),
                        autocorrect: false,
                        enableSuggestions: false,
                        enabled: !_busy,
                      ),
                      _action(s.applePluginSignIn, _login),
                    ],
                  ),
                if (verify)
                  IosListSection(
                    header: s.applePluginVerifyAccount,
                    children: [
                      _codeField(s),
                      _action(s.applePluginVerifyCode, _verify),
                      _action(
                        s.applePluginRequestTrustedCode,
                        () => _send('appleAuthRequestCode'),
                      ),
                    ],
                  ),
                if (!widget.signingMode)
                  IosListSection(
                    header: s.applePluginSetup,
                    children: [
                      if (_librarySource != null)
                        IosListTile(
                          title: s.applePluginLibrarySource,
                          subtitle: switch (_librarySource) {
                            'APPLE_MUSIC' =>
                              s.applePluginLibrariesFromAppleMusic,
                            'DOWNLOAD' => s.applePluginLibrariesDownloaded,
                            _ => s.applePluginLibrariesUnverified,
                          },
                        ),
                      if (signedIn)
                        IosListTile(
                          title: s.applePluginAndroidAccount,
                          subtitle: s.applePluginSignedInAndroid,
                          trailing: _checkmark,
                        ),
                      IosListTile(
                        title: s.applePluginWatchAccount,
                        subtitle: _watchMessage(s),
                        trailing: _watchSignedIn ? _checkmark : null,
                      ),
                      if (signedIn)
                        IosListTile(
                          title: s.applePluginFindItems,
                          subtitle: _recoveryMessage(s),
                          enabled: !_busy,
                          onTap: _openRecovery,
                        ),
                      if (canSignInWatch)
                        _action(
                          _watchAttempt == null
                              ? s.applePluginSignInOnWatch
                              : s.applePluginRetryWatchSignIn,
                          _signInWatch,
                        ),
                      if (watchVerify) ...[
                        _codeField(
                          s,
                          key: const Key('watch-apple-verification-code'),
                        ),
                        _action(s.applePluginVerifyWatchCode, _verifyWatch),
                        _action(
                          s.applePluginRequestWatchCode,
                          () => _send('appleAuthWatchBuddyRequestCode'),
                        ),
                        _action(s.applePluginCancelWatchSignIn, () {
                          _code.clear();
                          setState(() => _watchAttempt = null);
                          _send('appleAuthCancel');
                        }),
                      ],
                      if (signedIn && watchSaved)
                        _action(
                          s.applePluginEnableKeychain,
                          () => _send('appleAuthWatchEnableKeychain'),
                          subtitle: switch (_keychainStatus) {
                            null => null,
                            'KEYCHAIN_SYNC_ENABLED' =>
                              s.applePluginKeychainEnabled,
                            _ => s.applePluginKeychainUnavailable,
                          },
                        ),
                      _action(
                        s.applePluginRefreshSetupStatus,
                        () => _send('appleAuthStatus', null, true),
                      ),
                    ],
                  ),
                if (verify ||
                    (!widget.signingMode && (signedIn || storageUnavailable)))
                  IosListSection(
                    children: [
                      if (!widget.signingMode && signedIn)
                        _action(
                          s.applePluginRefreshAndroidSignIn,
                          () => _send('appleAuthDeveloperPrepare'),
                        ),
                      if (verify)
                        _action(
                          s.applePluginCancelSignIn,
                          () => _send(
                            widget.signingMode
                                ? 'appleAuthDeveloperCancel'
                                : 'appleAuthCancel',
                          ),
                        ),
                      if (!widget.signingMode &&
                          (signedIn || storageUnavailable))
                        _action(s.applePluginRemoveAndroidSignIn, () {
                          _password.clear();
                          _send('appleAuthSignOut');
                        }, destructive: true),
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
