import 'package:flutter/cupertino.dart';

import '../../l10n/strings.dart';
import '../../services/apple_plugin_client.dart';
import '../../theme/companion_spacing.dart';
import '../../theme/ios_colors.dart';
import '../../widgets/ios_list_section.dart';
import '../../widgets/ios_list_tile.dart';
import 'apple_account_screen.dart';
import 'find_items_recovery_screen.dart';
import 'watch_apps_screen.dart';

class ApplePluginSettings extends StatefulWidget {
  const ApplePluginSettings({super.key, required this.onPushScreen});

  final ValueChanged<Widget> onPushScreen;

  @override
  State<ApplePluginSettings> createState() => _ApplePluginSettingsState();
}

class _ApplePluginSettingsState extends State<ApplePluginSettings>
    with WidgetsBindingObserver {
  late Future<bool> _installed;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    _installed = ApplePluginClient.installed();
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    if (state == AppLifecycleState.resumed) {
      setState(() => _installed = ApplePluginClient.installed());
    }
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final s = Strings.of(context);
    return FutureBuilder<bool>(
      future: _installed,
      builder: (context, snapshot) {
        if (snapshot.data != true) return const SizedBox.shrink();
        return IosListSection(
          margin: const EdgeInsets.fromLTRB(
            CompanionSpacing.pageInset,
            8,
            CompanionSpacing.pageInset,
            8,
          ),
          children: [
            IosListTile(
              icon: CupertinoIcons.person_crop_circle_fill,
              iconBackgroundColor: IosColors.systemBlue,
              title: s.applePluginAccount,
              onTap: () => widget.onPushScreen(const AppleAccountScreen()),
            ),
            IosListTile(
              icon: CupertinoIcons.square_stack,
              iconBackgroundColor: IosColors.systemIndigo,
              title: s.applePluginWatchApps,
              onTap: () => widget.onPushScreen(const WatchAppsScreen()),
            ),
            IosListTile(
              icon: CupertinoIcons.location_fill,
              iconBackgroundColor: IosColors.systemGreen,
              title: s.applePluginFindMy,
              onTap: () => widget.onPushScreen(const FindItemsRecoveryScreen()),
            ),
          ],
        );
      },
    );
  }
}
