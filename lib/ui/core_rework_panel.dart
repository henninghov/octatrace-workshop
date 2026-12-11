import 'dart:async';

import 'package:flutter/material.dart';

import '../domain/provisioning.dart';
import '../domain/registry.dart';
import '../domain/workshop_controller.dart';

class CoreReworkPanel extends StatefulWidget {
  const CoreReworkPanel({
    super.key,
    required this.workshop,
    required this.device,
    required this.article,
  });

  final WorkshopController workshop;
  final DeviceRecord device;
  final ArticleRevision article;

  @override
  State<CoreReworkPanel> createState() => _CoreReworkPanelState();
}

class _CoreReworkPanelState extends State<CoreReworkPanel> {
  String? selectedSource;

  Future<bool> confirm(Json review, UsbTarget target) async {
    if (!mounted) return false;
    String serial = '';
    final epochPages = review['epoch_pages'] as List?;
    final navigator = Navigator.of(context, rootNavigator: true);
    final dialog = DialogRoute<bool>(
      context: context,
      themes: InheritedTheme.capture(from: context, to: navigator.context),
      builder: (context) => StatefulBuilder(
        builder: (context, setDialogState) => AlertDialog(
          title: Text(
            epochPages == null
                ? 'Confirm development CORE reset'
                : 'Confirm D002 ownership-generation recovery',
          ),
          content: SingleChildScrollView(
            child: Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text('CORE ${widget.device.serial} · USB ${target.hardware}'),
                const SizedBox(height: 12),
                if (epochPages != null) ...[
                  const Text(
                    'Recover the two reviewed ownership-generation pages.',
                  ),
                  for (final page in epochPages.indexed)
                    SelectableText('Page ${page.$1 + 1}\n${page.$2}'),
                  const SizedBox(height: 12),
                ],
                const Text(
                  'Clear peer, installed authority and setup report storage. '
                  'Keep the original factory identity and credential.',
                ),
                Text('New ownership generation ${review['ownership_epoch']}'),
                const SizedBox(height: 12),
                const Text('Confirm within 20 seconds.'),
                TextField(
                  decoration: const InputDecoration(
                    labelText: 'Enter the device serial',
                  ),
                  onChanged: (value) => setDialogState(() => serial = value),
                ),
              ],
            ),
          ),
          actions: [
            TextButton(
              onPressed: () => Navigator.pop(context, false),
              child: const Text('Cancel'),
            ),
            FilledButton(
              style: FilledButton.styleFrom(
                backgroundColor: Theme.of(context).colorScheme.error,
                foregroundColor: Theme.of(context).colorScheme.onError,
              ),
              onPressed: serial.trim() == widget.device.serial
                  ? () => Navigator.pop(context, true)
                  : null,
              child: const Text('Reset CORE'),
            ),
          ],
        ),
      ),
    );
    final timeout = Timer(WorkshopController.coreReworkApprovalWindow, () {
      if (dialog.isActive) navigator.removeRoute(dialog, false);
    });
    try {
      return await navigator.push(dialog) ?? false;
    } finally {
      timeout.cancel();
    }
  }

  @override
  Widget build(BuildContext context) {
    final workshop = widget.workshop;
    final inventory = workshop.usbInventory;
    final targets = inventory?.targets.where(
      (target) =>
          target.mode == 'app' && target.hardware == widget.device.hardwareUid,
    );
    final target = targets?.length == 1 ? targets!.first : null;
    final builds =
        inventory?.builds.where((build) => build.role == 'Core').toList() ?? [];
    final build = builds
        .where((build) => build.source == selectedSource)
        .firstOrNull;
    final pending = widget.device.state == 'rework_pending';
    final enabled = !workshop.busy && target != null && build != null;
    Future<void> run(bool verifyOnly) => workshop.reworkDevelopmentCore(
      widget.device,
      widget.article,
      target!,
      build!,
      (review) => confirm(review, target),
      verifyOnly: verifyOnly,
    );

    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        OutlinedButton(
          onPressed: workshop.busy ? null : workshop.discoverUsb,
          child: const Text('Refresh USB and firmware'),
        ),
        if (target != null) Text('Connected CORE · ${target.hardware}'),
        if (target != null && builds.isNotEmpty) ...[
          const SizedBox(height: 8),
          DropdownButtonFormField<String>(
            key: ValueKey(build?.source),
            initialValue: build?.source,
            decoration: const InputDecoration(
              labelText: 'Running CORE firmware',
            ),
            items: builds
                .map(
                  (build) => DropdownMenuItem(
                    value: build.source,
                    child: Text(build.label),
                  ),
                )
                .toList(),
            onChanged: workshop.busy
                ? null
                : (source) => setState(() => selectedSource = source),
          ),
        ],
        const SizedBox(height: 8),
        Wrap(
          spacing: 12,
          runSpacing: 8,
          children: [
            OutlinedButton(
              onPressed: enabled ? () => run(false) : null,
              child: Text(pending ? 'Resume reset…' : 'Review signed reset…'),
            ),
            if (pending)
              OutlinedButton(
                onPressed: enabled ? () => run(true) : null,
                child: const Text('Verify restart'),
              ),
          ],
        ),
      ],
    );
  }
}
