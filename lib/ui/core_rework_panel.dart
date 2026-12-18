import 'dart:async';

import 'package:flutter/material.dart';

import '../domain/provisioning.dart';
import '../domain/registry.dart';
import '../domain/workshop_controller.dart';
import 'firmware_operation_summary.dart';

class DeviceReworkPanel extends StatefulWidget {
  const DeviceReworkPanel({
    super.key,
    required this.workshop,
    required this.device,
    required this.article,
  });

  final WorkshopController workshop;
  final DeviceRecord device;
  final ArticleRevision article;

  @override
  State<DeviceReworkPanel> createState() => _DeviceReworkPanelState();
}

class _DeviceReworkPanelState extends State<DeviceReworkPanel> {
  String? selectedSource;

  Future<bool> confirm(
    Json review,
    UsbTarget target,
    FirmwareBuild build,
  ) async {
    if (!mounted) return false;
    String serial = '';
    final role = widget.article.role.toUpperCase();
    final epochPages = review['epoch_pages'] as List?;
    final firmware = FirmwareOperationSummary.buildLabel(
      build.source,
      version: build.version,
    );
    final navigator = Navigator.of(context, rootNavigator: true);
    final dialog = DialogRoute<bool>(
      context: context,
      themes: InheritedTheme.capture(from: context, to: navigator.context),
      builder: (context) => StatefulBuilder(
        builder: (context, setDialogState) => AlertDialog(
          constraints: FirmwareOperationSummary.dialogConstraints,
          title: Text(
            epochPages == null
                ? 'Confirm $role factory reset'
                : 'Confirm ${role == 'LINK' ? 'D001' : 'D002'} ownership-generation recovery',
          ),
          content: SingleChildScrollView(
            child: Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text('$role ${widget.device.serial} · USB ${target.hardware}'),
                const SizedBox(height: 12),
                if (epochPages != null) ...[
                  const Text(
                    'Recover the two reviewed ownership-generation pages.',
                  ),
                  for (final page in epochPages.indexed)
                    SelectableText('Page ${page.$1 + 1}\n${page.$2}'),
                  const SizedBox(height: 12),
                ],
                FirmwareOperationSummary(
                  from: firmware,
                  to: firmware,
                  operations: [
                    'Erase installed peer storage.',
                    'Erase installed authority storage.',
                    'Erase setup report storage.',
                    if (role == 'LINK')
                      'Erase the Bluetooth bond and pairing cache.',
                    'Verify the $role after restart and release its current claim.',
                  ],
                ),
                const SizedBox(height: 8),
                const Text(
                  'The reset preserves the factory identity and credential.',
                ),
                const SizedBox(height: 8),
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
              style: FirmwareOperationSummary.cancelStyle(context),
              onPressed: () => Navigator.pop(context, false),
              child: const Text('Cancel'),
            ),
            FilledButton(
              style: FirmwareOperationSummary.confirmStyle(context),
              onPressed: serial.trim() == widget.device.serial
                  ? () => Navigator.pop(context, true)
                  : null,
              child: const Text('Confirm Factory Reset'),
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
    final link = widget.article.role == 'Link';
    final role = widget.article.role.toUpperCase();
    final canReset = workshop.canReworkDevelopmentDevice(
      widget.device,
      widget.article,
    );
    final inventory = workshop.usbInventory;
    final targets = inventory?.targets.where(
      (target) =>
          target.mode == 'app' && target.hardware == widget.device.hardwareUid,
    );
    final target = targets?.length == 1 ? targets!.first : null;
    final builds =
        inventory?.builds
            .where((build) => build.role == widget.article.role)
            .toList() ??
        [];
    final build = builds
        .where((build) => build.source == selectedSource)
        .firstOrNull;
    final pending = widget.device.state == 'rework_pending';
    final enabled = !workshop.busy && target != null && build != null;
    Future<void> run(bool verifyOnly) => workshop.reworkDevelopmentDevice(
      widget.device,
      widget.article,
      target!,
      build!,
      (review) => confirm(review, target, build),
      verifyOnly: verifyOnly,
    );
    Future<void> reviewLink() async {
      final review = await workshop.reviewLinkRework(
        widget.device,
        widget.article,
        target!,
        build!,
      );
      if (!mounted || review == null) return;
      final firmware = FirmwareOperationSummary.buildLabel(
        build.source,
        version: build.version,
      );
      await showDialog<void>(
        context: this.context,
        builder: (dialog) => AlertDialog(
          constraints: FirmwareOperationSummary.dialogConstraints,
          title: const Text('LINK factory reset review'),
          content: SingleChildScrollView(
            child: Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text('LINK ${widget.device.serial} · USB ${target.hardware}'),
                const SizedBox(height: 12),
                FirmwareOperationSummary(
                  from: firmware,
                  to: firmware,
                  operations: const [
                    'Verify the original factory identity on this boot.',
                    'Review ownership-generation, peer, authority and report storage.',
                    'Review the Bluetooth bond and pairing cache.',
                  ],
                ),
                const SizedBox(height: 12),
                Text('Next ownership generation ${review.generation}'),
                if (review.pageDigests.isNotEmpty) ...[
                  const SizedBox(height: 16),
                  const Text('Verified legacy ownership-generation pages'),
                  for (final (index, digest) in review.pageDigests.indexed) ...[
                    const SizedBox(height: 8),
                    Text('Page ${index + 1} SHA-256'),
                    SelectableText(digest),
                  ],
                ],
              ],
            ),
          ),
          actions: [
            TextButton(
              onPressed: () => Navigator.pop(dialog),
              child: const Text('Done'),
            ),
          ],
        ),
      );
    }

    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        OutlinedButton(
          onPressed: workshop.busy ? null : workshop.discoverUsb,
          child: const Text('Rescan USB and reload builds'),
        ),
        const SizedBox(height: 12),
        if (target != null) Text('Connected $role · ${target.hardware}'),
        if (target != null && builds.isNotEmpty) ...[
          const SizedBox(height: 8),
          DropdownButtonFormField<String>(
            key: ValueKey(build?.source),
            initialValue: build?.source,
            decoration: InputDecoration(
              labelText: 'Installed $role firmware',
              helperText: 'Select the build currently running on this $role.',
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
        if (target == null)
          Text(
            'Connect this $role by USB in normal mode to ${link ? 'review it' : 'reset it'}.',
          )
        else if (builds.isEmpty)
          Text('Reload a qualified $role build to continue.'),
        const SizedBox(height: 12),
        Text(
          link
              ? 'Reset each assigned CORE first. A LINK reset clears setup records and the Bluetooth bond.'
              : 'Factory reset clears installed peers, authority and setup reports. Sync pending reports first.',
        ),
        const SizedBox(height: 12),
        Wrap(
          spacing: 12,
          runSpacing: 8,
          children: [
            if (link && !pending)
              OutlinedButton(
                onPressed: enabled ? reviewLink : null,
                child: const Text('Review LINK factory reset…'),
              ),
            if (canReset)
              OutlinedButton(
                style: OutlinedButton.styleFrom(
                  foregroundColor: Theme.of(context).colorScheme.error,
                ),
                onPressed: enabled ? () => run(false) : null,
                child: Text(
                  pending ? 'Resume Factory Reset…' : 'Factory Reset',
                ),
              ),
            if (canReset && pending)
              OutlinedButton(
                onPressed: enabled ? () => run(true) : null,
                child: Text('Verify $role after restart'),
              ),
          ],
        ),
      ],
    );
  }
}
