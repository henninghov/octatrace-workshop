import 'package:flutter/material.dart';

import '../domain/claimed_update.dart';
import '../domain/provisioning.dart';
import '../domain/registry.dart';
import '../domain/workshop_controller.dart';
import 'firmware_operation_summary.dart';

/// A supervised development-only application update; no provisioning actions.
class ClaimedUpdatePanel extends StatefulWidget {
  const ClaimedUpdatePanel({
    super.key,
    required this.controller,
    required this.device,
    required this.article,
  });
  final WorkshopController controller;
  final DeviceRecord device;
  final ArticleRevision article;

  @override
  State<ClaimedUpdatePanel> createState() => _ClaimedUpdatePanelState();
}

class _ClaimedUpdatePanelState extends State<ClaimedUpdatePanel> {
  ClaimedUpdateSession? session;
  String? detail;
  bool operatorReady = false;
  FirmwareBuild? image;
  final folder = TextEditingController();
  String? exported;

  @override
  void dispose() {
    folder.dispose();
    super.dispose();
  }

  Future<void> _action(
    Future<void> Function() operation, {
    bool refreshRegistry = false,
  }) async {
    final c = widget.controller;
    setState(() => detail = null);
    await c.action(
      operation,
      refreshRegistry: refreshRegistry,
      onError: (error) {
        if (mounted) setState(() => detail = error.toString());
      },
    );
    if (mounted) setState(() {});
  }

  Future<void> _start() async {
    final c = widget.controller;
    final account = c.gateway.accountId;
    if (account == null) return;
    final next = c.claimedUpdateFactory!(
      account,
      widget.device,
      widget.article,
      () =>
          mounted && c.access == Access.ready && c.gateway.accountId == account,
    );
    setState(() => session = next);
    await _action(() async {
      if (!await next.checkPending() &&
          (!next.usesCatalogue || image != null)) {
        await next.preflight(operatorReady: operatorReady, image: image);
      }
    });
  }

  Future<void> _confirm() async {
    final report = session!.report!;
    final previous = report['before_source'] as String;
    final target = report['after_source'] as String;
    final artifact = report['after_artifact'] as String;
    final previousBuild = widget.controller.usbInventory?.builds
        .where(
          (build) =>
              build.source == previous && build.role == widget.article.role,
        )
        .firstOrNull;
    final from = FirmwareOperationSummary.buildLabel(
      previous,
      version:
          previousBuild?.version ??
          (widget.device.firmwareSource == previous
              ? widget.device.firmwareVersion
              : null),
    );
    final to = FirmwareOperationSummary.buildLabel(
      target,
      version: report['after_version'] as String?,
    );
    final role = widget.article.role.toUpperCase();
    final accepted = await showDialog<bool>(
      context: context,
      barrierDismissible: false,
      builder: (dialog) => AlertDialog(
        constraints: FirmwareOperationSummary.dialogConstraints,
        scrollable: true,
        title: Text('Confirm $role firmware update'),
        content: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text('$role ${widget.device.serial}'),
            const SizedBox(height: 12),
            FirmwareOperationSummary(
              from: from,
              to: to,
              operations: const [
                'Replace the application firmware through the USB bootloader.',
                'Restart and verify the device identity.',
              ],
            ),
            const SizedBox(height: 8),
            const Text(
              'The update preserves identity, keys, bonds, ownership and reserved storage.',
            ),
            const SizedBox(height: 8),
            Text(
              'Keep only this $role connected until Workshop verifies it after restart.',
            ),
            const SizedBox(height: 12),
            Text(
              'Artifact SHA-256',
              style: Theme.of(dialog).textTheme.labelLarge,
            ),
            SelectableText(artifact),
          ],
        ),
        actions: [
          TextButton(
            style: FirmwareOperationSummary.cancelStyle(dialog),
            onPressed: () => Navigator.pop(dialog, false),
            child: const Text('Cancel'),
          ),
          FilledButton(
            style: FirmwareOperationSummary.confirmStyle(dialog),
            onPressed: () => Navigator.pop(dialog, true),
            child: const Text('Confirm firmware update'),
          ),
        ],
      ),
    );
    if (accepted == true && mounted) {
      final c = widget.controller;
      c.installedFirmware = null;
      await _action(() async {
        try {
          await session!.install(confirmed: true);
        } finally {
          final saved = session!.report;
          if (saved?['after_proof'] != null &&
              mounted &&
              c.access == Access.ready) {
            c.installedFirmware = (
              deviceId: widget.device.id,
              hardware: widget.device.hardwareUid!,
              source: saved!['after_source'] as String,
              version: saved['after_version'] as String?,
            );
          }
        }
      }, refreshRegistry: true);
    }
  }

  @override
  Widget build(BuildContext context) {
    final phase = session?.phase ?? 'new';
    final saved = session?.priorPending ?? session?.report;
    final c = widget.controller;
    final role = widget.article.role.toUpperCase();
    final catalogue = c.useFirmwareCatalogue || session?.usesCatalogue == true;
    final builds =
        c.usbInventory?.builds.where((b) => b.role == widget.article.role) ??
        const <FirmwareBuild>[];
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        const Text('Firmware update', style: TextStyle(fontSize: 20)),
        const SizedBox(height: 8),
        Text(
          'This supervised $role test-image update preserves the existing claim. '
          'Connect only this $role in normal USB mode before verifying its identity.',
        ),
        const SizedBox(height: 12),
        if (phase == 'new' ||
            phase == 'preflight_failed' ||
            phase == 'cancelled_before_write') ...[
          if (catalogue) ...[
            OutlinedButton(
              onPressed: c.busy
                  ? null
                  : () => c.discoverUsb(
                      device: widget.device,
                      article: widget.article,
                    ),
              child: const Text('Refresh USB and firmware'),
            ),
            DropdownButtonFormField<FirmwareBuild>(
              key: ValueKey('claimed-image-${c.usbInventory?.hashCode}'),
              initialValue: builds
                  .where(
                    (b) =>
                        b.source == image?.source &&
                        b.artifact == image?.artifact,
                  )
                  .firstOrNull,
              decoration: const InputDecoration(
                labelText: 'Qualified firmware image',
              ),
              items: [
                for (final build in builds)
                  DropdownMenuItem(value: build, child: Text(build.label)),
              ],
              onChanged: c.busy
                  ? null
                  : (value) => setState(() => image = value),
            ),
          ],
          CheckboxListTile(
            value: operatorReady,
            onChanged: c.busy
                ? null
                : (value) => setState(() => operatorReady = value == true),
            title: Text(
              '$role is stopped, retained work is saved, USB power is stable, and only this $role is connected.',
            ),
          ),
          FilledButton(
            onPressed: c.busy || !operatorReady ? null : _start,
            child: Text('Verify $role identity for update'),
          ),
        ],
        if (phase == 'awaiting_bootloader') ...[
          const Text(
            'Identity verified. Quickly press RST twice to enter the Heltec '
            'USB bootloader, then review and confirm the firmware update.',
          ),
          const SizedBox(height: 12),
          Wrap(
            spacing: 12,
            runSpacing: 12,
            children: [
              FilledButton(
                onPressed: c.busy ? null : _confirm,
                child: const Text('Review firmware update'),
              ),
              OutlinedButton(
                onPressed: c.busy
                    ? null
                    : () => _action(session!.cancelBeforeWrite),
                child: const Text('Cancel before update'),
              ),
            ],
          ),
        ],
        if (phase == 'write_started' || phase == 'awaiting_postflight')
          Text('Updating and checking identity. Keep $role connected.'),
        if (phase == 'verified')
          RepaintBoundary(
            key: const ValueKey('claimed-update-success'),
            child: Container(
              width: double.infinity,
              padding: const EdgeInsets.all(20),
              decoration: BoxDecoration(
                color: Theme.of(context).brightness == Brightness.dark
                    ? const Color(0xff20382d)
                    : const Color(0xffe7f5eb),
                border: Border.all(
                  color: Theme.of(context).brightness == Brightness.dark
                      ? const Color(0xff4b8060)
                      : const Color(0xffa3c9ae),
                ),
                borderRadius: BorderRadius.circular(12),
              ),
              child: Row(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Icon(
                    Icons.check_circle_outline,
                    color: Theme.of(context).brightness == Brightness.dark
                        ? const Color(0xffa3dfb8)
                        : const Color(0xff286b40),
                  ),
                  const SizedBox(width: 12),
                  Expanded(
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        const Text(
                          'Update successful',
                          style: TextStyle(
                            fontSize: 20,
                            fontWeight: FontWeight.w600,
                          ),
                        ),
                        const SizedBox(height: 8),
                        Text(
                          '$role build ${(saved!['after_proof']['build'] as String).substring(0, 8)} is running.',
                        ),
                        const SizedBox(height: 4),
                        const Text(
                          'The original identity and claim were verified.',
                        ),
                        if (saved['registry_challenge'] != null)
                          const Text('The device registry is updated.'),
                        if (!session!.usesCatalogue) ...[
                          const SizedBox(height: 8),
                          Text(
                            session!.guide['scope'].toString().contains(
                                  'confirmation storage',
                                )
                                ? 'Next: open Test bench and select Inspect confirmation storage.'
                                : 'Next: open Test bench to inspect the credential reservation.',
                          ),
                        ],
                      ],
                    ),
                  ),
                ],
              ),
            ),
          ),
        if (phase == 'review_required')
          const Text(
            'A previous update is unresolved. Review its saved evidence before any further update.',
          ),
        if (phase == 'interrupted_after_write')
          const Text(
            'Update needs review. Keep the saved attempt; do not retry the write automatically.',
          ),
        if (session?.canReviewInterrupted == true)
          OutlinedButton(
            onPressed: c.busy
                ? null
                : () => _action(
                    session!.reviewInterrupted,
                    refreshRegistry: true,
                  ),
            child: const Text('Verify installed firmware and resolve update'),
          ),
        if (session?.canReviewRecovered == true)
          Padding(
            padding: const EdgeInsets.only(top: 8),
            child: OutlinedButton(
              onPressed: c.busy
                  ? null
                  : () => _action(
                      () => session!.reviewInterrupted(recovered: true),
                    ),
              child: const Text(
                'Verify recovered firmware and close prior update',
              ),
            ),
          ),
        if (session?.canSyncRegistry == true) ...[
          const Text(
            'Firmware verified on the device. Registry confirmation is pending.',
          ),
          OutlinedButton(
            onPressed: c.busy
                ? null
                : () => _action(session!.syncRegistry, refreshRegistry: true),
            child: const Text('Retry registry confirmation'),
          ),
        ],
        if (phase == 'reviewed_after_write' ||
            phase == 'superseded_after_write') ...[
          Text(
            phase == 'superseded_after_write'
                ? 'Recovered firmware verified over USB. The original interrupted update is saved.'
                : 'The target firmware and original identity are verified. The interrupted update is saved.',
          ),
          OutlinedButton(
            onPressed: c.busy
                ? null
                : () => setState(() {
                    session = null;
                    operatorReady = false;
                    image = null;
                  }),
            child: const Text('Start another firmware update'),
          ),
        ],
        if (detail != null) ...[
          const SizedBox(height: 12),
          SelectableText(detail!),
        ],
        if (saved != null) ...[
          const SizedBox(height: 12),
          ExpansionTile(
            title: const Text('Update report'),
            children: [
              ListTile(
                title: Text('Attempt ${saved['id']}'),
                subtitle: Text('Status: ${saved['phase']}'),
              ),
              ListTile(
                title: const Text('Before firmware'),
                subtitle: Text(saved['before_source'] as String),
              ),
              ListTile(
                title: const Text('Target firmware'),
                subtitle: Text(saved['after_source'] as String),
              ),
              if (saved['phase'] == 'superseded_after_write')
                ListTile(
                  title: const Text('Verified recovery firmware'),
                  subtitle: Text(
                    FirmwareOperationSummary.buildLabel(
                      saved['review']['identity_proof']['build'] as String,
                      version: saved['review']['recovered_version'] as String,
                    ),
                  ),
                ),
              TextField(
                controller: folder,
                decoration: const InputDecoration(
                  labelText: 'Export folder',
                  hintText: 'Absolute path to an existing folder',
                ),
              ),
              OutlinedButton(
                onPressed: c.busy
                    ? null
                    : () => _action(() async {
                        final path = await session!.export(folder.text.trim());
                        if (mounted) setState(() => exported = path);
                      }),
                child: const Text('Export update report'),
              ),
              if (exported != null) SelectableText('Exported to $exported'),
            ],
          ),
        ],
        if (session != null) ...[
          const SizedBox(height: 12),
          ExpansionTile(
            title: const Text('Update tester guide'),
            children: [
              for (final step in session!.guide['steps'] as List)
                ListTile(
                  title: Text('${step['number']}. ${step['action']}'),
                  subtitle: Text(step['expected'] as String),
                ),
            ],
          ),
        ],
      ],
    );
  }
}
