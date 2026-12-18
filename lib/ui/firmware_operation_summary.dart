import 'package:flutter/material.dart';

class FirmwareOperationSummary extends StatelessWidget {
  const FirmwareOperationSummary({
    super.key,
    required this.from,
    required this.to,
    required this.operations,
  });

  static const dialogConstraints = BoxConstraints(maxWidth: 560);

  static ButtonStyle confirmStyle(BuildContext context) {
    final colors = Theme.of(context).colorScheme;
    return FilledButton.styleFrom(
      backgroundColor: colors.error,
      foregroundColor: colors.onError,
    );
  }

  static ButtonStyle cancelStyle(BuildContext context) => TextButton.styleFrom(
    foregroundColor: Theme.of(context).colorScheme.onSurface,
  );

  static String buildLabel(String source, {String? version}) {
    final fingerprint = source.substring(0, 8);
    return version == null ? 'Build $fingerprint' : '$version · $fingerprint';
  }

  final String from, to;
  final List<String> operations;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final labelStyle = theme.textTheme.labelLarge;
    const cellPadding = EdgeInsets.symmetric(horizontal: 12, vertical: 8);
    return Column(
      mainAxisSize: MainAxisSize.min,
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Text('Firmware version', style: labelStyle),
        const SizedBox(height: 8),
        Table(
          border: TableBorder.all(
            color: theme.colorScheme.outlineVariant,
            borderRadius: BorderRadius.circular(8),
          ),
          children: [
            TableRow(
              children: [
                for (final label in ['From', 'To'])
                  Padding(
                    padding: cellPadding,
                    child: Text(label, style: labelStyle),
                  ),
              ],
            ),
            TableRow(
              children: [
                for (final version in [from, to])
                  Padding(padding: cellPadding, child: Text(version)),
              ],
            ),
          ],
        ),
        const SizedBox(height: 16),
        Text('Operations', style: labelStyle),
        const SizedBox(height: 6),
        for (final operation in operations)
          Padding(
            padding: const EdgeInsets.only(bottom: 4),
            child: Row(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                const Text('•  '),
                Expanded(child: Text(operation)),
              ],
            ),
          ),
      ],
    );
  }
}
