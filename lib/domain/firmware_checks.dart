import 'registry.dart';

enum FirmwareHostSuite {
  tooling,
  host,
  authorityStorage,
  claimQr,
  deviceAuthority,
  deviceCredential,
  fieldHandshake,
  proofContext,
  setupTransfer,
  sessionControl,
  authorityResources,
  fieldResources,
  authorityLayout,
  authorityRecoveryOutcome,
  installationConfirmation,
}

/// Host qualification is independent of the device and UI adapters.
abstract interface class FirmwareChecks {
  List<String> get recoveryFixtureSteps;
  List<String> get confirmationFixtureSteps;
  List<String> get confirmationDeviceSteps;

  Future<Json> run({
    required String account,
    required FirmwareHostSuite suite,
    required String firmwareRoot,
    required String python,
    required String fonts,
    String? retryOf,
  });
  Future<List<Json>> history({required String account, required String python});
  Future<String> export({
    required String account,
    required String python,
    required String attempt,
    required String directory,
  });
  Future<void> cancel();
}
