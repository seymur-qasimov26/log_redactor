import 'dart:async';

import 'redactor.dart';

/// `true` in AOT product builds: Flutter release builds (mobile, desktop and
/// web) and `dart compile exe`. `false` under `dart run`, `dart test` and
/// Flutter debug/profile.
///
/// This is the same flag Flutter's `kReleaseMode` is built on, so the package
/// does not need to depend on Flutter.
const bool isReleaseBuild = bool.fromEnvironment('dart.vm.product');

/// Text printed instead of a line whose redaction threw. Redaction fails
/// closed: the original line is never printed in that case.
const String redactionFailedLine = '[log line dropped: redaction failed]';

/// Builds a [ZoneSpecification] whose `print` handler redacts every line.
///
/// * When [silenceInRelease] is `true` and [isRelease] is `true`, lines are
///   dropped entirely.
/// * Otherwise each line goes through [redactor] (default
///   [Redactor.standard]) and then to [output], or to the parent zone's
///   `print` when [output] is `null`.
/// * If [base] has a `print` handler it receives the already-redacted line;
///   its other handlers are kept.
///
/// Use this when you build the zone yourself, e.g. with [runZonedGuarded].
ZoneSpecification redactingZoneSpecification({
  Redactor? redactor,
  bool silenceInRelease = true,
  bool isRelease = isReleaseBuild,
  void Function(String line)? output,
  ZoneSpecification? base,
}) {
  final r = redactor ?? Redactor.standard;
  final drop = silenceInRelease && isRelease;
  final basePrint = base?.print;
  return ZoneSpecification.from(
    base ?? const ZoneSpecification(),
    print: (self, parent, zone, line) {
      if (drop) return;
      String safe;
      try {
        safe = r.redact(line);
      } catch (_) {
        safe = redactionFailedLine;
      }
      if (output != null) {
        output(safe);
      } else if (basePrint != null) {
        basePrint(self, parent, zone, safe);
      } else {
        parent.print(zone, safe);
      }
    },
  );
}

/// Runs [body] in a zone where every `print` call is redacted, or silenced
/// in release builds.
///
/// ```dart
/// void main() => runRedacted(() {
///   print('Authorization: Bearer abc.def.ghi'); // Authorization: Bearer [REDACTED]
/// });
/// ```
///
/// Only `print` is intercepted. `stdout.write`, `stderr`, `dart:developer`
/// `log`, and platform-native logging are not; see the README.
///
/// The parameters are those of [redactingZoneSpecification]; [zoneValues]
/// and [zoneSpecification] are forwarded to [runZoned].
R runRedacted<R>(
  R Function() body, {
  Redactor? redactor,
  bool silenceInRelease = true,
  bool isRelease = isReleaseBuild,
  void Function(String line)? output,
  ZoneSpecification? zoneSpecification,
  Map<Object?, Object?>? zoneValues,
}) => runZoned(
  body,
  zoneValues: zoneValues,
  zoneSpecification: redactingZoneSpecification(
    redactor: redactor,
    silenceInRelease: silenceInRelease,
    isRelease: isRelease,
    output: output,
    base: zoneSpecification,
  ),
);

/// Like [runRedacted], but also catches uncaught errors with [onError]
/// (see [runZonedGuarded]). Returns `null` if [body] throws synchronously.
///
/// Errors are passed to [onError] unredacted, because they are objects, not
/// text; redact before you print or report them:
///
/// ```dart
/// runRedactedGuarded(app, (e, s) => print('Uncaught: $e\n$s'));
/// ```
///
/// `print` inside [onError] runs in the parent zone, so call
/// `Redactor.standard.redact` yourself there, as in the example.
R? runRedactedGuarded<R>(
  R Function() body,
  void Function(Object error, StackTrace stack) onError, {
  Redactor? redactor,
  bool silenceInRelease = true,
  bool isRelease = isReleaseBuild,
  void Function(String line)? output,
  ZoneSpecification? zoneSpecification,
  Map<Object?, Object?>? zoneValues,
}) => runZonedGuarded(
  body,
  onError,
  zoneValues: zoneValues,
  zoneSpecification: redactingZoneSpecification(
    redactor: redactor,
    silenceInRelease: silenceInRelease,
    isRelease: isRelease,
    output: output,
    base: zoneSpecification,
  ),
);

/// The signature of Flutter's `debugPrint` (`DebugPrintCallback`), declared
/// here so this package does not depend on Flutter.
typedef DebugPrintFunction = void Function(String? message, {int? wrapWidth});

/// Wraps a `debugPrint`-style function so that messages are redacted, or
/// dropped in release builds.
///
/// Flutter's `debugPrint` is *not* silenced in release builds by default, so
/// wrap it in `main()`:
///
/// ```dart
/// debugPrint = redactingDebugPrint(debugPrint);
/// ```
DebugPrintFunction redactingDebugPrint(
  DebugPrintFunction inner, {
  Redactor? redactor,
  bool silenceInRelease = true,
  bool isRelease = isReleaseBuild,
}) {
  final r = redactor ?? Redactor.standard;
  if (silenceInRelease && isRelease) {
    return (String? message, {int? wrapWidth}) {};
  }
  return (String? message, {int? wrapWidth}) {
    String? safe;
    if (message != null) {
      try {
        safe = r.redact(message);
      } catch (_) {
        safe = redactionFailedLine;
      }
    }
    inner(safe, wrapWidth: wrapWidth);
  };
}
