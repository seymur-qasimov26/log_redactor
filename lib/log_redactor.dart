/// Redacts secrets and personal data from log output.
///
/// * [Redactor] — redacts strings, maps and HTTP headers.
/// * [runRedacted] / [redactingZoneSpecification] — route `print` through a
///   redactor and silence it in release builds.
/// * [redactingDebugPrint] — the same for Flutter's `debugPrint`.
/// * [RedactionRule] — add your own patterns.
library;

export 'src/builtin_rules.dart'
    show
        BuiltInRule,
        defaultSensitiveKeys,
        defaultSensitiveKeySubstrings,
        isPlausibleCardNumber,
        luhnValid;
export 'src/mask.dart';
export 'src/redactor.dart';
export 'src/rule.dart';
export 'src/zone.dart';
