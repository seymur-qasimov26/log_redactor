import 'mask.dart';

/// Computes the replacement for one [match] of a [RedactionRule].
///
/// Return `match[0]!` to leave the match unchanged (for example when a
/// validation such as a checksum fails).
typedef MatchReplacer = String Function(Match match, Masker masker);

/// A single redaction rule: a precompiled [pattern] and a [MatchReplacer].
///
/// ```dart
/// final employeeId = RedactionRule(
///   name: 'employeeId',
///   pattern: RegExp(r'\bEMP-\d{6}\b'),
/// );
/// final redactor = Redactor(customRules: [employeeId]);
/// ```
///
/// Construct rules once and reuse them: the [RegExp] is compiled when it is
/// created, not on every call.
class RedactionRule {
  /// Creates a rule that replaces every match of [pattern].
  ///
  /// Without [replace], each match is replaced by [Masker.secret].
  /// [precheck] is an optional cheap test (such as `input.contains('@')`)
  /// that lets the rule skip the regular expression entirely.
  RedactionRule({
    required this.name,
    required this.pattern,
    MatchReplacer? replace,
    this.precheck,
  }) : _replace = replace ?? _maskWhole;

  /// A short identifier used in diagnostics and tests.
  final String name;

  /// The precompiled pattern this rule searches for.
  final RegExp pattern;

  /// Optional fast pre-filter. When it returns `false` the rule is skipped.
  final bool Function(String input)? precheck;

  final MatchReplacer _replace;

  static String _maskWhole(Match match, Masker masker) => masker.secret();

  /// Applies this rule to [input] and returns the redacted text.
  ///
  /// Subclasses may override this to implement scanning that a single
  /// regular expression cannot express.
  String apply(String input, Masker masker) {
    final check = precheck;
    if (check != null && !check(input)) return input;
    return input.replaceAllMapped(pattern, (m) => _replace(m, masker));
  }

  @override
  String toString() => 'RedactionRule($name)';
}
