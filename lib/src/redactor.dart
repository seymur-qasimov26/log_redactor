import 'builtin_rules.dart';
import 'mask.dart';
import 'rule.dart';

/// Removes secrets and personal data from log text and structured values.
///
/// A [Redactor] is immutable and cheap to call: every regular expression is
/// compiled once, in the constructor (or statically). Create one at start-up
/// and reuse it, or use [Redactor.standard].
///
/// ```dart
/// final redactor = Redactor(maskStyle: MaskStyle.keepLast4);
/// redactor.redact('card 4111 1111 1111 1111, password=hunter2');
/// // card [REDACTED-1111], password=[REDACTED]
/// ```
///
/// ## Cost
///
/// [redact] runs each enabled rule once over the input. Every rule is a
/// single left-to-right regular expression scan with bounded quantifiers and
/// no nested repetition, so the cost is roughly O(rules x length) and there is
/// no catastrophic backtracking. Strings shorter than [minInputLength] are
/// returned unchanged, and most rules first run a cheap pre-check (for
/// example "contains `@`" or "has at least 13 digits") and skip the regular
/// expression entirely when it fails.
final class Redactor {
  /// Creates a redactor.
  ///
  /// * [builtIns] — which [BuiltInRule]s to run (default:
  ///   [BuiltInRule.defaults], i.e. everything except the opt-in
  ///   [BuiltInRule.highEntropySecret]).
  /// * [sensitiveKeys] — keys whose values are always masked. Matching is
  ///   case-insensitive and ignores `_`, `-` and `.`, so `apiKey`, `api_key`
  ///   and `API-KEY` are equivalent. Replaces [defaultSensitiveKeys].
  /// * [extraSensitiveKeys] — added to [sensitiveKeys]; the easy way to
  ///   extend the defaults.
  /// * [sensitiveKeySubstrings] — any key containing one of these is
  ///   sensitive (default: `password`, `passwd`, `secret`).
  /// * [customRules] — run after the built-in rules, in order.
  /// * [maskStyle] / [placeholder] — see [Masker].
  /// * [minSecretLength] — minimum length for
  ///   [BuiltInRule.highEntropySecret] (clamped to at least 16).
  Redactor({
    Set<BuiltInRule> builtIns = BuiltInRule.defaults,
    Iterable<String> sensitiveKeys = defaultSensitiveKeys,
    Iterable<String> extraSensitiveKeys = const [],
    Iterable<String> sensitiveKeySubstrings = defaultSensitiveKeySubstrings,
    List<RedactionRule> customRules = const [],
    MaskStyle maskStyle = MaskStyle.full,
    String placeholder = '[REDACTED]',
    int minSecretLength = 32,
  }) : masker = Masker(placeholder: placeholder, style: maskStyle),
       _keys = SensitiveKeyRule(
         {
           ...sensitiveKeys,
           ...extraSensitiveKeys,
         }.map(normalizeKey).where((k) => k.isNotEmpty).toSet(),
         sensitiveKeySubstrings
             .map(normalizeKey)
             .where((k) => k.isNotEmpty)
             .toList(),
       ) {
    final rules = <RedactionRule>[];
    for (final rule in BuiltInRule.values) {
      if (!builtIns.contains(rule)) continue;
      rules.add(switch (rule) {
        BuiltInRule.urlCredentials => urlCredentialsRule(),
        BuiltInRule.sensitiveKeys => _keys,
        BuiltInRule.authorizationScheme => authorizationSchemeRule(),
        BuiltInRule.jwt => jwtRule(),
        BuiltInRule.vendorTokens => vendorTokensRule(),
        BuiltInRule.email => emailRule(),
        BuiltInRule.cardNumber => cardNumberRule(),
        BuiltInRule.phoneNumber => phoneNumberRule(),
        BuiltInRule.highEntropySecret => highEntropySecretRule(minSecretLength),
      });
    }
    rules.addAll(customRules);
    this.rules = List.unmodifiable(rules);
  }

  /// A shared redactor with the default configuration.
  static final Redactor standard = Redactor();

  /// Inputs shorter than this are returned unchanged. The shortest value any
  /// built-in rule redacts (`pwd:x`) is five characters long.
  static const int minInputLength = 5;

  /// Produces replacement text.
  final Masker masker;

  /// The rules, in the order they run.
  late final List<RedactionRule> rules;

  final SensitiveKeyRule _keys;

  static const int _maxDepth = 32;

  /// Returns [input] with every match of every rule replaced.
  ///
  /// Redaction is idempotent: `redact(redact(x)) == redact(x)`.
  String redact(String input) {
    if (input.length < minInputLength) return input;
    var out = input;
    for (final rule in rules) {
      out = rule.apply(out, masker);
    }
    return out;
  }

  /// Whether [key] is treated as sensitive by this redactor's key rules.
  bool isSensitiveKey(String key) => _keys.isSensitive(key);

  /// Returns a redacted deep copy of a JSON-like value.
  ///
  /// * Strings go through [redact].
  /// * Maps go through [redactMap], lists and other iterables become lists
  ///   of redacted elements.
  /// * Numbers are redacted when their text matches a rule (for example a
  ///   card number stored as an `int`); the result is then a string.
  /// * Everything else (bools, null, arbitrary objects) is returned as is.
  ///   Arbitrary objects are not converted with `toString()`.
  Object? redactValue(Object? value) => _value(value, 0);

  /// Returns a redacted deep copy of [map].
  ///
  /// Values under sensitive keys ([isSensitiveKey]) are replaced by the
  /// placeholder (a leading `Bearer `/`Basic ` scheme is kept); all other
  /// values go through [redactValue]. The input is not modified.
  Map<K, Object?> redactMap<K>(Map<K, Object?> map) => _map(map, 0);

  /// Returns a redacted copy of an HTTP header map.
  ///
  /// Works with `Map<String, String>` and with `Map<String, List<String>>`
  /// style headers. Header names are compared case-insensitively; values of
  /// sensitive headers (`Authorization`, `Cookie`, `Set-Cookie`,
  /// `X-Api-Key`, ... and any [isSensitiveKey]) are masked, other values are
  /// passed through [redact].
  Map<String, Object?> redactHeaders(Map<String, Object?> headers) => {
    for (final e in headers.entries)
      e.key: isSensitiveKey(e.key)
          ? _maskSensitive(e.value)
          : switch (e.value) {
              final String s => redact(s),
              final Iterable<Object?> list => [
                for (final v in list) v is String ? redact(v) : v,
              ],
              final other => other,
            },
  };

  Map<K, Object?> _map<K>(Map<K, Object?> map, int depth) => {
    for (final e in map.entries)
      e.key: e.key is String && isSensitiveKey(e.key as String)
          ? _maskSensitive(e.value)
          : _value(e.value, depth + 1),
  };

  Object? _value(Object? value, int depth) {
    if (depth > _maxDepth) return masker.secret();
    return switch (value) {
      null || bool() => value,
      final String s => redact(s),
      final num n => _number(n),
      final Map<Object?, Object?> m => _map(m, depth),
      final Iterable<Object?> it => [for (final v in it) _value(v, depth + 1)],
      _ => value,
    };
  }

  Object _number(num n) {
    final text = n.toString();
    final out = redact(text);
    return identical(out, text) || out == text ? n : out;
  }

  Object? _maskSensitive(Object? value) => switch (value) {
    null => null,
    '' => '',
    final String s => _keepScheme(s),
    final Iterable<Object?> list => [
      for (final v in list) v == null ? null : _maskSensitive(v),
    ],
    _ => masker.secret(),
  };

  String _keepScheme(String s) {
    final m = authSchemePrefix.matchAsPrefix(s);
    return m == null ? masker.secret() : '${m[0]}${masker.secret()}';
  }
}

/// Redacts [input] with [Redactor.standard].
String redact(String input) => Redactor.standard.redact(input);
