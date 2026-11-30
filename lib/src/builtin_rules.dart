import 'dart:math' as math;

import 'mask.dart';
import 'rule.dart';

/// The rules shipped with this package.
///
/// Pass a subset to `Redactor(builtIns: ...)` to choose which ones run.
/// They always run in the order declared here, before any custom rules.
enum BuiltInRule {
  /// `scheme://user:password@host` — the password part.
  urlCredentials,

  /// Values of sensitive keys in JSON, Dart map `toString()`, query strings,
  /// form bodies and `Header: value` lines (`password`, `token`, ...).
  sensitiveKeys,

  /// `Bearer <token>` / `Basic <credentials>` in free text.
  authorizationScheme,

  /// JSON Web Tokens (`eyJ...` header followed by two or more segments).
  jwt,

  /// Keys with a well-known, self-identifying prefix (cloud access key ids,
  /// personal access tokens, chat bot tokens, payment API secret keys) and
  /// PEM private key blocks.
  vendorTokens,

  /// Email addresses.
  email,

  /// Payment card numbers: 13-19 digits, plausible network prefix, Luhn valid.
  cardNumber,

  /// Phone numbers in E.164 form and common local formats.
  phoneNumber,

  /// Long hex or base64-like strings. Opt-in; see the README for why.
  highEntropySecret;

  /// Every rule except [highEntropySecret].
  static const Set<BuiltInRule> defaults = {
    urlCredentials,
    sensitiveKeys,
    authorizationScheme,
    jwt,
    vendorTokens,
    email,
    cardNumber,
    phoneNumber,
  };
}

/// Keys whose values are always redacted (after normalisation: lower case,
/// with `_`, `-` and `.` removed, last path segment only — so `access_token`,
/// `accessToken`, `Access-Token` and `user.accessToken` all match).
const List<String> defaultSensitiveKeys = [
  'password',
  'passwd',
  'pass',
  'pwd',
  'secret',
  'token',
  'access_token',
  'refresh_token',
  'id_token',
  'auth_token',
  'session_token',
  'csrf_token',
  'xsrf_token',
  'x-csrf-token',
  'x-xsrf-token',
  'x-auth-token',
  'api_key',
  'apikey',
  'x-api-key',
  'client_secret',
  'private_key',
  'authorization',
  'proxy-authorization',
  'cookie',
  'set-cookie',
  'session_id',
  'otp',
  'cvv',
  'cvc',
];

/// Substrings that make any key sensitive (`newPassword`, `db_secret_v2`).
const List<String> defaultSensitiveKeySubstrings = [
  'password',
  'passwd',
  'secret',
];

/// Normalises a key for comparison: last path segment, lower case, without
/// `_`, `-` or `.`.
String normalizeKey(String key) {
  var k = key;
  final cut = k.lastIndexOf(RegExp(r'[.\[]'));
  if (cut >= 0) {
    final tail = k.substring(cut + 1).replaceAll(']', '');
    if (tail.isNotEmpty) k = tail;
  }
  return k.toLowerCase().replaceAll(_keyNoise, '');
}

final RegExp _keyNoise = RegExp(r'[_\-.\[\]]');

/// Matches an HTTP auth scheme at the start of a value (`Bearer `).
final RegExp authSchemePrefix = RegExp(
  r'(?:bearer|basic|digest|token|bot|negotiate)\s+',
  caseSensitive: false,
);

/// Returns whether [token] looks like a credential rather than an English
/// word, so that prose such as "Bearer authentication" is left alone.
bool looksLikeCredential(String token) {
  if (token.length < 8) return false;
  for (var i = 0; i < token.length; i++) {
    final c = token.codeUnitAt(i);
    if (c >= 0x30 && c <= 0x39) return true; // digit
    if (i > 0 && c >= 0x41 && c <= 0x5a) return true; // inner upper case
    if ('-._~+/='.codeUnits.contains(c)) return true;
  }
  return false;
}

// ---------------------------------------------------------------------------
// urlCredentials
// ---------------------------------------------------------------------------

/// Masks the password in `scheme://user:password@host`.
RedactionRule urlCredentialsRule() => RedactionRule(
  name: 'urlCredentials',
  pattern: RegExp(
    r'([a-zA-Z][a-zA-Z0-9+.\-]{0,31}://[^\s:/@]{1,256}:)'
    r'([^\s@/]{1,256})@',
  ),
  precheck: (s) => s.contains('://'),
  replace: (m, mask) => '${m[1]}${mask.secret()}@',
);

// ---------------------------------------------------------------------------
// sensitiveKeys
// ---------------------------------------------------------------------------

/// Redacts values of sensitive keys. Implemented as a scanner rather than a
/// single replace so that quoted values (with escapes), header values with
/// spaces, and keys nested inside other values are all handled.
final class SensitiveKeyRule extends RedactionRule {
  /// Creates the rule for the given normalised key set and substrings.
  SensitiveKeyRule(this.keys, this.substrings)
    : super(
        name: 'sensitiveKeys',
        // Optional opening quote (possibly escaped, for JSON inside a JSON
        // string), the key, the matching closing quote, then `:` or `=`.
        pattern: RegExp(
          r'''(\\?["']?)([A-Za-z_][\w.\-\[\]]{0,127})\1[ \t]*([:=])[ \t]*''',
        ),
        precheck: _hasSeparator,
      );

  /// Normalised exact keys.
  final Set<String> keys;

  /// Normalised substrings.
  final List<String> substrings;

  static const Set<String> _lineValuedKeys = {
    'authorization',
    'proxyauthorization',
    'cookie',
    'setcookie',
  };

  static bool _hasSeparator(String s) => s.contains(':') || s.contains('=');

  /// Whether [key] (raw, not normalised) is sensitive.
  bool isSensitive(String key) {
    final k = normalizeKey(key);
    if (k.isEmpty) return false;
    if (keys.contains(k)) return true;
    for (final sub in substrings) {
      if (k.contains(sub)) return true;
    }
    return false;
  }

  @override
  String apply(String input, Masker masker) {
    if (!_hasSeparator(input)) return input;
    StringBuffer? out;
    var cursor = 0;
    for (final m in pattern.allMatches(input)) {
      if (m.start < cursor) continue;
      final rawKey = m[2]!;
      if (!isSensitive(rawKey)) continue;
      // `key: value` (maps, headers, prose) runs to the end of the field;
      // `key=value` (query strings, form bodies, logfmt) is a single token.
      final lineValued =
          m[3] == ':' || _lineValuedKeys.contains(normalizeKey(rawKey));
      final span = _valueSpan(input, m.end, lineValued);
      if (span == null) continue;
      out ??= StringBuffer();
      out
        ..write(input.substring(cursor, span.$1))
        ..write(masker.secret());
      cursor = span.$2;
    }
    if (out == null) return input;
    out.write(input.substring(cursor));
    return out.toString();
  }

  /// Returns the `[start, end)` range of the value starting at [i], with any
  /// auth scheme (`Bearer `) excluded, or `null` if there is nothing to mask.
  static (int, int)? _valueSpan(String s, int i, bool lineValued) {
    final len = s.length;
    if (i >= len) return null;
    final c = s[i];
    int start;
    int end;
    if (c == r'\' && i + 1 < len && s[i + 1] == '"') {
      // Escaped JSON inside a string: \"value\"
      start = i + 2;
      end = s.indexOf(r'\"', start);
      if (end < 0) end = _lineEnd(s, start);
    } else if (c == '"' || c == "'") {
      start = i + 1;
      end = start;
      while (end < len) {
        final ch = s[end];
        if (ch == c || ch == '\n') break;
        end += ch == r'\' ? 2 : 1;
      }
      if (end > len) end = len;
    } else if (c == '{' || c == '[') {
      return null; // Structured value; nested keys are scanned separately.
    } else {
      start = i;
      final scheme = authSchemePrefix.matchAsPrefix(s, start);
      if (scheme != null) start = scheme.end;
      // Already redacted ("[REDACTED]") or structured after the scheme.
      if (start < len && (s[start] == '[' || s[start] == '{')) return null;
      end = start;
      if (lineValued) {
        while (end < len && !_isLineValueStop(s.codeUnitAt(end))) {
          end++;
        }
        while (end > start && s.codeUnitAt(end - 1) == 0x20) {
          end--;
        }
      } else {
        while (end < len && !_isTokenStop(s.codeUnitAt(end))) {
          end++;
        }
      }
    }
    // Keep a leading auth scheme visible: "Bearer [REDACTED]".
    if (start < end) {
      final scheme = authSchemePrefix.matchAsPrefix(s, start);
      if (scheme != null && scheme.end < end) start = scheme.end;
    }
    if (end <= start) return null;
    final value = s.substring(start, end);
    if (value == 'null') return null;
    return (start, end);
  }

  static int _lineEnd(String s, int from) {
    final nl = s.indexOf('\n', from);
    return nl < 0 ? s.length : nl;
  }

  // \r \n , } ] " ' &
  static bool _isLineValueStop(int c) =>
      c == 0x0d ||
      c == 0x0a ||
      c == 0x2c ||
      c == 0x7d ||
      c == 0x5d ||
      c == 0x22 ||
      c == 0x27 ||
      c == 0x26;

  // whitespace " ' , ; & } ] ) < >
  static bool _isTokenStop(int c) =>
      c <= 0x20 ||
      c == 0x22 ||
      c == 0x27 ||
      c == 0x2c ||
      c == 0x3b ||
      c == 0x26 ||
      c == 0x7d ||
      c == 0x5d ||
      c == 0x29 ||
      c == 0x3c ||
      c == 0x3e;
}

// ---------------------------------------------------------------------------
// authorizationScheme
// ---------------------------------------------------------------------------

/// Masks `Bearer`/`Basic` credentials in free text.
RedactionRule authorizationSchemeRule() => RedactionRule(
  name: 'authorizationScheme',
  pattern: RegExp(
    r'(?<![\w-])(Bearer|Basic)[ \t]+([A-Za-z0-9\-._~+/]{1,4096}=*)'
    r'(?![A-Za-z0-9\-._~+/=])',
    caseSensitive: false,
  ),
  precheck: (s) {
    final l = s.toLowerCase();
    return l.contains('bearer') || l.contains('basic');
  },
  replace: (m, mask) =>
      looksLikeCredential(m[2]!) ? '${m[1]} ${mask.secret()}' : m[0]!,
);

// ---------------------------------------------------------------------------
// jwt
// ---------------------------------------------------------------------------

/// A JOSE header is a JSON object, so its base64url form starts with `eyJ`
/// (`{"`). Anchoring on it avoids matching dotted identifiers such as
/// `com.example.app_name`.
RedactionRule jwtRule() => RedactionRule(
  name: 'jwt',
  pattern: RegExp(
    r'(?<![A-Za-z0-9_\-])eyJ[A-Za-z0-9_\-]{2,8192}'
    r'\.[A-Za-z0-9_\-]{2,16384}\.[A-Za-z0-9_\-]{0,8192}'
    r'(?:\.[A-Za-z0-9_\-]{1,16384}){0,2}',
  ),
  precheck: (s) => s.contains('eyJ'),
);

// ---------------------------------------------------------------------------
// vendorTokens
// ---------------------------------------------------------------------------

/// Masks self-identifying vendor keys and PEM private key blocks.
RedactionRule vendorTokensRule() => RedactionRule(
  name: 'vendorTokens',
  pattern: RegExp(
    r'-----BEGIN[A-Z ]{0,40}PRIVATE KEY-----[\s\S]*?-----END[A-Z ]{0,40}PRIVATE KEY-----'
    r'|(?<![A-Za-z0-9_\-])(?:'
    r'(?:AKIA|ASIA)[0-9A-Z]{16}' // cloud access key id
    r'|gh[pousr]_[A-Za-z0-9]{36,255}' // code host tokens
    r'|github_pat_[A-Za-z0-9_]{22,255}'
    r'|glpat-[A-Za-z0-9_\-]{20,255}'
    r'|(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{10,247}' // payment secret keys
    r'|xox[abposr]-[A-Za-z0-9\-]{10,250}' // chat bot / user tokens
    r'|AIza[0-9A-Za-z_\-]{35}' // browser API keys
    r'|sk-[A-Za-z0-9_\-]{20,255}' // generic "sk-" API keys
    r')(?![A-Za-z0-9_\-])',
  ),
  replace: (m, mask) {
    final t = m[0]!;
    if (t.startsWith('sk-') && !_hasDigitAndLetter(t.substring(3))) {
      return t; // e.g. a long kebab-case identifier
    }
    return mask.secret();
  },
);

bool _hasDigitAndLetter(String s) {
  var digit = false, letter = false;
  for (final c in s.codeUnits) {
    if (c >= 0x30 && c <= 0x39) {
      digit = true;
    } else if ((c | 0x20) >= 0x61 && (c | 0x20) <= 0x7a) {
      letter = true;
    }
    if (digit && letter) return true;
  }
  return false;
}

// ---------------------------------------------------------------------------
// email
// ---------------------------------------------------------------------------

/// "TLDs" that are really file extensions (`icon@2x.png`).
const Set<String> _fileExtensions = {
  'png', 'jpg', 'jpeg', 'gif', 'webp', 'svg', 'bmp', 'ico', 'heic', //
  'json', 'dart', 'js', 'ts', 'css', 'html', 'xml', 'yaml', 'yml',
  'ttf', 'otf', 'woff', 'woff2', 'mp3', 'mp4', 'wav', 'lottie', 'riv',
};

/// Masks email addresses (ignoring `name@2x.png`-style asset names).
RedactionRule emailRule() => RedactionRule(
  name: 'email',
  pattern: RegExp(
    r'(?<![\w.%+\-])[A-Za-z0-9][A-Za-z0-9._%+\-]{0,63}@'
    r'(?:[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?\.){1,8}'
    r'([A-Za-z]{2,24})(?![\w\-])',
  ),
  precheck: (s) => s.contains('@'),
  replace: (m, mask) =>
      _fileExtensions.contains(m[1]!.toLowerCase()) ? m[0]! : mask.secret(),
);

// ---------------------------------------------------------------------------
// cardNumber
// ---------------------------------------------------------------------------

/// Candidates: 13-19 contiguous digits, or the usual grouped layouts
/// (4-4-4-4, 4-4-4-4-3, 4-6-5, 4-6-4) with one consistent separator.
/// Not preceded by `#` (order numbers) or part of a larger number.
RedactionRule cardNumberRule() => RedactionRule(
  name: 'cardNumber',
  pattern: RegExp(
    r'(?<![\w\-.+/:,#])'
    r'(?:\d{13,19}'
    r'|\d{4}([ \-])\d{4}\1\d{4}\1\d{4}(?:\1\d{3})?'
    r'|\d{4}([ \-])\d{6}\2\d{4,5})'
    r'(?![\w]|[.,\-:/]\d)',
  ),
  precheck: (s) => _countDigits(s, 13),
  replace: (m, mask) {
    final digits = m[0]!.replaceAll(RegExp(r'[ \-]'), '');
    return isPlausibleCardNumber(digits) ? mask.identifier(m[0]!) : m[0]!;
  },
);

/// Whether [digits] (digits only) has a plausible card network prefix and
/// length and passes the Luhn checksum.
///
/// Requiring a network prefix (2-series, 3, 4, 5, 6) rules out most epoch
/// timestamps (which start with 1) and zero-padded ids.
bool isPlausibleCardNumber(String digits) {
  final n = digits.length;
  if (n < 13 || n > 19) return false;
  switch (digits.codeUnitAt(0) - 0x30) {
    case 2:
      final p = int.parse(digits.substring(0, 4));
      if (n != 16 || p < 2221 || p > 2720) return false;
    case 3:
      if (n < 14) return false;
    case 4:
      if (n != 13 && n != 16 && n != 19) return false;
    case 5:
    case 6:
      if (n < 16) return false;
    default:
      return false;
  }
  return luhnValid(digits);
}

/// Luhn (mod 10) checksum over a digit string.
bool luhnValid(String digits) {
  var sum = 0;
  var dbl = false;
  for (var i = digits.length - 1; i >= 0; i--) {
    var d = digits.codeUnitAt(i) - 0x30;
    if (d < 0 || d > 9) return false;
    if (dbl) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    dbl = !dbl;
  }
  return sum % 10 == 0;
}

bool _countDigits(String s, int atLeast) {
  var n = 0;
  for (var i = 0; i < s.length; i++) {
    final c = s.codeUnitAt(i);
    if (c >= 0x30 && c <= 0x39 && ++n >= atLeast) return true;
  }
  return false;
}

// ---------------------------------------------------------------------------
// phoneNumber
// ---------------------------------------------------------------------------

/// Phone numbers. Deliberately conservative: bare digit runs that do not
/// start with `+` or a trunk `0` are never treated as phone numbers, because
/// they are indistinguishable from ids, epoch timestamps and amounts.
///
/// Accepted shapes:
/// * international: `+` then 8-15 digits, optional single spaces, hyphens,
///   dots (two or more) or parentheses: `+1 000 000 0000`, `+44 (0)20 ...`;
/// * `(000) 000-0000` and `000-000-0000` / `000.000.0000` / `000 000 0000`
///   with one consistent separator;
/// * trunk-prefixed local numbers: `050 000 00 00`, `0500000000`,
///   `07700 900000`, `020 0000 0000`.
RedactionRule phoneNumberRule() => RedactionRule(
  name: 'phoneNumber',
  pattern: RegExp(
    r'(?:(?<![\w+])\+[1-9][\d \-().]{5,22}\d'
    r'|(?<![\w\-.+/:#])(?:'
    r'\(\d{2,4}\)[ \-]?\d{3}[ \-]?\d{2,4}'
    r'|\d{3}([ .\-])\d{3}\1\d{4}'
    r'|0[1-9]\d{1,2}([ \-])\d{3}\2\d{2}\2\d{2}'
    r'|0[1-9]\d{1,3}[ \-]\d{3,4}[ \-]?\d{3,4}'
    r'|0[1-9]\d{8,9}'
    r'))(?![\w]|[.,\-:/]\d)',
  ),
  precheck: (s) => _countDigits(s, 8),
  replace: (m, mask) {
    final t = m[0]!;
    return isPlausiblePhone(t) ? mask.identifier(t) : t;
  },
);

final RegExp _doubleSeparator = RegExp(r'[ \-.]{2}');

/// Structural validation of a phone candidate (see [phoneNumberRule]).
bool isPlausiblePhone(String t) {
  var digits = 0, dots = 0, open = 0, close = 0;
  for (final c in t.codeUnits) {
    if (c >= 0x30 && c <= 0x39) {
      digits++;
    } else if (c == 0x2e) {
      dots++;
    } else if (c == 0x28) {
      open++;
    } else if (c == 0x29) {
      close++;
    }
  }
  if (open != close || open > 1) return false;
  if (t.startsWith('+')) {
    if (digits < 8 || digits > 15) return false;
    if (dots == 1) return false; // "+1234567.89" is an amount
    if (_doubleSeparator.hasMatch(t)) return false;
    return true;
  }
  return digits >= 9 && digits <= 12;
}

// ---------------------------------------------------------------------------
// highEntropySecret (opt-in)
// ---------------------------------------------------------------------------

/// Long hex strings (at least [minLength] chars, containing both digits and
/// letters) and long base64/base64url strings (upper case, lower case and
/// digits present, Shannon entropy >= 3.5 bits per char).
RedactionRule highEntropySecretRule(int minLength) {
  final n = math.max(16, minLength);
  return RedactionRule(
    name: 'highEntropySecret',
    pattern: RegExp(
      '(?<![A-Za-z0-9+/_\\-])[A-Za-z0-9+/_\\-]{$n,8192}={0,2}'
      '(?![A-Za-z0-9+/_\\-=])',
    ),
    precheck: (s) => s.length >= n,
    replace: (m, mask) {
      final t = m[0]!;
      return looksHighEntropy(t) ? mask.secret() : t;
    },
  );
}

final RegExp _hex = RegExp(r'^[0-9A-Fa-f]+$');

/// Heuristic used by [highEntropySecretRule].
bool looksHighEntropy(String t) {
  final body = t.replaceAll('=', '');
  if (_hex.hasMatch(body)) {
    var digit = false, letter = false;
    for (final c in body.codeUnits) {
      if (c <= 0x39) {
        digit = true;
      } else {
        letter = true;
      }
    }
    return digit && letter;
  }
  var upper = false, lower = false, digit = false;
  final counts = <int, int>{};
  for (final c in body.codeUnits) {
    if (c >= 0x41 && c <= 0x5a) upper = true;
    if (c >= 0x61 && c <= 0x7a) lower = true;
    if (c >= 0x30 && c <= 0x39) digit = true;
    counts[c] = (counts[c] ?? 0) + 1;
  }
  if (!(upper && lower && digit)) return false;
  var entropy = 0.0;
  for (final k in counts.values) {
    final p = k / body.length;
    entropy -= p * math.log(p) / math.ln2;
  }
  return entropy >= 3.5;
}
