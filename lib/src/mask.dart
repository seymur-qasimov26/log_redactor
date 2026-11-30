/// How partially identifying values (card and phone numbers) are masked.
///
/// Secrets (passwords, tokens, JWTs, API keys, cookies) and email addresses
/// are always replaced in full, whatever the style: keeping a few characters
/// of a secret only makes it easier to guess.
enum MaskStyle {
  /// Replace the whole value with the placeholder, e.g. `[REDACTED]`.
  full,

  /// Keep the last four digits, e.g. `[REDACTED-1111]`.
  ///
  /// Applies to card and phone numbers only, and only when the value has at
  /// least eight digits, so that at most half of a number is ever revealed.
  keepLast4,
}

/// Produces replacement text for redacted values.
///
/// A [Masker] is passed to every [RedactionRule] replacer so that custom rules
/// produce output consistent with the built-in ones.
final class Masker {
  /// Creates a masker that uses [placeholder] and [style].
  const Masker({this.placeholder = '[REDACTED]', this.style = MaskStyle.full});

  /// The text written in place of a redacted value.
  final String placeholder;

  /// Whether identifiers keep their last four digits.
  final MaskStyle style;

  static final RegExp _nonDigit = RegExp(r'\D');

  /// Replacement for a secret. Always the bare [placeholder].
  String secret() => placeholder;

  /// Replacement for an identifier such as a card or phone number.
  ///
  /// With [MaskStyle.keepLast4] and at least eight digits in [value], the
  /// last four digits are kept: `[REDACTED-1111]`. Otherwise the bare
  /// [placeholder] is returned.
  String identifier(String value) {
    if (style == MaskStyle.full) return placeholder;
    final digits = value.replaceAll(_nonDigit, '');
    if (digits.length < 8) return placeholder;
    final last = digits.substring(digits.length - 4);
    if (placeholder.endsWith(']')) {
      return '${placeholder.substring(0, placeholder.length - 1)}-$last]';
    }
    return '$placeholder-$last';
  }
}
