## 0.1.1

- README: author section.

## 0.1.0

- Initial release.
- `Redactor` with built-in rules for URL credentials, sensitive keys (JSON,
  Dart maps, query strings, form bodies, header lines), `Bearer`/`Basic`
  credentials, JWTs, well-known vendor key prefixes and PEM private keys,
  emails, Luhn-checked card numbers and phone numbers.
- Opt-in high-entropy secret detection (`BuiltInRule.highEntropySecret`).
- Custom `RedactionRule`s and `MaskStyle.full` / `MaskStyle.keepLast4`.
- `redactMap`, `redactValue` and `redactHeaders` for structured data.
- `runRedacted`, `runRedactedGuarded` and `redactingZoneSpecification` to
  redact `print` (silenced in release builds), and `redactingDebugPrint` for
  Flutter's `debugPrint`.
