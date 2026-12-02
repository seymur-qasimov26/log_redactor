# log_redactor

Removes secrets and personal data from log output before it reaches a
console, a device log or a crash reporter.

- Redacts bearer tokens and `Authorization` headers, JWTs, passwords and other
  sensitive keys in JSON, Dart map `toString()`, query strings and form bodies,
  URL credentials, well-known API key formats, PEM private keys, email
  addresses, phone numbers and Luhn-checked card numbers.
- `runRedacted` wraps `print` in a zone: redacted in debug, **silent** in
  release builds.
- Helpers for maps and HTTP headers, custom rules, and full or last-4 masking.
- Pure Dart with no dependencies. Works in Flutter (mobile, desktop and web)
  and on the command line.

```dart
import 'package:log_redactor/log_redactor.dart';

void main() {
  final redactor = Redactor();
  print(redactor.redact(
    '{Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ4In0.c2ln, '
    'password: hunter2, email: user@example.com}',
  ));
  // {Authorization: Bearer [REDACTED], password: [REDACTED], email: [REDACTED]}
}
```

## Silence or redact every `print`

```dart
void main() {
  runRedacted(() {
    // Everything printed in here, including from async code, timers and
    // packages, is redacted. In release builds it is dropped.
    runMyApp();
  });
}
```

`runRedacted(body, {redactor, silenceInRelease = true, isRelease, output, zoneSpecification, zoneValues})`:

| Parameter | Meaning |
| --- | --- |
| `redactor` | The `Redactor` to use (default `Redactor.standard`). |
| `silenceInRelease` | Drop every line in release builds (default `true`). Set to `false` to keep redacted output in release. |
| `isRelease` | Defaults to `isReleaseBuild` (`bool.fromEnvironment('dart.vm.product')`, the flag Flutter's `kReleaseMode` uses). Override in tests. |
| `output` | Where redacted lines go. Defaults to the parent zone's `print`. Use it to forward to a logger or file. |

`runRedactedGuarded(body, onError, ...)` does the same with
`runZonedGuarded`. If you already build your own zone, use
`redactingZoneSpecification(...)` and pass it as `zoneSpecification`.

If a rule throws, the line is replaced by
`[log line dropped: redaction failed]`: redaction fails closed.

## Flutter

The package does not depend on Flutter. Wire it up in `main()`:

```dart
import 'dart:async';

import 'package:flutter/foundation.dart';
import 'package:flutter/widgets.dart';
import 'package:log_redactor/log_redactor.dart';

void main() {
  // debugPrint is NOT silenced in release by Flutter itself.
  debugPrint = redactingDebugPrint(debugPrint);

  runRedactedGuarded(
    () {
      WidgetsFlutterBinding.ensureInitialized();
      runApp(const MyApp());
    },
    (error, stack) {
      // onError runs outside the redacting zone: redact explicitly.
      if (kDebugMode) {
        debugPrint(Redactor.standard.redact('Uncaught: $error\n$stack'));
      }
      // Report to your crash reporter here, redacting messages first.
    },
  );
}
```

`WidgetsFlutterBinding.ensureInitialized()` and `runApp` must run in the same
zone, so call both inside the body.

`redactingDebugPrint` has the same signature as Flutter's
`DebugPrintCallback` (`void Function(String? message, {int? wrapWidth})`), so
the assignment above type-checks without this package importing Flutter.

## Structured data and headers

```dart
final r = Redactor();

r.redactMap({'user': 'demo', 'password': 'x', 'profile': {'email': 'user@example.com'}});
// {user: demo, password: [REDACTED], profile: {email: [REDACTED]}}

r.redactHeaders({'Authorization': 'Bearer abc', 'Set-Cookie': ['a=1', 'b=2']});
// {Authorization: Bearer [REDACTED], Set-Cookie: [[REDACTED], [REDACTED]]}
```

These are independent of any HTTP client. With an interceptor-based client,
log `redactor.redactHeaders(options.headers)` and
`redactor.redactValue(options.data)` instead of the raw objects. Prefer
redacting structured data: it masks a whole object under a sensitive key,
which text redaction cannot.

## Rules

Built-in rules run in this order, then custom rules.

| `BuiltInRule` | Matches | Default |
| --- | --- | --- |
| `urlCredentials` | `scheme://user:password@host` (password only) | on |
| `sensitiveKeys` | Values of sensitive keys: `"password":"..."`, `password: ...`, `password=...`, `\"password\":\"...\"`, `Authorization: Bearer ...` | on |
| `authorizationScheme` | `Bearer <token>` / `Basic <credentials>` in free text (prose such as "Bearer authentication" is kept) | on |
| `jwt` | `eyJ...` header plus two or more base64url segments (JWS and JWE) | on |
| `vendorTokens` | Self-identifying key formats (`AKIA...`, `ghp_...`, `github_pat_...`, `glpat-...`, `sk_live_...`, `xoxb-...`, `AIza...`, `sk-...`) and PEM `PRIVATE KEY` blocks | on |
| `email` | Email addresses (`icon@2x.png`-style asset names are kept) | on |
| `cardNumber` | 13-19 digits, contiguous or grouped 4-4-4-4(-3), 4-6-5, 4-6-4, with a card network prefix and a valid Luhn checksum | on |
| `phoneNumber` | `+` followed by 8-15 digits (E.164, with spaces, hyphens or parentheses), `(000) 000-0000`, `000-000-0000`, and trunk-prefixed local numbers such as `050 000 00 00` or `07700 900000` | on |
| `highEntropySecret` | Long hex (>= `minSecretLength`, digits and letters) or base64-like strings (upper, lower and digits, entropy >= 3.5 bits/char) | **off** |

### Sensitive keys

Default keys: `password`, `passwd`, `pass`, `pwd`, `secret`, `token`,
`access_token`, `refresh_token`, `id_token`, `auth_token`, `session_token`,
`csrf_token`, `xsrf_token`, `x-csrf-token`, `x-xsrf-token`, `x-auth-token`,
`api_key`, `apikey`, `x-api-key`, `client_secret`, `private_key`,
`authorization`, `proxy-authorization`, `cookie`, `set-cookie`, `session_id`,
`otp`, `cvv`, `cvc`. Any key containing `password`, `passwd` or `secret` is
also sensitive.

Keys are compared case-insensitively, ignoring `_`, `-` and `.`, using the
last path segment, so `accessToken`, `ACCESS_TOKEN`, `access-token`,
`user.accessToken` and `user[access_token]` all match `access_token`.
`token_type` and `expires_in` do not.

```dart
Redactor(extraSensitiveKeys: ['pin', 'national_id']); // extend the defaults
Redactor(sensitiveKeys: ['pin'], sensitiveKeySubstrings: []); // replace them
```

Value extent:

- quoted values (`"..."`, `'...'`, `\"...\"`) are masked up to the closing
  quote, escapes included;
- `key: value` (maps, headers, prose) is masked up to the next `,` `}` `]`
  quote, `&` or line end, so passwords containing spaces are covered;
- `key=value` (query strings, form bodies, logfmt) is masked up to the next
  whitespace, `&`, `;`, `,` or bracket;
- `null`, empty values and nested objects (`"token": {...}`) are left as
  they are. Use `redactMap` when an entire object must disappear.

### Why `highEntropySecret` is off by default

Logs are full of long hex and base64 strings that are not secrets and that
you need when debugging: commit and content hashes, ETags, request and trace
ids, cache keys, file checksums, encoded cursors. A length-plus-entropy
heuristic cannot tell them apart from an API key, so enabling it by default
would hide useful data in exactly the logs where it matters. The other rules
already cover secrets that have structure (keys, JWTs, vendor prefixes,
bearer credentials). Turn it on when your logs carry free-floating opaque
secrets:

```dart
Redactor(
  builtIns: {...BuiltInRule.defaults, BuiltInRule.highEntropySecret},
  minSecretLength: 40,
);
```

### Avoiding false positives

The numeric rules are conservative on purpose. These are kept unchanged
(see `test/false_positives_test.dart`):

- dates and times (`2026-11-30`, `2026-11-30T10:00:00+03:00`, `+05:30`);
- epoch timestamps in seconds, milliseconds and microseconds;
- UUIDs, `#`-prefixed order numbers, zero-padded ids such as `0012345678`,
  and bare digit runs such as `1000234567`;
- amounts (`1,234,567.89`, `+1234567.89`), IPv4/IPv6 addresses, versions,
  coordinates.

How: bare digit runs are only treated as phone numbers when they start with
`+` or a trunk `0` followed by a non-zero digit; card candidates need a card
network prefix (2-series, 3, 4, 5 or 6) and a valid Luhn checksum; numbers
glued to `-`, `.`, `:`, `/`, `#` or other digits are skipped.

Known trade-offs:

- three groups shaped like `000 000 0000` are treated as a phone number,
  even when they are something else;
- a 10-11 digit id starting with `0` and a non-zero digit (`0123456789`)
  looks like a local phone number and is masked;
- text inside a structured value under a sensitive key (`"token": {...}`)
  is not masked by text redaction (see above).

## Custom rules and masking

```dart
final redactor = Redactor(
  maskStyle: MaskStyle.keepLast4, // [REDACTED-1111] for cards and phones
  placeholder: '[REDACTED]',
  customRules: [
    RedactionRule(name: 'employeeId', pattern: RegExp(r'\bEMP-\d{6}\b')),
    RedactionRule(
      name: 'iban',
      pattern: RegExp(r'\b[A-Z]{2}\d{2}[A-Z0-9]{10,30}\b'),
      precheck: (s) => s.length >= 15, // optional cheap pre-filter
      replace: (m, mask) => mask.identifier(m[0]!),
    ),
  ],
);
```

- `MaskStyle.full` (default) replaces every value with the placeholder.
- `MaskStyle.keepLast4` keeps the last four digits of card and phone numbers
  that have at least eight digits. Secrets and emails are always masked in
  full: a partial secret only helps an attacker.
- A replacer returns `m[0]!` to leave a match unchanged, `mask.secret()` for
  a full mask and `mask.identifier(value)` to honour `keepLast4`.
- `builtIns: {...}` chooses which built-in rules run; `builtIns: {}` runs
  only your rules.

## Performance

- Every regular expression is compiled once, when the `Redactor` (or the
  library) is created. Create a `Redactor` once and reuse it, or use
  `Redactor.standard`.
- Strings shorter than five characters are returned immediately, and a
  string no rule touches is returned as the same instance.
- Most rules start with a cheap pre-check (contains `@`, `eyJ`, `://`, `:` or
  `=`, or at least 8/13 digits) and skip their regular expression when it
  fails.
- Each rule is one left-to-right scan with bounded quantifiers and no nested
  repetition, so the cost is O(rules x length) without catastrophic
  backtracking. Rough figure: under 1 µs for a short log line and about
  0.3 ms per kilobyte of dense, numbers-heavy text on a laptop.
- In release builds with `silenceInRelease: true`, lines are dropped before
  any redaction runs.

## What this package does not do

- It only intercepts `print` (and `debugPrint` if you wrap it). It does not
  see `stdout.write`, `stderr`, `dart:developer` `log()`, platform-native
  logs, or analytics and crash-report payloads. Redact those explicitly with
  `redact`, `redactMap` or `redactValue`.
- Pattern matching is best effort. It reduces accidental leaks; it is not a
  substitute for not logging secrets in the first place.
- It does not redact names, addresses or free-form personal data that has no
  recognisable shape. Add custom rules or keys for fields specific to your
  domain.

## License

MIT


## Author

Created with ❤️ by [Seymur Qasimov](https://github.com/seymur-qasimov26)
