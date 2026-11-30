// ignore_for_file: avoid_print

import 'package:log_redactor/log_redactor.dart';

void main() {
  // 1. Redact a string directly.
  final redactor = Redactor(maskStyle: MaskStyle.keepLast4);
  print(
    redactor.redact(
      '{email: user@example.com, password: hunter2, card: 4111 1111 1111 1111}',
    ),
  );
  // {email: [REDACTED], password: [REDACTED], card: [REDACTED-1111]}

  // 2. Redact structured data and headers before logging them.
  print(
    redactor.redactHeaders({
      'Authorization': 'Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ4In0.c2ln',
      'Accept': 'application/json',
    }),
  );
  // {Authorization: Bearer [REDACTED], Accept: application/json}

  // 3. Route every print() in the app through the redactor.
  //    In release builds (dart compile exe, Flutter --release) the lines are
  //    dropped entirely.
  runRedacted(() {
    print('GET /me?access_token=abc123&page=2');
    // GET /me?access_token=[REDACTED]&page=2
    print('call +10000000000 or mail user@example.com');
    // call [REDACTED] or mail [REDACTED]
  });

  // 4. Custom rule.
  final custom = Redactor(
    customRules: [
      RedactionRule(name: 'employeeId', pattern: RegExp(r'\bEMP-\d{6}\b')),
    ],
  );
  print(custom.redact('approved by EMP-000123'));
  // approved by [REDACTED]
}
