import 'package:log_redactor/log_redactor.dart';
import 'package:test/test.dart';

// All fixtures are synthetic: example.com addresses, +10000000000-style
// numbers, public test card numbers and made-up tokens.
const jwt = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.c2lnbmF0dXJlLXRlc3Q';

void main() {
  final r = Redactor();

  group('sensitive keys', () {
    test('Dart map toString', () {
      expect(
        r.redact('{username: demo, password: hunter2, retries: 3}'),
        '{username: demo, password: [REDACTED], retries: 3}',
      );
    });

    test('colon values run to the end of the field (spaces included)', () {
      expect(
        r.redact('{email: x, password: pa ss word, n: 1}'),
        '{email: x, password: [REDACTED], n: 1}',
      );
      expect(r.redact('[password: a b]'), '[password: [REDACTED]]');
    });

    test('equals values are a single token (logfmt)', () {
      expect(
        r.redact('password=x1 user=demo'),
        'password=[REDACTED] user=demo',
      );
    });

    test('JSON', () {
      expect(
        r.redact('{"user":"demo","password":"hunter2 with spaces"}'),
        '{"user":"demo","password":"[REDACTED]"}',
      );
    });

    test('JSON with escaped quotes inside the value', () {
      expect(
        r.redact(r'{"password":"a\"b","x":1}'),
        '{"password":"[REDACTED]","x":1}',
      );
    });

    test('JSON encoded inside a JSON string', () {
      expect(
        r.redact(r'{"body":"{\"refresh_token\":\"abc123\",\"n\":1}"}'),
        r'{"body":"{\"refresh_token\":\"[REDACTED]\",\"n\":1}"}',
      );
    });

    test('query string and form body', () {
      expect(
        r.redact('GET /login?user=demo&access_token=abc123&page=2'),
        'GET /login?user=demo&access_token=[REDACTED]&page=2',
      );
      expect(
        r.redact('grant_type=password&client_secret=s3cr3t&scope=all'),
        'grant_type=password&client_secret=[REDACTED]&scope=all',
      );
    });

    test('key spelling variants are case- and separator-insensitive', () {
      for (final k in [
        'accessToken',
        'ACCESS_TOKEN',
        'access-token',
        'Refresh_Token',
        'apiKey',
        'API_KEY',
        'X-Api-Key',
        'clientSecret',
        'user.password',
        'user[password]',
      ]) {
        expect(r.redact('$k=abc123xyz'), '$k=[REDACTED]', reason: k);
      }
    });

    test('substring keys (newPassword, db_secret_v2)', () {
      expect(
        r.redact('newPassword: x1, confirm_password: x1'),
        'newPassword: [REDACTED], confirm_password: [REDACTED]',
      );
      expect(r.redact('db_secret_v2=abc'), 'db_secret_v2=[REDACTED]');
    });

    test('Authorization header keeps scheme', () {
      expect(
        r.redact('{Authorization: Bearer $jwt, Accept: */*}'),
        '{Authorization: Bearer [REDACTED], Accept: */*}',
      );
      expect(
        r.redact('"Authorization": "Basic dXNlcjpwYXNz"'),
        '"Authorization": "Basic [REDACTED]"',
      );
    });

    test('header line with cookie list', () {
      expect(
        r.redact('Cookie: sid=abc123; theme=dark\nAccept: */*'),
        'Cookie: [REDACTED]\nAccept: */*',
      );
    });

    test('null, empty and structured values are left alone', () {
      expect(r.redact('{"password": null}'), '{"password": null}');
      expect(r.redact('{"password": ""}'), '{"password": ""}');
      // Text redaction cannot know which nested values belong to a
      // sensitive object; use redactMap for structured data.
      expect(
        r.redact('{"token": {"value": "abc123"}}'),
        '{"token": {"value": "abc123"}}',
      );
      expect(
        r.redactMap({
          'token': {'value': 'abc123'},
        }),
        {'token': '[REDACTED]'},
      );
    });

    test('keys nested in a non-sensitive quoted value are still found', () {
      expect(
        r.redact('{"note":"password: hunter2"}'),
        '{"note":"password: [REDACTED]"}',
      );
    });

    test('non-sensitive keys that merely contain "token" are kept', () {
      expect(
        r.redact('{"token_type":"bearer","expires_in":3600}'),
        '{"token_type":"bearer","expires_in":3600}',
      );
    });

    test('custom key list replaces defaults; extra keys extend them', () {
      final only = Redactor(sensitiveKeys: ['pin'], sensitiveKeySubstrings: []);
      expect(only.redact('pin=1234 password=x'), 'pin=[REDACTED] password=x');
      final extra = Redactor(extraSensitiveKeys: ['pin']);
      expect(
        extra.redact('pin=1234 password=x'),
        'pin=[REDACTED] password=[REDACTED]',
      );
    });
  });

  group('bearer / basic in free text', () {
    test('masks token-like credentials', () {
      expect(
        r.redact('sending Bearer abc123def456 to server'),
        'sending Bearer [REDACTED] to server',
      );
      expect(r.redact('basic dXNlcjpwYXNzd29yZA=='), 'basic [REDACTED]');
    });

    test('leaves prose alone', () {
      const s = 'Bearer authentication failed; Basic Authentication disabled';
      expect(r.redact(s), s);
    });
  });

  group('JWT', () {
    test('bare JWT is masked', () {
      expect(r.redact('token issued: $jwt.'), 'token issued: [REDACTED].');
    });

    test('unsigned JWT (empty signature) is masked', () {
      expect(
        r.redact('t eyJhbGciOiJub25lIn0.eyJzdWIiOiJ4In0. end'),
        't [REDACTED] end',
      );
    });

    test('dotted identifiers are not JWTs', () {
      const s = 'package com.example.sample_app version 1.2.3';
      expect(r.redact(s), s);
    });
  });

  group('URL credentials', () {
    test('password in userinfo is masked', () {
      expect(
        r.redact('connect https://demo:s3cret@db.example.com/x'),
        'connect https://demo:[REDACTED]@db.example.com/x',
      );
    });
  });

  group('vendor tokens', () {
    test('well-known prefixes', () {
      for (final t in [
        'AKIA${'A' * 16}',
        'ghp_${'a1' * 18}',
        'sk_test_${'x' * 24}',
        'xoxb-0000000000-abcdefghij',
        'AIza${'0' * 35}',
        'sk-${'a1B2' * 6}',
      ]) {
        expect(r.redact('key $t end'), 'key [REDACTED] end', reason: t);
      }
    });

    test('PEM private key block', () {
      const pem =
          '-----BEGIN PRIVATE KEY-----\nMIIBVQIBADANBg\n'
          '-----END PRIVATE KEY-----';
      expect(r.redact('k=\n$pem\nok'), 'k=\n[REDACTED]\nok');
    });

    test('kebab-case "sk-" identifiers are kept', () {
      const s = 'class sk-very-long-css-class-name-here';
      expect(r.redact(s), s);
    });
  });

  group('email', () {
    test('masked', () {
      expect(r.redact('login user@example.com ok'), 'login [REDACTED] ok');
      expect(r.redact('<first.last+tag@mail.example.co.uk>'), '<[REDACTED]>');
    });

    test('asset names with @2x are not emails', () {
      const s = 'loading assets/icon@2x.png and logo@3x.webp';
      expect(r.redact(s), s);
    });
  });

  group('card numbers', () {
    test('test cards in common layouts', () {
      for (final c in [
        '4111111111111111',
        '4111 1111 1111 1111',
        '4111-1111-1111-1111',
        '5555555555554444',
        '378282246310005',
        '3782 822463 10005',
        '6011111111111117',
      ]) {
        expect(r.redact('card $c ok'), 'card [REDACTED] ok', reason: c);
      }
    });

    test('keepLast4', () {
      final k = Redactor(maskStyle: MaskStyle.keepLast4);
      expect(k.redact('card 4111 1111 1111 1111'), 'card [REDACTED-1111]');
    });

    test('Luhn-invalid 16 digits are kept', () {
      expect(r.redact('ref 4111111111111112'), 'ref 4111111111111112');
    });

    test('card number in a map value stored as int', () {
      expect(r.redactMap({'card': 4111111111111111}), {'card': '[REDACTED]'});
    });
  });

  group('phone numbers', () {
    test('E.164 and formatted international', () {
      for (final p in [
        '+10000000000',
        '+1 000 000 0000',
        '+1-000-000-0000',
        '+44 (0)20 0000 0000',
        '+990 00 000 00 00',
      ]) {
        expect(r.redact('call $p now'), 'call [REDACTED] now', reason: p);
      }
    });

    test('tel: URI', () {
      expect(r.redact('href=tel:+10000000000'), 'href=tel:[REDACTED]');
    });

    test('local formats', () {
      for (final p in [
        '(555) 010-0000',
        '555-010-0000',
        '555.010.0000',
        '050 000 00 00',
        '0500000000',
        '07700 900000',
        '020 0000 0000',
      ]) {
        expect(r.redact('call $p now'), 'call [REDACTED] now', reason: p);
      }
    });

    test('keepLast4', () {
      final k = Redactor(maskStyle: MaskStyle.keepLast4);
      expect(k.redact('phone +10000001234'), 'phone [REDACTED-1234]');
    });
  });

  group('custom rules and masking', () {
    test('custom rule with default replacement', () {
      final c = Redactor(
        customRules: [
          RedactionRule(name: 'employee', pattern: RegExp(r'\bEMP-\d{6}\b')),
        ],
      );
      expect(c.redact('by EMP-000123'), 'by [REDACTED]');
    });

    test('custom rule with replacer and precheck', () {
      var prechecks = 0;
      final c = Redactor(
        builtIns: {},
        customRules: [
          RedactionRule(
            name: 'iban',
            pattern: RegExp(r'\bXX\d{2}[A-Z0-9]{10,30}\b'),
            precheck: (s) {
              prechecks++;
              return s.contains('XX');
            },
            replace: (m, mask) => mask.identifier(m[0]!),
          ),
        ],
        maskStyle: MaskStyle.keepLast4,
      );
      expect(c.redact('iban XX00TEST00000000001234'), 'iban [REDACTED-1234]');
      expect(c.redact('nothing to see'), 'nothing to see');
      expect(prechecks, 2);
    });

    test('custom placeholder', () {
      final c = Redactor(placeholder: '***', maskStyle: MaskStyle.keepLast4);
      expect(
        c.redact('password=x1 card 4111111111111111'),
        'password=*** card ***-1111',
      );
    });

    test('keepLast4 never applies to secrets or emails', () {
      final k = Redactor(maskStyle: MaskStyle.keepLast4);
      expect(
        k.redact('password=abcdefgh12345678 user@example.com'),
        'password=[REDACTED] [REDACTED]',
      );
    });

    test('builtIns subset', () {
      final onlyEmail = Redactor(builtIns: {BuiltInRule.email});
      expect(
        onlyEmail.redact('user@example.com password=x'),
        '[REDACTED] password=x',
      );
    });

    test('rules are exposed in order', () {
      expect(r.rules.map((x) => x.name), [
        'urlCredentials',
        'sensitiveKeys',
        'authorizationScheme',
        'jwt',
        'vendorTokens',
        'email',
        'cardNumber',
        'phoneNumber',
      ]);
    });
  });

  group('high-entropy secrets (opt-in)', () {
    final h = Redactor(
      builtIns: {...BuiltInRule.defaults, BuiltInRule.highEntropySecret},
    );
    const hex =
        '9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08';
    const b64 = 'Zm9vYmFyQmF6UXV4MTIzNDU2Nzg5MEFiQ2RFZkdoSWo';

    test('off by default', () {
      expect(r.redact('sha $hex'), 'sha $hex');
    });

    test('long hex and base64 are masked when enabled', () {
      expect(h.redact('sha $hex'), 'sha [REDACTED]');
      expect(h.redact('k $b64 end'), 'k [REDACTED] end');
    });

    test('UUIDs, words and paths survive even when enabled', () {
      const s =
          'id 123e4567-e89b-12d3-a456-426614174000 '
          'AbstractSingletonProxyFactoryBeanImpl lib/src/some/long/path';
      expect(h.redact(s), s);
    });

    test('minSecretLength', () {
      final strict = Redactor(
        builtIns: {BuiltInRule.highEntropySecret},
        minSecretLength: 80,
      );
      expect(strict.redact('sha $hex'), 'sha $hex');
    });
  });

  group('general', () {
    test('short and plain strings are returned unchanged (identical)', () {
      const s = 'ok';
      expect(identical(r.redact(s), s), isTrue);
      const plain = 'Fetching location... status 200';
      expect(identical(r.redact(plain), plain), isTrue);
    });

    test('idempotent', () {
      const s =
          '{Authorization: Bearer $jwt, password: "p w", '
          'email: user@example.com, card: 4111 1111 1111 1111, '
          'phone: +10000000000} https://a:b@example.com';
      for (final red in [r, Redactor(maskStyle: MaskStyle.keepLast4)]) {
        final once = red.redact(s);
        expect(red.redact(once), once);
      }
    });

    test('mixed line from the original use case', () {
      final out = r.redact(
        '{Authorization: Bearer $jwt, password: hunter2, '
        '"refreshToken":"abc123"} raw $jwt url?refresh_Token=zzz&x=1',
      );
      expect(out, isNot(contains(jwt)));
      expect(out, isNot(contains('hunter2')));
      expect(out, isNot(contains('abc123')));
      expect(out, isNot(contains('zzz')));
      expect(out, contains('x=1'));
    });

    test('top-level redact uses the standard redactor', () {
      expect(redact('password=x1'), 'password=[REDACTED]');
    });

    test('large input stays fast (no catastrophic backtracking)', () {
      final big = StringBuffer();
      for (var i = 0; i < 2000; i++) {
        big.write(
          '{"id":$i,"name":"item $i","price":${i}9.99,'
          '"at":"2026-01-01T00:00:00Z","password":"p$i"} ',
        );
      }
      big.write('a' * 50000);
      big.write('1' * 50000);
      final sw = Stopwatch()..start();
      final out = r.redact(big.toString());
      sw.stop();
      expect(out, isNot(contains('"p1"')));
      expect(sw.elapsedMilliseconds, lessThan(3000));
    });
  });
}
