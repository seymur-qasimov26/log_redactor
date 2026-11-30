import 'package:log_redactor/log_redactor.dart';
import 'package:test/test.dart';

void main() {
  final r = Redactor();

  group('redactMap', () {
    test('masks sensitive keys and redacts other strings, deeply', () {
      final input = <String, Object?>{
        'username': 'demo',
        'password': 'hunter2',
        'accessToken': 'Bearer abc123',
        'profile': {
          'email': 'user@example.com',
          'phones': ['+10000000000', 'n/a'],
          'client_secret': {'nested': 'value'},
        },
        'note': 'call +10000000000',
        'count': 3,
        'active': true,
        'missing': null,
        'pwd': null,
      };
      expect(r.redactMap(input), {
        'username': 'demo',
        'password': '[REDACTED]',
        'accessToken': 'Bearer [REDACTED]',
        'profile': {
          'email': '[REDACTED]',
          'phones': ['[REDACTED]', 'n/a'],
          'client_secret': '[REDACTED]',
        },
        'note': 'call [REDACTED]',
        'count': 3,
        'active': true,
        'missing': null,
        'pwd': null,
      });
    });

    test('does not modify the input', () {
      final input = {'password': 'x'};
      r.redactMap(input);
      expect(input, {'password': 'x'});
    });

    test('non-string keys are kept and values redacted', () {
      expect(r.redactMap({1: 'user@example.com'}), {1: '[REDACTED]'});
    });

    test('cyclic structures terminate', () {
      final m = <String, Object?>{};
      m['self'] = m;
      expect(() => r.redactMap(m), returnsNormally);
    });

    test('redactValue on lists', () {
      expect(r.redactValue(['password=x1', 42, null]), [
        'password=[REDACTED]',
        42,
        null,
      ]);
    });
  });

  group('redactHeaders', () {
    test('single-value headers', () {
      expect(
        r.redactHeaders({
          'Authorization': 'Bearer abc.def.ghi',
          'Content-Type': 'application/json',
          'X-Api-Key': 'abc123',
          'Cookie': 'sid=1; theme=dark',
          'X-Debug': 'user=user@example.com',
        }),
        {
          'Authorization': 'Bearer [REDACTED]',
          'Content-Type': 'application/json',
          'X-Api-Key': '[REDACTED]',
          'Cookie': '[REDACTED]',
          'X-Debug': 'user=[REDACTED]',
        },
      );
    });

    test('multi-value headers and case-insensitive names', () {
      expect(
        r.redactHeaders({
          'set-cookie': ['a=1', 'b=2'],
          'accept': ['*/*'],
          'AUTHORIZATION': ['Basic dXNlcjpwYXNz'],
        }),
        {
          'set-cookie': ['[REDACTED]', '[REDACTED]'],
          'accept': ['*/*'],
          'AUTHORIZATION': ['Basic [REDACTED]'],
        },
      );
    });

    test('isSensitiveKey', () {
      expect(r.isSensitiveKey('Proxy-Authorization'), isTrue);
      expect(r.isSensitiveKey('x-xsrf-token'), isTrue);
      expect(r.isSensitiveKey('content-length'), isFalse);
    });
  });
}
