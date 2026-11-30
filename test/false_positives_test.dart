import 'package:log_redactor/log_redactor.dart';
import 'package:test/test.dart';

/// Lines that look numeric or structured but contain nothing sensitive.
/// Every one of them must come out of the default redactor unchanged.
const benign = <String>[
  // Dates and times.
  '2026-11-30',
  '2026-11-30 12:34:56',
  '2026-11-30T12:34:56.789Z',
  '2026-11-30T10:00:00+03:00',
  '2026-11-30T10:00:00+0530',
  'tz offset +05:30',
  '30.11.2026 09:15',
  '11/30/2026',
  'took 00:01:23.456',
  // Epoch timestamps (s, ms, us).
  'ts=1700000000',
  'ts=1700000000000',
  'ts=1764460800123',
  'ts=1700000000000000',
  // Ids.
  'id 123e4567-e89b-12d3-a456-426614174000',
  'id 123E4567-E89B-12D3-A456-426614174000',
  'id 12345678-1234-1234-1234-123456789012',
  'order #100234567',
  'order #4111111111111111',
  'order no 1000234567',
  'invoice 0012345678',
  'user_id=123456789',
  'request-id: 7f9c2ba4e88f827d',
  'commit 3f2a9c1',
  // Amounts.
  'price 1,234,567.89',
  'total 1234567.89 USD',
  'delta +1500.00',
  'delta +1234567.89',
  'balance -12345678.90',
  // Network / versions.
  'host 192.168.100.200:8080',
  'ipv6 2001:db8::8a2e:370:7334',
  'version 1.2.3+45',
  'build 2026.11.30.1',
  // Sizes and measurements.
  'downloaded 10485760 bytes',
  'coords 40.712776,-74.005974',
  'size 1920x1080',
  // Misc strings.
  'status 200 OK in 123 ms',
  'Bearer token missing',
  'Basic authentication required',
  'see https://example.com/docs?page=2&sort=asc',
  'token_type=bearer expires_in=3600',
  'asset assets/images/icon@2x.png',
  'package com.example.sample_app',
];

void main() {
  final r = Redactor();
  for (final line in benign) {
    test('unchanged: $line', () => expect(r.redact(line), line));
  }

  test('Luhn alone is not enough: 1-prefixed 16-digit ids are kept', () {
    // 1000000000000008 passes Luhn but has no card network prefix.
    expect(luhnValid('1000000000000008'), isTrue);
    expect(r.redact('ref 1000000000000008'), 'ref 1000000000000008');
  });

  test('isPlausibleCardNumber', () {
    expect(isPlausibleCardNumber('4111111111111111'), isTrue);
    expect(isPlausibleCardNumber('2223003122003222'), isTrue);
    expect(isPlausibleCardNumber('4111111111111112'), isFalse);
    expect(isPlausibleCardNumber('411111111111'), isFalse);
    expect(isPlausibleCardNumber('9111111111111111'), isFalse);
  });
}
