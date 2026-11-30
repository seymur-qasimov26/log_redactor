// ignore_for_file: avoid_print

import 'dart:async';

import 'package:log_redactor/log_redactor.dart';
import 'package:test/test.dart';

void main() {
  group('runRedacted', () {
    test('redacts print in debug', () {
      final lines = <String>[];
      runRedacted(
        () => print('password=hunter2 user@example.com'),
        isRelease: false,
        output: lines.add,
      );
      expect(lines, ['password=[REDACTED] [REDACTED]']);
    });

    test('silences print in release', () {
      final lines = <String>[];
      runRedacted(() => print('anything'), isRelease: true, output: lines.add);
      expect(lines, isEmpty);
    });

    test('silenceInRelease: false still redacts in release', () {
      final lines = <String>[];
      runRedacted(
        () => print('password=x1'),
        isRelease: true,
        silenceInRelease: false,
        output: lines.add,
      );
      expect(lines, ['password=[REDACTED]']);
    });

    test('forwards to the parent zone print when no output is given', () {
      final parentLines = <String>[];
      runZoned(
        () => runRedacted(() => print('token=abc'), isRelease: false),
        zoneSpecification: ZoneSpecification(
          print: (_, _, _, line) => parentLines.add(line),
        ),
      );
      expect(parentLines, ['token=[REDACTED]']);
    });

    test('covers async continuations, timers and microtasks', () async {
      final lines = <String>[];
      await runRedacted(
        () async {
          await Future<void>.delayed(Duration.zero);
          print('a password=1');
          scheduleMicrotask(() => print('b password=2'));
          await Future<void>.delayed(const Duration(milliseconds: 1));
          Timer.run(() => print('c password=3'));
          await Future<void>.delayed(const Duration(milliseconds: 5));
        },
        isRelease: false,
        output: lines.add,
      );
      expect(lines, [
        'a password=[REDACTED]',
        'b password=[REDACTED]',
        'c password=[REDACTED]',
      ]);
    });

    test('returns the body result and passes zone values', () {
      final v = runRedacted(() => Zone.current[#k], zoneValues: {#k: 42});
      expect(v, 42);
    });

    test('custom redactor', () {
      final lines = <String>[];
      runRedacted(
        () => print('card 4111111111111111'),
        redactor: Redactor(maskStyle: MaskStyle.keepLast4),
        isRelease: false,
        output: lines.add,
      );
      expect(lines, ['card [REDACTED-1111]']);
    });

    test('chains to a base zone specification print handler', () {
      final lines = <String>[];
      runRedacted(
        () => print('password=x1'),
        isRelease: false,
        zoneSpecification: ZoneSpecification(
          print: (_, _, _, line) => lines.add('base:$line'),
        ),
      );
      expect(lines, ['base:password=[REDACTED]']);
    });

    test('fails closed if a rule throws', () {
      final lines = <String>[];
      final broken = Redactor(
        customRules: [
          RedactionRule(
            name: 'broken',
            pattern: RegExp('x'),
            replace: (_, _) => throw StateError('boom'),
          ),
        ],
      );
      runRedacted(
        () => print('secret xxxxx'),
        redactor: broken,
        isRelease: false,
        output: lines.add,
      );
      expect(lines, [redactionFailedLine]);
    });
  });

  group('runRedactedGuarded', () {
    test('redacts prints and reports uncaught async errors', () async {
      final lines = <String>[];
      final errors = <Object>[];
      final done = Completer<void>();
      runRedactedGuarded(
        () {
          print('token=abc');
          Future<void>(() => throw StateError('boom'));
        },
        (e, s) {
          errors.add(e);
          done.complete();
        },
        isRelease: false,
        output: lines.add,
      );
      await done.future;
      expect(lines, ['token=[REDACTED]']);
      expect(errors.single, isA<StateError>());
    });
  });

  group('redactingDebugPrint', () {
    test('redacts and forwards wrapWidth', () {
      final calls = <(String?, int?)>[];
      final dp = redactingDebugPrint(
        (m, {wrapWidth}) => calls.add((m, wrapWidth)),
        isRelease: false,
      );
      dp('password=x1', wrapWidth: 80);
      dp(null);
      expect(calls, [('password=[REDACTED]', 80), (null, null)]);
    });

    test('silenced in release', () {
      var called = false;
      final dp = redactingDebugPrint(
        (m, {wrapWidth}) => called = true,
        isRelease: true,
      );
      dp('x');
      expect(called, isFalse);
    });
  });

  test('isReleaseBuild is false under dart test', () {
    expect(isReleaseBuild, isFalse);
  });
}
