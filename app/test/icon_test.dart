import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';

/// How wide and high the PNG in [b] says it is.
(int, int) png(Uint8List b) {
  final d = ByteData.sublistView(b);
  expect(b.sublist(1, 4), 'PNG'.codeUnits);
  return (d.getUint32(16), d.getUint32(20));
}

void main() {
  test('the icon has every size Windows asks for, up to 250%', () {
    final b = File('windows/runner/resources/app_icon.ico').readAsBytesSync();
    final d = ByteData.sublistView(b);
    // A list of pictures: 16 bytes each after the first 6; a 0 is 256.
    final sizes = {
      for (var i = 0; i < d.getUint16(4, Endian.little); i++)
        (d.getUint8(6 + 16 * i), d.getUint8(7 + 16 * i)),
    };
    expect(sizes, {
      for (final s in [16, 20, 24, 32, 40, 48, 64, 128, 0]) (s, s),
    });
  });

  test('Linux has it too, and both come from a large square one', () {
    expect(png(File('linux/icon.png').readAsBytesSync()), (256, 256));
    final (w, h) = png(File('icon/icon.png').readAsBytesSync());
    expect(w, h);
    expect(w, greaterThanOrEqualTo(512));
  });
}
