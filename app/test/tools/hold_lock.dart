// Another window of the app, for unsaved_test.dart: holds a lock until its
// input ends. (A lock says nothing within one process on Linux.)
import 'dart:io';

Future<void> main(List<String> args) async {
  final f = await File(args.single).open(mode: FileMode.append);
  await f.lock(FileLock.exclusive);
  stdout.writeln('held');
  await stdin.drain<void>();
}
