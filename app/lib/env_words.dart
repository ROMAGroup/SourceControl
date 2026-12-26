// The Environment screen in words: what a line of `.sc-env` can be, and what
// the settings of `sc` mean.
import 'code_source.dart';

/// What a line of `.sc-env` says, each with boxes of its own.
enum Part {
  build('build', 'Build', value: 'Command that builds the project, or off'),
  test('test', 'Tests', value: 'Command that runs the tests, or off'),
  task(
    'task',
    'Other command',
    name: 'Name of the command: small letters, such as lint',
    value: 'Command, or off',
  ),
  setup(
    'setup',
    'Set up',
    value: 'Command to run once, before the first build',
    many: true,
  ),
  variable(
    'var',
    'Variable',
    name: 'Name of the variable',
    value: 'Its value, for everyone who has the project',
  ),
  secret(
    'secret',
    'Secret it needs',
    name: 'Name of the secret. Its value is never kept in the project',
  ),
  path(
    'path',
    'Programs folder',
    value: 'Folder in the project whose programs commands can use by name',
    many: true,
  ),
  cache(
    'cache',
    'Build folder',
    value: 'Folder that agents\' runs take over from the run before',
    many: true,
  );

  const Part(this.word, this.title, {this.name, this.value, this.many = false});

  /// As `.sc-env` says it.
  final String word;
  final String title;

  /// What the boxes are for. Null: it has no such box.
  final String? name, value;

  /// Several stand beside each other, so a new one takes no other's place.
  final bool many;
}

/// A line of `.sc-env`.
class EnvLine {
  const EnvLine(
    this.part, {
    this.name = '',
    this.value = '',
    this.guessed = false,
  });

  /// A command by its name: `build` and `test` are said without `task`.
  factory EnvLine.command(String name, String value, {bool guessed = false}) =>
      EnvLine(
        switch (name) {
          'build' => Part.build,
          'test' => Part.test,
          _ => Part.task,
        },
        name: const {'build', 'test'}.contains(name) ? '' : name,
        value: value,
        guessed: guessed,
      );
  final Part part;
  final String name, value;

  /// `sc` worked it out from the files.
  final bool guessed;

  /// As it stands in the file.
  String get text => switch (part) {
    Part.task => 'task $name $value',
    Part.variable => 'var $name=$value',
    Part.secret => 'secret $name',
    _ => '${part.word} $value',
  };

  /// Whether each box holds what it is for. (`sc` refuses the rest, and says
  /// why; a name of two words it would take for something else.)
  bool get whole =>
      (part.name == null ||
          name.isNotEmpty && !name.contains(RegExp(r'[\s=]'))) &&
      (part.value == null || value.isNotEmpty || part == Part.variable);
}

/// A setting for people. One that is not known here is said as `sc` says it.
typedef SettingWords = ({
  String title,
  String about,
  Map<String, String> choices,
});

const _onOff = {'on': 'On', 'off': 'Off'};
const settingWords = <String, SettingWords>{
  'jobs': (
    title: 'Processor cores for builds and tests',
    about: 'A number, or all.',
    choices: {},
  ),
  'inherit': (
    title: 'Your own variables that agents get',
    about:
        'An agent can send what it gets out, secrets too. Most leaves out '
        'those that look like credentials; only the basics is what programs '
        'need to start.',
    choices: {'most': 'Most', 'all': 'All', 'basic': 'Only the basics'},
  ),
  'debugger': (
    title: 'Debugger for Rust, C and C++',
    about: 'The first one takes the first that is installed.',
    choices: {
      'auto': 'The first one',
      'lldb-dap': 'LLDB',
      'codelldb': 'CodeLLDB',
      'gdb': 'GDB',
    },
  ),
  'agent.permissions': (
    title: 'What agents may do',
    about: 'Everything means running any command and changing settings too.',
    choices: {'full': 'Everything', 'confined': 'Edit files only'},
  ),
  'agent.harness': (
    title: 'Agent program',
    about:
        'claude, codex, gemini or your own. Not set: the first one installed.',
    choices: {},
  ),
  'agent.model': (
    title: 'Model to ask for',
    about: 'Not set: the one that the agent program takes by itself.',
    choices: {},
  ),
  'agent.minutes': (
    title: 'Longest run of an agent, in minutes',
    about: 'After that it is stopped.',
    choices: {},
  ),
  'agent.rounds': (
    title: 'How often an agent may try again',
    about:
        'When the build, the tests or the rules of the repository refuse its '
        'work, it is sent back. 0 to 20.',
    choices: {},
  ),
  'agent.merge': (
    title: 'Merge an agent\'s work by itself',
    about:
        'Into the branch it started from, once everything passes and the '
        'rules of that branch allow it.',
    choices: _onOff,
  ),
  'agent.cache': (
    title: 'Start from the build of the run before',
    about: 'Agents\' runs then build faster.',
    choices: _onOff,
  ),
};

extension InWords on Setting {
  String get title => settingWords[name]?.title ?? name;
  String get words => settingWords[name]?.about ?? about;
  String choice(String c) => settingWords[name]?.choices[c] ?? c;
}
