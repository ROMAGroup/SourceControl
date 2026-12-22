#!/usr/bin/env bash
# Tests scripts/no-python.sh: each planted file alone must fail it, and a
# repo with only a shell script must pass. Run from the repo root.
check="$PWD/scripts/no-python.sh"
fails=0
run() { # $1 file name, $2 contents; prints 0 if the check passed
  local d; d=$(mktemp -d)
  (cd "$d" && git init -q && echo ok > README.md && printf '%b' "$2" > "$1" && git add -A \
    && bash "$check" > /dev/null; echo $?)
  rm -rf "$d"
}
for spec in 'a.py|x' 'B.PY|x' 'w.pyw|x' 'stub.pyi|x' 'ext.pyx|x' 'ext.pxd|x' 'nb.ipynb|{}' \
  'pyproject.toml|' 'setup.cfg|' 'Pipfile|' 'Pipfile.lock|' 'poetry.lock|' 'uv.lock|' \
  'tox.ini|' '.python-version|' 'requirements-dev.txt|' 'requirements.in|flask' 'pdm.lock|' \
  'mod.pyc|\x6f\x0d\x0d\x0a' 'mod.pyo|x' 'ext.pyd|x' 'app.pyz|x' \
  'uvtool|#!/usr/bin/env -S uv run --script\nprint(1)\n' 'pypytool|#!/usr/bin/env pypy3\n' \
  'tool|#!/usr/bin/env python3\nprint(1)\n' 'crlf|#!/usr/bin/python\r\n' \
  'bom|\xef\xbb\xbf#!/usr/bin/env python3\n'; do
  if [ "$(run "${spec%%|*}" "${spec#*|}")" = 0 ]; then
    echo "MISSED: ${spec%%|*}"; fails=1
  fi
done
if [ "$(run run.sh '#!/bin/sh\n# names uv run and pypy only in a comment\necho hi\n')" != 0 ]; then
  echo "FALSE POSITIVE: a shell script"; fails=1
fi
empty=$(mktemp -d)
if (cd "$empty" && bash "$check" > /dev/null 2>&1); then
  echo "MISSED: a folder with no repository"; fails=1
fi
rm -rf "$empty"
[ "$fails" = 0 ] && echo "no-python test: all cases pass"
exit "$fails"
