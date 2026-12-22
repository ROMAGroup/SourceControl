#!/usr/bin/env bash
# Fails if any tracked file is Python: source, compiled files, notebooks,
# packaging files, or a script whose first line runs Python. Run from the
# repo root.
# CI's no-python job runs it; scripts/no-python-test.sh tests it.
shopt -s nocasematch
bad=0
count=$(git ls-files | wc -l)
if [ "$count" = 0 ]; then
  echo "::error::git lists no files here, so nothing was checked. Run this from the repo root."
  exit 1
fi
runs_python='^#!.*(python|pypy|uv[[:space:]]+run)'
while IFS= read -r -d '' f; do
  case "${f##*/}" in
    *.py|*.pyw|*.pyi|*.pyc|*.pyo|*.pyd|*.pyz|*.pyx|*.pxd|*.ipynb|pyproject.toml|setup.py|setup.cfg|pipfile|pipfile.lock|poetry.lock|uv.lock|pdm.lock|tox.ini|.python-version|requirements*.txt|requirements*.in)
      echo "Python file: $f"; bad=1; continue ;;
  esac
  # A script without an extension: its first line names Python.
  if [ -f "$f" ] && [ ! -L "$f" ]; then
    first=$(head -c 128 -- "$f" | tr -d '\0') || true
    first=${first#$'\xef\xbb\xbf'}   # a UTF-8 byte-order mark before #!
    # python3, pypy3, or `uv run --script` for single-file Python scripts.
    if [[ ${first%%$'\n'*} =~ $runs_python ]]; then
      echo "Python script: $f"; bad=1
    fi
  fi
done < <(git ls-files -z)
if [ "$bad" = 1 ]; then
  echo "::error::Python is not allowed in SourceControl (studio lead's rule). Remove the files above."
  exit 1
fi
echo "No Python files among $count tracked files."
