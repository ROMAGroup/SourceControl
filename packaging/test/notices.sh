#!/usr/bin/env bash
# Tests packaging/notices.sh with packages that are made up, on any system:
#   bash packaging/test/notices.sh
# In place of cargo it asks one that says what stands here.
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
at=$(mktemp -d)
trap 'rm -rf "$at"' EXIT
mkdir -p "$at/packaging" "$at/bin" "$at/of/files-1.0.0" "$at/of/none-2.1.0+x"
cp "$root/packaging/notices.sh" "$at/packaging/"
echo 'the text of files' >"$at/of/files-1.0.0/LICENSE"
echo 'and as others spell it' >"$at/of/files-1.0.0/LICENCE-2"
echo 'how to copy it' >"$at/of/files-1.0.0/COPYING.txt"
echo 'and who else' >"$at/of/files-1.0.0/NOTICE.md"
echo 'whose it is' >"$at/of/files-1.0.0/COPYRIGHT"
cat >"$at/bin/cargo" <<'END'
#!/usr/bin/env bash
case $1 in
  fetch) ;;
  metadata) cat said.json ;;
  tree) cat tree.txt ;;
  *) echo "cargo $1?" >&2; exit 1 ;;
esac
END
chmod +x "$at/bin/cargo"
PATH=$at/bin:$PATH

# With its path as Windows has it, and a character that parts fields in one.
files='{"name":"files","version":"1.0.0","license":"Apache-2.0","repository":"https://files\u001f.example",
  "manifest_path":"of\\files-1.0.0\\Cargo.toml","authors":["Not Said <n@files.example>"]}'
# No text of its own, a line that ends within a name and two after the last, and
# in two names the characters that part packages and fields.
none='{"name":"none","version":"2.1.0+x","license":"MIT OR Zlib","repository":null,
  "manifest_path":"of/none-2.1.0+x/Cargo.toml","authors":["Ann\u001eA. <ann@none.example>","Bob\nand Cy <b@none.example>","Dee\u001fE.\n\r\n"]}'
# In the workspace and in no program: nothing is said of it.
other='{"name":"other","version":"9.0.0","license":null,"repository":null,"manifest_path":"x/Cargo.toml","authors":[]}'

says() { # <packages> <line of the tree>...
  echo "{\"packages\":[$1]}" >"$at/said.json"
  shift
  printf '%s\n' "$@" 'sc v0.1.0 (/here/crates/sc)' >"$at/tree.txt"
}
notices() { bash "$at/packaging/notices.sh" >"$at/out.txt" 2>"$at/err.txt"; }
failed=0
result() { # <test> <ok or what is wrong>
  echo "test $1 ... $2"
  [ "$2" = ok ] || { failed=1; cat "$at/err.txt"; }
}
stops() { # <test> <what it has to say>
  if notices; then result "$1" 'FAILED: it went on'; return; fi
  if grep -q "$2" "$at/err.txt"; then result "$1" ok; else result "$1" 'FAILED: it stopped for something else'; fi
}

says "$other,$none,$files" 'none v2.1.0+x' 'files v1.0.0' 'files v1.0.0 (*)'
cat >"$at/right.txt" <<'END'
SourceControl contains this work of others.

==== files 1.0.0 (Apache-2.0)
==== https://files .example

and as others spell it

the text of files

how to copy it

and who else

whose it is

==== none 2.1.0+x (MIT OR Zlib)
==== 

Copyright (c) Ann A., Bob
and Cy, Dee E.

(what MIT says)
END
how=ok
notices || how='FAILED: it stopped'
# MIT's own text, whole, is one line here.
sed '/^Permission is hereby granted, free of charge/,/^SOFTWARE\.$/c\(what MIT says)' "$at/out.txt" >"$at/short.txt"
diff "$at/right.txt" "$at/short.txt" || how='FAILED: it wrote something else'
[ "$how" != ok ] || [ "$(grep -c '' "$at/out.txt")" = $(($(grep -c '' "$at/right.txt") + 16)) ] || how="FAILED: MIT's text has other lines"
result names_and_licences_are_all_there "$how"

says "$files" 'files v1.0.0' 'none v2.1.0+x'
stops a_package_that_nothing_is_said_of 'not in the metadata'
says "$files,$files" 'files v1.0.0'
stops two_packages_of_one_name 'Two packages are called files 1.0.0'
says "${none/MIT OR /}" 'none v2.1.0+x'
stops no_text_of_the_licence 'none 2.1.0+x (Zlib) comes without a licence text'
# After a package that is whole, one that jq can't read.
says "$files,{\"name\":5}" 'files v1.0.0'
stops jq_fails_at_the_end jq

exit "$failed"
