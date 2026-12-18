#!/bin/sh
# Example custom audit for SourceControl (docs/audits.md): reports debugging
# code left in the files a change adds or edits. Use it in .sc-governance with
#   audit  debug  block=medium  sh docs/audits/debug-leftovers.sh
# It runs from the target branch's copy; the change is in $SC_AUDIT_DIR. It
# reads the change list from $SC_AUDIT_CHANGED, writes one JSON finding per
# line to $SC_AUDIT_FINDINGS, and exits 1 when it found something.
# POSIX sh, grep and sed only. Paths with tabs or newlines are skipped.
set -u
found=0
while IFS="$(printf '\t')" read -r change path; do
  [ "$change" = "deleted" ] && continue
  file="$SC_AUDIT_DIR/$path"
  [ -f "$file" ] || continue
  # Only look at text files. `--` and a full path: a name starting with
  # `-` is a file, not options.
  grep -Iq -- . "$file" 2>/dev/null || continue
  grep -nE -- 'dbg!\(|console\.(log|debug)\(|breakpoint\(\)|^[[:space:]]*debugger;|pdb\.set_trace\(\)|binding\.pry' "$file" |
  while IFS=: read -r line _; do
    # Keep the path JSON-safe: drop backslashes and quotes.
    safe=$(printf '%s' "$path" | sed 's/[\\"]//g')
    printf '{"severity":"medium","rule":"debug-leftover","path":"%s","line":%s,"message":"debugging code left in"}\n' "$safe" "$line" >> "$SC_AUDIT_FINDINGS"
  done
done < "$SC_AUDIT_CHANGED"
[ -s "$SC_AUDIT_FINDINGS" ] && found=1
exit $found
