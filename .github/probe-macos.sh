#!/bin/sh
# Temporary probe for the macOS keychain helper; removed before merge.
t() { perl -e 'alarm shift; exec @ARGV' 15 "$@"; }
node_op() { t node --input-type=module -e "
import { MacKeychainStore } from './nodejs/plus4u-login.mjs';
const s = new MacKeychainStore(process.argv[1]);
const op = process.argv[2];
try {
  if (op === 'write') { s.write(process.argv[3]); console.log('node write ok'); }
  else { const v = s.read(); console.log('node read', v === null ? 'null' : v); }
} catch (e) { console.log('node error', e.message); }
" "$@" 2>&1; echo "  (node $2 exit $?)"; }
py_op() { t python -I -c "
import sys; sys.path.insert(0, '.'); import plus4u_login as m
m.KEYRING_SERVICE = sys.argv[1]
s = m.MacKeychainStore()
if sys.argv[2] == 'write': s.write(sys.argv[3]); print('py write ok')
else: print('py read', s.read())
" "$@" 2>&1; echo "  (py $2 exit $?)"; }
PY=$(python -c 'import sys, os; print(os.path.realpath(sys.executable))')
echo "python: $PY"
codesign -dv "$PY" 2>&1 | grep -E 'Identifier|TeamIdentifier|Signature|CDHash'
codesign -dv /usr/bin/osascript 2>&1 | grep -E 'Identifier|TeamIdentifier|Signature|CDHash'
TEAM=$(codesign -dv "$PY" 2>&1 | sed -n 's/^TeamIdentifier=//p')
PARTS="apple-tool:,apple:,unsigned:"
[ -n "$TEAM" ] && [ "$TEAM" != "not set" ] && PARTS="$PARTS,teamid:$TEAM"
echo "partitions: $PARTS"
open_parts() { security set-generic-password-partition-list -S "$PARTS" -s "$1" -a token -k ci-pass ci.keychain >/dev/null 2>&1; echo "  (partition $1 exit $?)"; }

echo "== S5 -A only: python writes, node reads, node writes, python reads"
security add-generic-password -A -s s5 -a token -w ""
py_op s5 write py5; node_op s5 read; node_op s5 write node5; py_op s5 read

echo "== S4 -A + open partitions: python writes, node reads, node writes, python reads"
security add-generic-password -A -s s4 -a token -w ""; open_parts s4
py_op s4 write py4; node_op s4 read; node_op s4 write node4; py_op s4 read

echo "== S6 -T osascript -T python + open partitions"
security add-generic-password -s s6 -a token -w "" -T /usr/bin/osascript -T "$PY"; open_parts s6
py_op s6 write py6; node_op s6 read; node_op s6 write node6; py_op s6 read

echo "== S7 node creates, then open partitions (with -k), python reads"
node_op s7 write node7; open_parts s7; py_op s7 read

echo "== S8 python creates, open partitions, node reads"
py_op s8 write py8; open_parts s8; node_op s8 read

echo "== ACLs at the end"
for s in s4 s5 s6 s7 s8; do
  echo "-- $s"
  t security dump-keychain -a ci.keychain 2>&1 | LC_ALL=C tr -cd '\11\12\40-\176' | awk -v s="\"$s\"" '$0 ~ s {p=1} p && /keychain:/ && !($0 ~ s) {p=0} p' | grep -E 'entry|authorizations|applications|description|/' | head -24
done
exit 0
