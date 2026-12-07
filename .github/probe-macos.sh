#!/bin/sh
# Temporary probe for the macOS keychain helper; removed before merge.
t() { perl -e 'alarm shift; exec @ARGV' 25 "$@"; }
acl() { security dump-keychain -a ci.keychain 2>&1 | cat -v | grep -A40 "\"$1\"" | grep -E 'entry|authorizations|applications|description|/' | head -30; }
node_op() { t node --input-type=module -e "
import { MacKeychainStore } from './nodejs/plus4u-login.mjs';
const s = new MacKeychainStore(process.argv[1]);
const op = process.argv[2];
try {
  if (op === 'write') { s.write(process.argv[3]); console.log('node write ok'); }
  else if (op === 'read') { const v = s.read(); console.log('node read', v === null ? 'null' : v.length + ' ' + v.slice(0, 12)); }
  else { s.delete(); console.log('node delete ok'); }
} catch (e) { console.log('node error', e.message); }
" "$@"; echo "  (exit $?)"; }
py_op() { t python -I -c "
import sys; sys.path.insert(0, '.'); import plus4u_login as m
m.KEYRING_SERVICE = sys.argv[1]
s = m.MacKeychainStore()
if sys.argv[2] == 'write': s.write(sys.argv[3]); print('py write ok')
else: v = s.read(); print('py read', 'None' if v is None else str(len(v)) + ' ' + v[:12])
" "$@"; echo "  (exit $?)"; }
long=$(printf 'L%.0s' $(seq 1 20000))

{
echo "== 1 node only: write new, read, long overwrite, read, delete, read"
node_op n1 write short; node_op n1 read; node_op n1 write "$long"; node_op n1 read; node_op n1 delete; node_op n1 read
acl n1

echo "== 2 node creates, python reads"
node_op n2 write from-node; py_op n2 read
echo "== 3 python creates, node reads"
py_op n3 write from-python; node_op n3 read

echo "== 4 -A item: python modifies, node reads; node modifies, python reads"
security add-generic-password -A -s n4 -a token -w ""
acl n4
py_op n4 write from-python; acl n4; node_op n4 read
node_op n4 write from-node; acl n4; py_op n4 read

echo "== 5 -T osascript -T python item: python modifies, node reads; node modifies, python reads"
PY=$(python -c 'import sys, os; print(os.path.realpath(sys.executable))')
security add-generic-password -s n5 -a token -w "" -T /usr/bin/osascript -T "$PY"
security set-generic-password-partition-list -S apple-tool:,apple:,unsigned:,teamid: -s n5 -a token -k ci-pass ci.keychain >/dev/null; echo "partition exit $?"
acl n5
py_op n5 write from-python; acl n5; node_op n5 read
node_op n5 write from-node; py_op n5 read
codesign -dv "$PY" 2>&1 | grep -E 'Identifier|TeamIdentifier|Signature'
} 2>&1 | cat -v
exit 0
