#!/bin/sh
# Temporary probe for the macOS keychain helper; removed before merge.
set -u
t() { perl -e 'alarm shift; exec @ARGV' 20 "$@"; }
acl() { security dump-keychain -a ci.keychain 2>&1 | grep -A40 "\"$1\"" | grep -E 'svce|entry|authorizations|applications|description|partition|/' | head -40; }

cat > /tmp/a.js <<'EOF'
ObjC.import('Foundation'); ObjC.import('Security');
function run(argv) {
  var data = $.NSFileHandle.fileHandleWithStandardInput.readDataToEndOfFile;
  var q = $.NSMutableDictionary.alloc.init;
  q.setObjectForKey($.kSecClassGenericPassword, $.kSecClass);
  q.setObjectForKey($(argv[0]), $.kSecAttrService);
  q.setObjectForKey($(argv[1]), $.kSecAttrAccount);
  var c = $.NSMutableDictionary.alloc.init;
  c.setObjectForKey(data, $.kSecValueData);
  return 'status ' + $.SecItemUpdate(q, c) + ' kSecClass=' + typeof $.kSecClass + ' ' + String($.kSecClass);
}
EOF
cat > /tmp/b.js <<'EOF'
ObjC.import('Foundation'); ObjC.import('Security');
function run(argv) {
  var data = $.NSFileHandle.fileHandleWithStandardInput.readDataToEndOfFile;
  var q = $.NSMutableDictionary.alloc.init;
  q.setObjectForKey($('genp'), $('class'));
  q.setObjectForKey($(argv[0]), $('svce'));
  q.setObjectForKey($(argv[1]), $('acct'));
  var c = $.NSMutableDictionary.alloc.init;
  c.setObjectForKey(data, $('v_Data'));
  return 'status ' + $.SecItemUpdate(q, c);
}
EOF
cat > /tmp/c.js <<'EOF'
ObjC.import('Foundation');
ObjC.bindFunction('SecItemUpdate', ['int', ['id', 'id']]);
function run(argv) {
  var data = $.NSFileHandle.fileHandleWithStandardInput.readDataToEndOfFile;
  var q = $.NSMutableDictionary.alloc.init;
  q.setObjectForKey($('genp'), $('class'));
  q.setObjectForKey($(argv[0]), $('svce'));
  q.setObjectForKey($(argv[1]), $('acct'));
  var c = $.NSMutableDictionary.alloc.init;
  c.setObjectForKey(data, $('v_Data'));
  return 'status ' + $.SecItemUpdate(q, c);
}
EOF
cat > /tmp/d.js <<'EOF'
ObjC.import('Foundation');
ObjC.bindFunction('dlopen', ['void *', ['char *', 'int']]);
$.dlopen('/System/Library/Frameworks/Security.framework/Security', 1);
ObjC.bindFunction('SecItemUpdate', ['int', ['id', 'id']]);
function run(argv) {
  var data = $.NSFileHandle.fileHandleWithStandardInput.readDataToEndOfFile;
  var q = $.NSDictionary.dictionaryWithObjectsForKeys($([$('genp'), $(argv[0]), $(argv[1])]), $([$('class'), $('svce'), $('acct')]));
  var c = $.NSDictionary.dictionaryWithObjectForKey(data, $('v_Data'));
  return 'status ' + $.SecItemUpdate(q, c);
}
EOF

for v in a b c d; do
  s=probe-$v
  security add-generic-password -s $s -a token -w ""
  echo "== variant $v"
  printf 'value-%s-%s' $v "$(printf 'x%.0s' $(seq 1 3000))" | t osascript -l JavaScript /tmp/$v.js $s token; echo "exit $?"
  r=$(t security find-generic-password -s $s -a token -w); echo "read exit $? len ${#r} head $(printf %s "$r" | cut -c1-12)"
done

echo "== python modifies an -A item, then security reads"
security add-generic-password -A -s probe-py -a token -w ""
echo "-- ACL before"; acl probe-py
t python -I -c "import sys; sys.path.insert(0, '.'); import plus4u_login as m; m.KEYRING_SERVICE='probe-py'; m.MacKeychainStore().write('from-python')"; echo "python exit $?"
echo "-- ACL after"; acl probe-py
r=$(t security find-generic-password -s probe-py -a token -w); echo "read exit $? value $r"

echo "== python creates its own item, then security reads"
t python -I -c "import sys; sys.path.insert(0, '.'); import plus4u_login as m; m.KEYRING_SERVICE='probe-py2'; m.MacKeychainStore().write('from-python2')"; echo "python exit $?"
acl probe-py2
r=$(t security find-generic-password -s probe-py2 -a token -w); echo "read exit $? value $r"

echo "== security-created item, partition list opened, python modifies, security reads"
security add-generic-password -A -s probe-py3 -a token -w ""
security set-generic-password-partition-list -S apple-tool:,apple:,unsigned: -s probe-py3 -a token -k ci-pass ci.keychain >/dev/null; echo "set-partition exit $?"
acl probe-py3
t python -I -c "import sys; sys.path.insert(0, '.'); import plus4u_login as m; m.KEYRING_SERVICE='probe-py3'; m.MacKeychainStore().write('from-python3')"; echo "python exit $?"
acl probe-py3
r=$(t security find-generic-password -s probe-py3 -a token -w); echo "read exit $? value $r"
codesign -dv "$(python -c 'import sys; print(sys.executable)')" 2>&1 | head -5
exit 0
