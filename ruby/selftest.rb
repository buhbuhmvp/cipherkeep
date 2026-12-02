# selftest.rb - Ruby side of the CipherKeep cross-implementation test.
#
# The decisive check is the LAST one: open a vault written by the PYTHON
# reference. Everything else only proves Ruby is internally consistent, which is
# worthless if the two implementations cannot read each other's files.
require 'json'
require 'tmpdir'
require_relative 'cipherkeep_vault'

PW = 'correct horse battery staple'
$ok = true

def check(label, cond, extra = '')
  $ok &&= cond
  puts "  #{cond ? 'PASS' : 'FAIL'}  #{label}#{extra.empty? ? '' : '  ' + extra}"
end

tmp = Dir.mktmpdir
path = File.join(tmp, 't.ck')

# ---- round trip
v = CipherKeep::Vault.new
v.add('Bank', username: 'me@example.com', password: 's3cret!', url: 'https://bank.example')
v.add('Router', username: 'admin', password: 'hunter2')
v.save(path, PW)
check('save wrote a file', File.file?(path), "#{File.size(path)} bytes")

doc = JSON.parse(File.read(path))
check('format tag', doc['format'] == 'cipherkeep')
check('version', doc['version'] == 1)
check('kdf algo', doc['kdf']['algo'] == 'pbkdf2-sha256')
check('iterations', doc['kdf']['iterations'] == CipherKeep::ITERATIONS)
check('cipher algo', doc['cipher']['algo'] == 'aes-256-gcm')
check('salt is 16 bytes', doc['kdf']['salt_b64'].unpack1('m0').bytesize == 16)
check('nonce is 12 bytes', doc['cipher']['nonce_b64'].unpack1('m0').bytesize == 12)
check('tag appended to ciphertext',
      doc['cipher']['ciphertext_b64'].unpack1('m0').bytesize > CipherKeep::TAG_LEN)

v2 = CipherKeep::Vault.load(path, PW)
check('entries survive round trip', v2.entries.length == 2)
check('field values intact',
      v2.entries[0]['password'] == 's3cret!' && v2.entries[1]['username'] == 'admin')

# ---- fresh salt and nonce every save
salt1 = doc['kdf']['salt_b64']
nonce1 = doc['cipher']['nonce_b64']
v2.save(path, PW)
doc2 = JSON.parse(File.read(path))
check('salt changes on re-save', doc2['kdf']['salt_b64'] != salt1)
check('NONCE changes on re-save', doc2['cipher']['nonce_b64'] != nonce1,
      'critical: reuse would break GCM')

# ---- wrong password
begin
  CipherKeep::Vault.load(path, 'wrong password')
  check('wrong password refused', false)
rescue ArgumentError => e
  check('wrong password refused', e.message.include?('wrong master password'))
end

# ---- tampering is detected
blob = doc2['cipher']['ciphertext_b64'].unpack1('m0').dup
blob.setbyte(0, blob.getbyte(0) ^ 0x01)
bad = Marshal.load(Marshal.dump(doc2))
bad['cipher']['ciphertext_b64'] = [blob].pack('m0')
badpath = File.join(tmp, 'bad.ck')
File.write(badpath, JSON.generate(bad))
begin
  CipherKeep::Vault.load(badpath, PW)
  check('tampered ciphertext detected', false)
rescue ArgumentError => e
  check('tampered ciphertext detected', e.message.include?('modified'))
end

# ---- weakened iteration count refused
weak = Marshal.load(Marshal.dump(doc2))
weak['kdf']['iterations'] = 1000
weakpath = File.join(tmp, 'weak.ck')
File.write(weakpath, JSON.generate(weak))
begin
  CipherKeep::Vault.load(weakpath, PW)
  check('weak iteration count refused', false)
rescue ArgumentError => e
  check('weak iteration count refused', e.message.include?('below the'))
end

# ---- canonical form
check('canonical sorts keys and omits spaces',
      CipherKeep.canonical('b' => 2, 'a' => 1) == '{"a":1,"b":2}')

# ---- THE decisive test: read a vault the Python reference wrote
py_path = File.join(File.dirname(__FILE__), '..', 'shared', 'py_written.ck')
if File.file?(py_path)
  begin
    vp = CipherKeep::Vault.load(py_path, PW)
    check('CROSS-LANGUAGE: opens a PYTHON-written vault', vp.entries.length == 2,
          "#{vp.entries.length} entries, first: #{vp.entries[0]['title']}")
    check('CROSS-LANGUAGE: field values match',
          vp.entries[0]['password'] == 's3cret!' && vp.entries[1]['username'] == 'admin')
  rescue StandardError => e
    check('CROSS-LANGUAGE: opens a PYTHON-written vault', false, e.class.to_s)
  end
else
  check('CROSS-LANGUAGE: python vault present', false, py_path)
end

puts
puts "  #{$ok ? 'ALL PASS' : 'FAILURES ABOVE'}"
exit($ok ? 0 : 1)
