#!/usr/bin/env ruby
# frozen_string_literal: true
# cipherkeep_vault.rb - Ruby implementation of the CipherKeep vault (format v1).
#
# Must produce byte-identical results to py/cipherkeep.py for the same inputs.
# Where the two disagree, the Python reference is authoritative and this is wrong.
#
# Ruby notes that cost real time here:
#   * OpenSSL::Cipher GCM requires the tag to be set BEFORE decrypt and read
#     AFTER encrypt - the order is not interchangeable.
#   * The GCM tag is a SEPARATE value in Ruby, whereas Python's AESGCM appends it
#     to the ciphertext. The shared format stores "ciphertext || tag", so this
#     file has to do that concatenation explicitly on save and split it on load.
#   * Ruby's JSON.generate does not sort keys unless told to; the canonical form
#     requires sorted keys with no spaces.
#
# Run with a real interpreter: C:/Ruby34-x64/bin/ruby.exe (bare `ruby` is 2.3.3).

require 'openssl'
require 'json'
require 'securerandom'
require 'time'

module CipherKeep
  FORMAT        = 'cipherkeep'
  VERSION       = 1
  ITERATIONS    = 600_000
  MIN_ITERATIONS = 600_000
  SALT_LEN      = 16
  NONCE_LEN     = 12
  TAG_LEN       = 16
  KEY_LEN       = 32
  AAD           = 'cipherkeep-v1'

  module_function

  def now_utc
    Time.now.utc.strftime('%Y-%m-%dT%H:%M:%SZ')
  end

  # PBKDF2-HMAC-SHA256, 32 bytes.
  def derive_key(password, salt, iterations)
    OpenSSL::KDF.pbkdf2_hmac(
      password.to_s,
      salt: salt,
      iterations: iterations,
      length: KEY_LEN,
      hash: 'sha256'
    )
  end

  # Sorted keys, no whitespace - the only plaintext form allowed on disk.
  def canonical(obj)
    JSON.generate(sort_deep(obj))
  end

  def sort_deep(o)
    case o
    when Hash  then o.keys.sort.each_with_object({}) { |k, h| h[k] = sort_deep(o[k]) }
    when Array then o.map { |v| sort_deep(v) }
    else o
    end
  end

  # Returns ciphertext with the 16-byte tag appended, matching the shared format.
  def gcm_encrypt(key, nonce, plaintext)
    c = OpenSSL::Cipher.new('aes-256-gcm')
    c.encrypt
    c.key = key
    c.iv = nonce
    c.auth_data = AAD
    ct = c.update(plaintext) + c.final
    ct + c.auth_tag(TAG_LEN)
  end

  # Takes ciphertext||tag and returns plaintext, or raises on auth failure.
  def gcm_decrypt(key, nonce, blob)
    raise ArgumentError, 'ciphertext too short to contain a GCM tag' if blob.bytesize < TAG_LEN

    body = blob.byteslice(0, blob.bytesize - TAG_LEN)
    tag  = blob.byteslice(blob.bytesize - TAG_LEN, TAG_LEN)

    c = OpenSSL::Cipher.new('aes-256-gcm')
    c.decrypt
    c.key = key
    c.iv = nonce
    c.auth_tag = tag
    c.auth_data = AAD
    c.update(body) + c.final
  end

  class Vault
    attr_accessor :entries, :created

    def initialize
      @entries = []
      @created = CipherKeep.now_utc
    end

    def add(title, username: '', password: '', url: '', notes: '')
      ts = CipherKeep.now_utc
      e = { 'id' => SecureRandom.uuid, 'title' => title, 'username' => username,
            'password' => password, 'url' => url, 'notes' => notes,
            'created' => ts, 'modified' => ts }
      @entries << e
      e
    end

    def find(id)
      @entries.find { |e| e['id'] == id }
    end

    def update(id, **fields)
      e = find(id)
      return false unless e

      %w[title username password url notes].each do |k|
        e[k] = fields[k.to_sym] if fields.key?(k.to_sym)
      end
      e['modified'] = CipherKeep.now_utc
      true
    end

    def delete(id)
      before = @entries.length
      @entries.reject! { |e| e['id'] == id }
      @entries.length != before
    end

    def search(q)
      q = q.to_s.strip.downcase
      return @entries.dup if q.empty?

      @entries.select do |e|
        %w[title username url notes].any? { |k| e[k].to_s.downcase.include?(q) }
      end
    end

    # Fresh salt AND fresh nonce on every save. Reusing a nonce with the same key
    # breaks AES-GCM outright, so they are generated here, never stored on the
    # instance and reused.
    def save(path, password, generator: 'ruby')
      raise ArgumentError, 'master password must not be empty' if password.to_s.empty?

      salt  = SecureRandom.random_bytes(SALT_LEN)
      nonce = SecureRandom.random_bytes(NONCE_LEN)
      key   = CipherKeep.derive_key(password, salt, ITERATIONS)

      plaintext = CipherKeep.canonical({ 'entries' => @entries })
      blob = CipherKeep.gcm_encrypt(key, nonce, plaintext)

      doc = {
        'format' => FORMAT,
        'version' => VERSION,
        'kdf' => {
          'algo' => 'pbkdf2-sha256',
          'iterations' => ITERATIONS,
          'salt_b64' => [salt].pack('m0')
        },
        'cipher' => {
          'algo' => 'aes-256-gcm',
          'nonce_b64' => [nonce].pack('m0'),
          'ciphertext_b64' => [blob].pack('m0')
        },
        'meta' => {
          'created' => @created,
          'modified' => CipherKeep.now_utc,
          'entries' => @entries.length,
          'generator' => generator
        }
      }

      tmp = "#{path}.tmp"
      File.write(tmp, JSON.pretty_generate(doc), encoding: 'UTF-8')
      # FileUtils.mv with force, or rename on the same volume, replaces atomically.
      # File.replace does not exist - rename is the correct call here.
      File.rename(tmp, path)
    end

    def self.load(path, password)
      doc = JSON.parse(File.read(path, encoding: 'UTF-8'))

      raise ArgumentError, 'not a CipherKeep vault' unless doc['format'] == FORMAT
      raise ArgumentError, "unsupported vault version #{doc['version']}" unless doc['version'].to_i == VERSION

      kdf = doc['kdf'] or raise ArgumentError, 'missing kdf block'
      raise ArgumentError, "unsupported kdf #{kdf['algo']}" unless kdf['algo'] == 'pbkdf2-sha256'

      iters = kdf['iterations'].to_i
      # Fail closed: a lowered iteration count makes offline guessing cheap.
      if iters < MIN_ITERATIONS
        raise ArgumentError,
              "refusing to open: #{iters} iterations is below the #{MIN_ITERATIONS} minimum for format v#{VERSION}"
      end

      cif = doc['cipher'] or raise ArgumentError, 'missing cipher block'
      raise ArgumentError, "unsupported cipher #{cif['algo']}" unless cif['algo'] == 'aes-256-gcm'

      key   = CipherKeep.derive_key(password, cif_b64(kdf['salt_b64']), iters)
      nonce = cif_b64(cif['nonce_b64'])
      blob  = cif_b64(cif['ciphertext_b64'])

      begin
        plaintext = CipherKeep.gcm_decrypt(key, nonce, blob)
      rescue OpenSSL::Cipher::CipherError
        # GCM cannot tell a wrong password from tampering - by design.
        raise ArgumentError, 'wrong master password, or the vault was modified'
      end

      data = JSON.parse(plaintext.force_encoding('UTF-8'))
      v = new
      v.entries = data['entries'] || []
      v.created = (doc['meta'] || {})['created'] || v.created
      v
    end

    def self.cif_b64(s)
      s.to_s.unpack1('m0')
    end
    private_class_method :cif_b64
  end
end

if __FILE__ == $PROGRAM_NAME
  if ARGV.include?('--selftest')
    require_relative 'selftest'
    exit 0
  end
  puts 'usage: ruby cipherkeep_vault.rb --selftest'
end
