# Replacing `openssl_public_encrypt()`

Many applications call `openssl_public_encrypt()` and `openssl_private_decrypt()` on the same server: they encrypt a
value before storing it and decrypt it when reading it. That needs no public-key cryptography. RSA there only adds what
the post-quantum migration is about, plus the PKCS#1 v1.5 padding that `openssl_public_encrypt()` uses by default.

The `Crypto` components replace such call sites with authenticated symmetric encryption from `ext-sodium`
(XChaCha20-Poly1305 with 256-bit keys) and migrate existing values without downtime. They add no new or experimental
cryptography. To find and classify your call sites first, use the
[PHP post-quantum skill](../skills/php-post-quantum/SKILL.md) or the shorter
[asymmetric encryption inventory](agent-prompts/asymmetric-encryption-inventory.md).

> Not a replacement for encryption **between different parties**, e.g. a web server that may only encrypt and an
> offline system that alone decrypts. That needs a post-quantum hybrid KEM; see the inventory guide, group B.

## Encrypt new values

Generate a key once and keep it in your secret store, not in the database:

```php
use voku\PhpSecurity\Crypto\EncryptionKey;

echo EncryptionKey::generate('2026-12')->toBase64();
```

Always use `generate()`. A passphrase, or 32 characters of hex text, also has 32 bytes, but is much easier to guess. The
key ID is readable in every stored value: a date shows when the key was introduced.

```php
use voku\PhpSecurity\Crypto\EncryptionKey;
use voku\PhpSecurity\Crypto\Keyring;
use voku\PhpSecurity\Crypto\SymmetricEncrypter;

$encrypter = new SymmetricEncrypter(new Keyring(
    EncryptionKey::fromBase64('2026-12', getenv('APP_ENCRYPTION_KEY_2026_12')),
));

$stored = $encrypter->encrypt($iban, "users.iban:{$userId}");
$iban = $encrypter->decrypt($stored, "users.iban:{$userId}");
```

The context is required. It binds a value to where it is stored: a value copied into another row or column fails to decrypt.
Use something stable, such as table, column and primary key. Pass `''` only for values which were encrypted without one. Every failure throws `DecryptionFailed`.
The message tells a malformed value from one that cannot be decrypted, but not whether the key, the context or the tag
is wrong. Do not show it to clients.

The stored value is ASCII: `psec1.`, then unpadded Base64url of the key ID length (one byte), the key ID, a random 24-byte
nonce and the ciphertext with its 16-byte tag. The prefix, the key ID with its length and the context are authenticated. Only the canonical encoding is
accepted, so each value has exactly one stored form. Size: `6 + ceil((41 + key ID length +
plaintext length) * 4 / 3)` characters, about 70 characters plus 4/3 of the plaintext for a 7-character key ID.

## Migrate existing RSA values

```php
use voku\PhpSecurity\Crypto\DecryptionFailed;
use voku\PhpSecurity\Crypto\MigratingDecrypter;
use voku\PhpSecurity\Crypto\RsaPadding; // only for PKCS#1 v1.5 values, see below
use voku\PhpSecurity\Crypto\RsaPrivateKeyDecryptor;

$reader = new MigratingDecrypter(
    $encrypter,
    new RsaPrivateKeyDecryptor('file:///etc/app/legacy-private.pem'),
    static fn () => $metrics->increment('crypto.legacy_read'),
);

$decrypted = $reader->decrypt($row['iban'], "users.iban:{$row['id']}");
// $decrypted->plaintext, ->legacy, ->needsReencryption
```

`RsaPrivateKeyDecryptor` expects Base64-encoded values with OAEP padding (SHA-1 and MGF1-SHA-1, which is what
`openssl_public_encrypt()` writes by default; values with OAEP-SHA-256 from other tools need an own `LegacyDecryptor`). Pass `base64: false` for raw binary columns.
For values written without a padding argument, pass `padding: RsaPadding::Pkcs1v15Insecure`; the name is deliberate.

With PKCS#1 v1.5, current OpenSSL versions usually do not report a corrupted or forged value: they return random bytes
instead (implicit rejection, a defence against Bleichenbacher's attack). In the Wycheproof test vectors, 20 of 25
invalid ciphertexts "decrypt" this way. **With the wrong private key or padding, almost every value does**, and the batch would
replace the whole column with random bytes. So this padding requires a check that recognises your real data:

```php
new RsaPrivateKeyDecryptor(
    'file:///etc/app/legacy-private.pem',
    padding: RsaPadding::Pkcs1v15Insecure,
    plaintextCheck: static fn (#[\SensitiveParameter] string $iban): bool => preg_match('/^[A-Z]{2}[0-9]{2}[A-Z0-9]{11,30}$/D', $iban) === 1,
);
```

The check must be strict: random bytes pass a check such as "not empty". `#[\SensitiveParameter]` keeps the value out of stack
traces if the check throws.

Whether OpenSSL hides invalid padding depends on the build: upstream does since 3.2, and some distributions added it to older
versions. Where it does not, anyone who can submit many values and see whether reading succeeds, also through an error
page or the legacy-read counter, can decrypt values they captured. The check hides this, except for tiny differences in time.
So never pass a value from a request to this reader, only stored ones, and run the batch soon after step 2 below. If your
OpenSSL has no implicit rejection and users can influence the stored values, migrate offline instead.

For other legacy schemes, such as `openssl_seal()`, implement `LegacyDecryptor`. Do not use it to accept unencrypted values: then
every value without the `psec1.` prefix is accepted as genuine.

Then, in order:

1. Make the column large enough for the new format (see the size above) and deploy `MigratingDecrypter` to every
   instance, including workers and cron jobs. Keep writing the old format: an instance without the new reader cannot
   read `psec1.` values.
2. When every instance has the reader, write only with `SymmetricEncrypter`. From here on, do not roll back to a version
   without the reader.
3. When no instance writes the old format anymore, make a backup of the column, and read some values whose content you know
   with `$reader->decrypt()`. This finds a wrong key or padding before anything is written. Then re-encrypt existing values
   in a batch job. Protect the backup, and delete it when the migrated values are checked: it holds the old RSA values.

   ```php
   $failedIds = [];
   foreach ($db->iterate('SELECT id, iban FROM users WHERE iban IS NOT NULL') as $row) {
       try {
           $migrated = $reader->reencrypt($row['iban'], "users.iban:{$row['id']}");
       } catch (DecryptionFailed) {
           $failedIds[] = $row['id'];
           continue;
       }
       if ($migrated !== null) {
           $db->update('users', ['iban' => $migrated], ['id' => $row['id'], 'iban' => $row['iban']]);
       }
   }
   ```

   The `WHERE` on the old value avoids overwriting a concurrent update. Report the failed IDs, never the values, and
   resolve each one: a rejected value stays as it is and blocks step 5.

   **The batch makes legacy values look authentic.** A value forged with the public key, or copied from another row, is
   encrypted under the context of the row where it is found; afterwards nothing shows that it was not genuine. First
   make sure that only the application can write the column, and compare values with another source where you have one.
4. Check that no legacy value is left, e.g. `WHERE iban NOT LIKE 'psec1.%'`, and that the legacy-read counter no longer
   increases. The batch itself increases it, so compare from after the batch over a period that covers rare jobs.
5. Replace `MigratingDecrypter` with `SymmetricEncrypter`, then retire the RSA private key.

Do not leave step 5 open. While the legacy reader is active, anyone with the RSA public key can create a value it
accepts, and legacy values are not bound to a context. This is also a **disclosure** problem: whoever can write the column can
copy a legacy value of someone else, also from an old backup, into their own row, and the application shows them the
plaintext. If you keep a "migrated" flag which they cannot change, read those rows with `SymmetricEncrypter` alone.

Re-encrypting your data does not protect copies an attacker already holds. Rotate secrets stored under the old scheme
if their exposure still matters.

## Rotate keys

The first key of the `Keyring` writes, all keys read. An instance that does not know a key cannot read values written with
it, so rotate in separate deployments:

```php
// 1. every instance can read the new key, but still writes with the old one
$encrypter = new SymmetricEncrypter(new Keyring($key2026, $key2027));

// 2. only when step 1 runs everywhere: write with the new key
$encrypter = new SymmetricEncrypter(new Keyring($key2027, $key2026));

$encrypter->needsReencryption($stored); // true for values with key "2026-12"
```

Then re-encrypt the existing values, and remove the old key only when no value uses it anymore.

`MigratingDecrypter::reencrypt()` handles old keys and legacy values in the same batch job.

**If the old key was leaked**, rotation alone does not help. Whoever has it can read the old values and, with write access to the
database, create values which are accepted as long as the old key is in the `Keyring`. Re-encrypting makes such a forged
value look genuine under the new key. Compare the values with another source or a backup from before the leak, remove the old
key as soon as possible, and rotate the secrets which were stored under it.

## Tests

Besides behavioural tests (tampering at every position, truncation, wrong context, rotation, idempotent batch
migration), the test suite runs [Project Wycheproof](https://github.com/C2SP/wycheproof) vectors for
XChaCha20-Poly1305, RSA-OAEP and RSA PKCS#1 v1.5 decryption, and a frozen value that every later version must still
decrypt.

## Limits

- Values are decrypted in memory; PHP cannot reliably erase strings afterwards.
- Encryption does not hide the length of the plaintext.
- An older value of the same row is still valid: whoever can write the database can put back, for example, a previous bank account.
  Where this matters, add a version which they cannot change to the context. For existing
  values, `decrypt()` with the old context and `encrypt()` with the new one; `reencrypt()` uses the same context for both.
- `print_r()`, `var_dump()` and `dump()` do not show keys. `Decrypted` holds the plaintext in a public property: do not pass it to
  `var_export()`, `json_encode()` or `dump()`.
- A `Keyring` loaded into a compromised process does not protect anything. Restrict who can read the keys.
- The project has not had an independent security review.
