<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Crypto;

/**
 * One active key for writing, plus previous keys that are still accepted for reading during a rotation.
 * Deploy a new key as a previous key everywhere before making it active, or other instances cannot read new values.
 * Remove a previous key only after no stored value uses it anymore.
 */
final readonly class Keyring
{
    /** @var array<string, EncryptionKey> */
    private array $keys;

    public function __construct(
        private EncryptionKey $active,
        EncryptionKey ...$previous,
    ) {
        $keys = [$active->id => $active];
        foreach ($previous as $key) {
            if (isset($keys[$key->id])) {
                throw new \InvalidArgumentException(\sprintf('The key ID "%s" is used more than once.', $key->id));
            }
            $keys[$key->id] = $key;
        }

        $this->keys = $keys;
    }

    public function active(): EncryptionKey
    {
        return $this->active;
    }

    public function get(string $id): ?EncryptionKey
    {
        return $this->keys[$id] ?? null;
    }

    /**
     * @return list<string>
     */
    public function ids(): array
    {
        return \array_map(\strval(...), \array_keys($this->keys));
    }
}
