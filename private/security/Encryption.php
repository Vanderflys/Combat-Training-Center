<?php
    class Encryption
    {
        private static function getKey(): string
        {
            $encoded = getenv('TOTP_ENCRYPTION_KEY');

            if ($encoded === false) {
                throw new RuntimeException('Encryption key missing.');
            }

            $key = base64_decode($encoded, true);

            if ($key === false || strlen($key) !== SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_KEYBYTES) {
                throw new RuntimeException('Invalid encryption key.');
            }

            return $key;
        }

        public static function encrypt(#[SensitiveParameter] string $value, string $accountId): string {
            $key = self::getKey();

            $nonce = random_bytes(SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_NPUBBYTES);

            $encrypted = sodium_crypto_aead_xchacha20poly1305_ietf_encrypt(
                $value,
                'totp:' . $accountId,
                $nonce,
                $key
            );

            return 'v1:' . base64_encode($nonce . $encrypted);
        }

        public static function decrypt(string $value, string $accountId): string {
            $key = self::getKey();

            if (!str_starts_with($value, 'v1:')) {
                throw new RuntimeException('Invalid encryption format.');
            }

            $data = base64_decode(substr($value, 3), true);

            $nonceLength = SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_NPUBBYTES;

            $tagLength = SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_ABYTES;

            if ($data === false || strlen($data) < $nonceLength + $tagLength) {
                throw new RuntimeException('Invalid encrypted data.');
            }

            $nonce = substr($data, 0, $nonceLength);
            $encrypted = substr($data, $nonceLength);

            $decrypted = sodium_crypto_aead_xchacha20poly1305_ietf_decrypt(
                $encrypted,
                'totp:' . $accountId,
                $nonce,
                $key
            );

            if ($decrypted === false) {
                throw new RuntimeException('Decryption failed.');
            }

            return $decrypted;
        }
    }