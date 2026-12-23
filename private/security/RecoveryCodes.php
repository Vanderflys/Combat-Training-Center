<?php
    class RecoveryCodes
    {
        private const COUNT = 10;
        private const DIRECTORY = __DIR__ . '/recovery/';

        private static function path(string $accountId): string
        {
            return self::DIRECTORY . hash('sha256', $accountId) . '.json';
        }

        private static function withLock(string $accountId, callable $callback): mixed {
            $path = self::path($accountId);
            $lock = fopen($path . '.lock', 'c');

            if (!$lock || !flock($lock, LOCK_EX)) {
                throw new RuntimeException('Cannot acquire recovery lock.');
            }

            try {
                return $callback($path);
            } finally {
                flock($lock, LOCK_UN);
                fclose($lock);
            }
        }

        private static function save(string $path, array $hashes): void
        {
            $json = json_encode(array_values($hashes), JSON_THROW_ON_ERROR);
            $temp = $path . '.tmp';

            try {
                if (file_put_contents($temp, $json) !== strlen($json) || !rename($temp, $path)) {
                    throw new RuntimeException('Cannot save recovery codes.');
                }

            } finally {
                if (is_file($temp)) {
                    unlink($temp);
                }
            }
        }

        public static function generate(string $accountId): array
        {
            $codes = [];
            $hashes = [];

            for ($i = 0; $i < self::COUNT; $i++) {
                $code = strtoupper(bin2hex(random_bytes(16)));

                $codes[] = implode('-', str_split($code, 4));
                $hashes[] = hash('sha256', $code);
            }

            self::withLock(
                $accountId,
                function (string $path) use ($hashes): void {
                    self::save($path, $hashes);
                }
            );

            return $codes;
        }

        public static function verify(string $accountId, #[SensitiveParameter] string $code): bool {
            $code = strtoupper(str_replace('-', '', trim($code)));

            if (!preg_match('/^[A-F0-9]{32}$/D', $code)) {
                return false;
            }

            $hash = hash('sha256', $code);

            return self::withLock(
                $accountId,
                function (string $path) use ($hash): bool {
                    if (!is_file($path)) {
                        return false;
                    }

                    $hashes = json_decode(
                        file_get_contents($path),
                        true,
                        512,
                        JSON_THROW_ON_ERROR
                    );

                    if (!is_array($hashes)) {
                        throw new RuntimeException('Invalid recovery data.');
                    }

                    foreach ($hashes as $index => $storedHash) {
                        if (hash_equals($storedHash, $hash)) {
                            unset($hashes[$index]);

                            self::save($path, $hashes);

                            return true;
                        }
                    }

                    return false;
                }
            );
        }
    }