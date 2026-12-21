<?php
    class RateLimiter
    {
        private const FILE = __DIR__ . '/attempts.json';
        private const LOCK_FILE = __DIR__ . '/attempts.lock';
        private const TEMP_FILE = __DIR__ . '/attempts.tmp';
        private const SECRET_FILE = __DIR__ . '/secret.key';

        private const MAX_ATTEMPTS = 10;
        private const WINDOW = 300;
        private const MAX_ENTRIES = 1000;
        private const MAX_BYTES = 131072; // 128 KiB

        public static function check(string $ip): int
        {
            $lock = fopen(self::LOCK_FILE, 'c');

            if (!$lock) {
                throw new RuntimeException('Cannot open lock file.');
            }

            try {
                if (!flock($lock, LOCK_EX)) {
                    throw new RuntimeException('Cannot acquire lock.');
                }

                $now = time();
                $secret = file_get_contents(self::SECRET_FILE);

                if ($secret === false || strlen($secret) !== 64) {
                    throw new RuntimeException('Invalid secret key.');
                }

                $key = hash_hmac('sha256', $ip, $secret);
                $attempts = self::load();

                // Remove expired entries
                foreach ($attempts as $id => $entry) {
                    if ($entry['expires'] <= $now) {
                        unset($attempts[$id]);
                    }
                }

                // Check existing entry
                if (isset($attempts[$key])) {
                    if ($attempts[$key]['count'] >= self::MAX_ATTEMPTS) {
                        return $attempts[$key]['expires'] - $now;
                    }

                    $attempts[$key]['count']++;
                } else {
                    // Prevent unlimited storage growth
                    if (count($attempts) >= self::MAX_ENTRIES) {
                        throw new RuntimeException('Rate limiter capacity reached.');
                    }

                    $attempts[$key] = [
                        'count' => 1,
                        'expires' => $now + self::WINDOW
                    ];
                }

                self::save($attempts);

                return 0;
            } finally {
                flock($lock, LOCK_UN);
                fclose($lock);
            }
        }

        private static function load(): array
        {
            $content = file_get_contents(
                self::FILE,
                false,
                null,
                0,
                self::MAX_BYTES + 1
            );

            if ($content === false) {
                throw new RuntimeException('Cannot read attempts.');
            }

            if (strlen($content) > self::MAX_BYTES) {
                throw new RuntimeException('Storage limit exceeded.');
            }

            $attempts = json_decode(
                $content,
                true,
                512,
                JSON_THROW_ON_ERROR
            );

            if (!is_array($attempts)) {
                throw new RuntimeException('Invalid attempts data.');
            }

            foreach ($attempts as $entry) {
                if (
                    !is_array($entry) ||
                    !is_int($entry['count'] ?? null) ||
                    !is_int($entry['expires'] ?? null) ||
                    $entry['count'] < 1
                ) {
                    throw new RuntimeException('Invalid attempt entry.');
                }
            }

            return $attempts;
        }

        private static function save(array $attempts): void
        {
            $json = json_encode(
                (object) $attempts,
                JSON_THROW_ON_ERROR
            );

            if (strlen($json) > self::MAX_BYTES) {
                throw new RuntimeException('Storage limit exceeded.');
            }

            try {
                $written = file_put_contents(self::TEMP_FILE, $json);

                if ($written !== strlen($json)) {
                    throw new RuntimeException('Cannot write attempts.');
                }

                if (!rename(self::TEMP_FILE, self::FILE)) {
                    throw new RuntimeException('Cannot replace attempts.');
                }

            } finally {
                if (is_file(self::TEMP_FILE)) {
                    unlink(self::TEMP_FILE);
                }
            }
        }

        public static function cleanup(): void
        {
            $lock = fopen(self::LOCK_FILE, 'c');

            if (!$lock) {
                throw new RuntimeException('Cannot open lock file.');
            }

            try {
                if (!flock($lock, LOCK_EX)) {
                    throw new RuntimeException('Cannot acquire lock.');
                }

                $attempts = self::load();
                $now = time();
                $changed = false;

                foreach ($attempts as $id => $entry) {
                    if ($entry['expires'] <= $now) {
                        unset($attempts[$id]);
                        $changed = true;
                    }
                }

                if ($changed) {
                    self::save($attempts);
                }

            } finally {
                flock($lock, LOCK_UN);
                fclose($lock);
            }
        }
    }