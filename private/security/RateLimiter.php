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
        private const ACCOUNT_WINDOW = 900; // 15 minutes

        public static function check(string $ip): int
        {
            return self::update($ip, self::WINDOW);
        }

        public static function passwordBlocked(string $id, bool $correct): bool
        {
            return self::update(
                'password:' . $id,
                self::ACCOUNT_WINDOW,
                !$correct
            ) > 0;
        }

        public static function secondFactor(string $id, callable $verify): bool
        {
            $key = 'second-factor:' . $id;
            $expires = null;

            // Reserve an attempt before verification
            if (self::update($key, self::ACCOUNT_WINDOW, true, $expires) > 0) {
                return false;
            }

            if (!$verify()) {
                return false;
            }

            // Refund successful attempts
            self::update($key, self::ACCOUNT_WINDOW, false, $expires);

            return true;
        }

        private static function update(
            string $subject,
            int $window,
            bool $increment = true,
            ?int &$expires = null
        ): int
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

                $key = hash_hmac('sha256', $subject, $secret);
                $attempts = self::load();

                // Remove expired entries
                foreach ($attempts as $id => $entry) {
                    if ($entry['expires'] <= $now) {
                        unset($attempts[$id]);
                    }
                }

                // Refund successful verification
                if ($expires !== null) {
                    if (($attempts[$key]['expires'] ?? null) === $expires) {
                        if (--$attempts[$key]['count'] === 0) {
                            unset($attempts[$key]);
                        }

                        self::save($attempts);
                    }

                    return 0;
                }

                // Check whether the limit has been reached
                if (($attempts[$key]['count'] ?? 0) >= self::MAX_ATTEMPTS) {
                    return $attempts[$key]['expires'] - $now;
                }

                // Allow checking without incrementing
                if (!$increment) {
                    return 0;
                }

                // Check existing entry
                if (isset($attempts[$key])) {
                    $attempts[$key]['count']++;

                } else {
                    // Prevent unlimited storage growth
                    if (count($attempts) >= self::MAX_ENTRIES) {
                        throw new RuntimeException('Rate limiter capacity reached.');
                    }

                    $attempts[$key] = [
                        'count' => 1,
                        'expires' => $now + $window
                    ];
                }

                self::save($attempts);
                $expires = $attempts[$key]['expires'];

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