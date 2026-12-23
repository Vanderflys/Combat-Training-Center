<?php
    declare(strict_types=1);

    require_once __DIR__ . '/TwoFactor.php';
    require_once __DIR__ . '/RecoveryCodes.php';
    require_once __DIR__ . '/RateLimiter.php';

    final class PasswordReset
    {
        private const FILE = __DIR__ . '/../credentials.json';
        private const TTL = 300;

        private static function read(): array
        {
            $raw = file_get_contents(self::FILE);

            if ($raw === false) {
                throw new RuntimeException('Cannot read credentials.');
            }

            $db = json_decode($raw, true, 512, JSON_THROW_ON_ERROR);

            if (!is_array($db['admin_accounts'] ?? null)) {
                throw new RuntimeException('Invalid credentials.');
            }

            $seen = [];

            foreach ($db['admin_accounts'] as $a) {
                $id = $a['id'] ?? null;

                if (!is_string($id) || $id === '' || isset($seen[$id]) ||
                    !is_int($a['session_version'] ?? 0)) {
                    throw new RuntimeException('Invalid account metadata.');
                }

                $seen[$id] = true;
            }

            return $db;
        }

        public static function current(string $id, int $version): bool
        {
            foreach (self::read()['admin_accounts'] as $a) {
                if ($a['id'] === $id && ($a['session_version'] ?? 0) === $version) {
                    return true;
                }
            }

            return false;
        }

        public static function csrf(): void
        {
            $token = $_POST['csrf'] ?? null;

            if (!is_string($token) || !isset($_SESSION['csrf']) ||
                !hash_equals($_SESSION['csrf'], $token)) {
                http_response_code(403);
                exit('Invalid request.');
            }
        }

        public static function ready(): bool
        {
            return in_array('argon2id', password_algos(), true)
                && extension_loaded('sodium') && function_exists('mb_strlen')
                && is_writable(dirname(self::FILE)) && is_writable(self::FILE);
        }

        public static function begin(string $email, string $otp, string $backup): bool
        {
            unset($_SESSION['password_reset']);

            if (!self::ready()) {
                throw new RuntimeException('Reset prerequisites missing.');
            }

            $email = strtolower(trim($email));

            if (!preg_match('/^[0-9]{6}$/D', $otp) ||
                !preg_match('/^(?:[a-f0-9]{32}|[a-f0-9]{4}(?:-[a-f0-9]{4}){7})$/iD', $backup)) {
                return false;
            }

            $match = null;

            foreach (self::read()['admin_accounts'] as $a) {
                if (password_verify($email, $a['email_hash'])) {
                    if ($match !== null) {
                        return false;
                    }

                    $match = $a;
                }
            }

            if ($match === null || empty($match['totp_secret'])) {
                return false;
            }

            // Separate per-account bucket, shared across IPs and browser sessions.
            if (RateLimiter::check('reset-account:' . $match['id']) > 0) {
                return false;
            }

            // Require BOTH factors. Normal TwoFactor::verify accepts either.
            if (!TwoFactor::verifyCode($match, $otp) || !RecoveryCodes::verify($match['id'], $backup)) {
                return false;
            }

            if (!session_regenerate_id(true)) {
                throw new RuntimeException('Cannot rotate session.');
            }

            $_SESSION = [
                'csrf' => bin2hex(random_bytes(32)),
                'password_reset' => [
                    'id' => $match['id'],
                    'version' => $match['session_version'] ?? 0,
                    'expires' => time() + self::TTL
                ]
            ];

            return true;
        }

        public static function pending(): bool
        {
            $g = $_SESSION['password_reset'] ?? null;

            return is_string($g['id'] ?? null) && is_int($g['version'] ?? null) && ($g['expires'] ?? 0) > time();
        }

        public static function finish(#[SensitiveParameter] string $password): bool
        {
            if (!self::pending()) {
                return false;
            }

            $grant = $_SESSION['password_reset'];
            $hash = password_hash($password, PASSWORD_ARGON2ID);
            $lock = fopen(self::FILE . '.lock', 'c');

            if (!$lock) {
                throw new RuntimeException('Cannot open credentials lock.');
            }

            $tmp = null;

            try {
                if (!flock($lock, LOCK_EX)) {
                    throw new RuntimeException('Cannot lock credentials.');
                }

                $db = self::read();

                foreach ($db['admin_accounts'] as $index => $a) {
                    if ($a['id'] !== $grant['id']) {
                        continue;
                    }

                    if (($a['session_version'] ?? 0) !== $grant['version'] || !self::pending()) {
                        return false;
                    }

                    $db['admin_accounts'][$index]['password_hash'] = $hash;
                    $db['admin_accounts'][$index]['session_version'] = $grant['version'] + 1;
                    $data = json_encode($db, JSON_THROW_ON_ERROR | JSON_PRETTY_PRINT);
                    $tmp = self::FILE . '.' . bin2hex(random_bytes(12)) . '.tmp';
                    $out = fopen($tmp, 'xb');

                    if (!$out) {
                        throw new RuntimeException('Cannot create temporary file.');
                    }

                    try {
                        if (PHP_OS_FAMILY !== 'Windows' && !chmod($tmp, 0600)) {
                            throw new RuntimeException('Cannot restrict permissions.');
                        }

                        if (fwrite($out, $data) !== strlen($data) || !fflush($out) || !fsync($out)) {
                            throw new RuntimeException('Cannot write credentials.');
                        }

                    } finally {
                        fclose($out);
                    }

                    if (!rename($tmp, self::FILE)) {
                        throw new RuntimeException('Cannot replace credentials.');
                    }

                    return true;
                }

                return false;

            } finally {
                if ($tmp !== null && is_file($tmp)) {
                    unlink($tmp);
                }

                fclose($lock);
            }
        }
    }
