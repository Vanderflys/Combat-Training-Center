<?php
    use PragmaRX\Google2FA\Google2FA;

    require_once __DIR__ . '/Encryption.php';
    require_once __DIR__ . '/RateLimiter.php';
    require_once __DIR__ . '/RecoveryCodes.php';
    require_once __DIR__ . '/../../vendor/autoload.php';

    class TwoFactor
    {
        private const EXPIRATION = 300;
        private const MAX_ATTEMPTS = 5;

        public static function start(string $accountId, int $version): void
        {
            $_SESSION['two_factor'] = [
                'account_id' => $accountId,
                'session_version' => $version,
                'expires' => time() + self::EXPIRATION,
                'attempts' => 0
            ];
        }

        public static function verify(string $code): bool
        {
            if (!isset($_SESSION['two_factor'])) {
                return false;
            }

            $data = &$_SESSION['two_factor'];

            if (time() >= $data['expires'] || $data['attempts'] >= self::MAX_ATTEMPTS) {
                unset($_SESSION['two_factor']);
                return false;
            }

            $data['attempts']++;

            $credentials = json_decode(
                file_get_contents(__DIR__ . '/../credentials.json'),
                true,
                512,
                JSON_THROW_ON_ERROR
            );

            foreach ($credentials['admin_accounts'] as $account) {
                if ($account['id'] !== $data['account_id']) {
                    continue;
                }

                if (($account['session_version'] ?? 0) !==
                    ($data['session_version'] ?? null)) {
                    unset($_SESSION['two_factor']);
                    return false;
                }

                $isTotp = preg_match('/^[0-9]{6}$/D', $code);

                $valid = RateLimiter::secondFactor(
                    $account['id'],
                    static fn(): bool => $isTotp
                        ? !empty($account['totp_secret']) && self::verifyCode($account, $code)
                        : RecoveryCodes::verify($account['id'], $code)
                );

                if ($valid) {
                    $_SESSION['account_id'] = $account['id'];
                    $_SESSION['session_version'] = $account['session_version'] ?? 0;
                    $_SESSION['used_recovery_code'] = !$isTotp;

                    unset($_SESSION['two_factor']);

                    return true;
                }

                break;
            }

            if ($data['attempts'] >= self::MAX_ATTEMPTS) {
                unset($_SESSION['two_factor']);
            }

            return false;
        }

        public static function verifyCode(array $account, string $code): bool {
            $google2fa = new Google2FA();

            $id = hash('sha256', $account['id']);
            $path = __DIR__ . "/totp_{$id}.json";

            $lock = fopen($path . '.lock', 'c');

            if (!$lock || !flock($lock, LOCK_EX)) {
                throw new RuntimeException('Cannot lock TOTP state.');
            }

            try {
                $lastTimestamp = 0;

                if (is_file($path)) {
                    $lastTimestamp = json_decode(
                        file_get_contents($path),
                        true,
                        512,
                        JSON_THROW_ON_ERROR
                    );

                    if (!is_int($lastTimestamp)) {
                        throw new RuntimeException('Invalid TOTP state.');
                    }
                }

                $secret = Encryption::decrypt(
                    $account['totp_secret'],
                    $account['id']
                );

                try {
                    $timestamp = $google2fa->verifyKeyNewer(
                        $secret,
                        $code,
                        $lastTimestamp
                    );

                } finally {
                    sodium_memzero($secret);
                }

                if (!is_int($timestamp)) {
                    return false;
                }

                $json = json_encode($timestamp, JSON_THROW_ON_ERROR);

                if (
                    file_put_contents($path . '.tmp', $json) !== strlen($json) ||
                    !rename($path . '.tmp', $path)
                ) {
                    throw new RuntimeException('Cannot save TOTP state.');
                }

                return true;

            } finally {
                flock($lock, LOCK_UN);
                fclose($lock);
            }
        }
    }