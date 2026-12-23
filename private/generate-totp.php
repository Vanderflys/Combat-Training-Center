<?php
    use PragmaRX\Google2FA\Google2FA;

    require_once __DIR__ . '/../vendor/autoload.php';

    if (PHP_SAPI !== 'cli'){
        exit;
    }

    $google2fa = new Google2FA();

    $secret = $google2fa->generateSecretKey(32);

    echo "Google Authenticator setup key:\n";
    echo $secret . PHP_EOL;

    $code = trim(readline('Enter verification code: '));

    if (!$google2fa->verifyKey($secret, $code)) {
        exit("Verification failed.\n");
    }

    require_once __DIR__ . '/security/Encryption.php';

    $accountId = trim(readline('Account ID: '));

    $encrypted = Encryption::encrypt($secret, $accountId);

    echo "Encrypted TOTP secret:\n";
    echo $encrypted . PHP_EOL;