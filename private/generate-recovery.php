<?php
    if (PHP_SAPI !== 'cli') {
        exit;
    }

    require_once __DIR__ . '/security/RecoveryCodes.php';

    $credentials = json_decode(
        file_get_contents(__DIR__ . '/credentials.json'),
        true,
        512,
        JSON_THROW_ON_ERROR
    );

    $accountId = trim(readline('Account ID: '));

    $accountIds = array_column(
        $credentials['admin_accounts'],
        'id'
    );

    if (!in_array($accountId, $accountIds, true)) {
        exit("Account not found.\n");
    }

    echo "Existing recovery codes will be invalidated.\n";

    if (readline('Continue? (yes/no): ') !== 'yes') {
        exit("Cancelled.\n");
    }

    $codes = RecoveryCodes::generate($accountId);

    echo "\nRecovery codes for {$accountId}:\n\n";

    foreach ($codes as $index => $code) {
        printf("%02d. %s\n", $index + 1, $code);
    }

    echo "\nStore these codes securely.\n";
    echo "They cannot be retrieved again.\n";