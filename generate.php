<?php
    if (PHP_SAPI !== 'cli') {
        exit;
    }

    $email = strtolower(trim(readline('Email: ')));
    $password = readline('Password: ');

    $credentials = [
        'admin_accounts' => [
            [
                'id' => bin2hex(random_bytes(16)),
                'email_hash' => password_hash($email, PASSWORD_ARGON2ID),
                'password_hash' => password_hash($password, PASSWORD_ARGON2ID),
                'session_version' => 0,
            ]
        ]
    ];

    echo json_encode($credentials, JSON_PRETTY_PRINT);