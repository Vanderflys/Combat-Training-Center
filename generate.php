<?php
    if (PHP_SAPI !== 'cli') {
        exit;
    }

    $email = strtolower(trim(readline('Email: ')));
    $password = readline('Password: ');

    $credentials = [
        'admin_accounts' => [
            [
                'email_hash' => password_hash($email, PASSWORD_DEFAULT),
                'password_hash' => password_hash($password, PASSWORD_DEFAULT)
            ]
        ]
    ];

    echo json_encode($credentials, JSON_PRETTY_PRINT);