<?php
    require_once __DIR__ . '/../private/security/PasswordReset.php';

    // Security headers
    header('X-Content-Type-Options: nosniff');
    header('X-Frame-Options: DENY');
    header('Referrer-Policy: strict-origin-when-cross-origin');
    header('Permissions-Policy: camera=(), microphone=(), geolocation=()');

    // Session configuration
    session_start([
        'use_strict_mode' => true,
        'cookie_httponly' => true,
        'cookie_secure' => !empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off',
        'cookie_samesite' => 'Lax'
    ]);

    // Invalidate sessions after password changes
    if (!empty($_SESSION['authenticated'])) {
        try {
            $valid = isset(
                $_SESSION['account_id'],
                $_SESSION['session_version']
            ) && PasswordReset::current(
                $_SESSION['account_id'],
                $_SESSION['session_version']
            );

        } catch (Throwable $exception) {
            http_response_code(503);
            exit('Authentication temporarily unavailable.');
        }

        if (!$valid) {
            $_SESSION = [];
            session_regenerate_id(true);
        }
    }

    // Session timeout in seconds (30 minutes)
    $timeout = 1800;

    if (!empty($_SESSION['authenticated'])) {
        if (time() - ($_SESSION['last_activity'] ?? 0) > $timeout) {
            $_SESSION = [];
            session_regenerate_id(true);

        } else {
            $_SESSION['last_activity'] = time();
            header('Cache-Control: no-store');
        }
    }

    // Request path
    $path = parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH);

    // All routes
    $routes = [
        '/' => 'home.php',
        '/about' => 'about.php',
        '/contact' => 'contact.php',
        '/login' => 'admin/login.php',
        '/verify' => 'admin/verify.php',
        '/logout' => 'admin/logout.php',
        '/dashboard' => 'admin/dashboard.php',
        '/forgot-password' => 'admin/forgot-password.php',
        '/reset-password' => 'admin/reset-password.php',
    ];

    // Protected routes that require authentication
    $protectedRoutes = [
        '/dashboard',
        '/logout',
    ];

    // Authentication middleware
    if (in_array($path, $protectedRoutes, true) && empty($_SESSION['authenticated'])) {
        header('Location: /login');
        exit;
    }

    // 404 handling
    if (!isset($routes[$path])) {
        http_response_code(404);
        require_once __DIR__ . '/../private/pages/404.php';
        exit;
    }

    // Page rendering
    $page = $routes[$path];

    require_once __DIR__ . '/../private/pages/' . $page;