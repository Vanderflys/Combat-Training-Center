<?php
    session_start([
        'use_strict_mode' => true,
        'cookie_httponly' => true,
        'cookie_secure' => !empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off',
        'cookie_samesite' => 'Lax'
    ]);

    $path = parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH);

    $isAdminRoute = $path === '/admin' || str_starts_with($path, '/admin/');

    if ($isAdminRoute && $path !== '/admin/login' && empty($_SESSION['authenticated'])) {
        header('Location: /admin/login');
        exit;
    }

    $routes = [
        '/' => 'home.php',
        '/about' => 'about.php',
        '/contact' => 'contact.php',
        '/login' => 'admin/login.php',
        '/register' => 'admin/register.php',
        '/dashboard' => 'admin/dashboard.php',
    ];

    $page = isset($routes[$path]) ? $routes[$path] : '404.php';

    require_once __DIR__ . '/../private/pages/' . $page;