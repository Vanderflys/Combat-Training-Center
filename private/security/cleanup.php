<?php
    if (PHP_SAPI !== 'cli') {
        exit;
    }

    require_once __DIR__ . '/RateLimiter.php';

    RateLimiter::cleanup();