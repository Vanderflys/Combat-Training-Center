<?php
    require_once __DIR__ . '/../../security/PasswordReset.php';

    header('Cache-Control: no-store');

    if (!empty($_SESSION['authenticated'])) {
        header('Location: /dashboard', true, 303);
        exit;
    }

    $_SESSION['csrf'] ??= bin2hex(random_bytes(32));
    $error = null;

    if ($_SERVER['REQUEST_METHOD'] === 'POST') {
        PasswordReset::csrf();
        unset($_SESSION['two_factor'], $_SESSION['password_reset']);

        try {
            $wait = RateLimiter::check('reset-ip:' . $_SERVER['REMOTE_ADDR']);

            if ($wait > 0) {
                http_response_code(429);
                header("Retry-After: $wait");
                exit('Too many requests. Try again later.');
            }

            $email = $_POST['email'] ?? null;
            $otp = $_POST['otp'] ?? null;
            $backup = $_POST['backup'] ?? null;

            if (is_string($email) && strlen($email) <= 254 &&
                is_string($otp) && is_string($backup) &&
                PasswordReset::begin($email, trim($otp), trim($backup))) {
                header('Location: /reset-password', true, 303);
                exit;
            }

            $error = 'Unable to verify these details. Try a fresh authenticator code and an unused recovery code.';

        } catch (Throwable $e) {
            error_log('Reset verification failed at ' . basename($e->getFile()) . ' line ' . $e->getLine());
            http_response_code(503);

            $error = 'Password recovery is temporarily unavailable.';
        }
    }
?>

<!doctype html>
<html lang="en">

<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>Forgot password</title>
</head>

<body>
    <main>
        <h1>Forgot password?</h1>

        <p>Verify your account with both codes. Verification uses one recovery code immediately.
        You will have five minutes to choose a new password.</p>

        <?php if ($error): ?><p role="alert"><?= htmlspecialchars($error) ?></p><?php endif; ?>

        <form method="post" action="/forgot-password">
            <input type="hidden" name="csrf" value="<?= htmlspecialchars($_SESSION['csrf']) ?>">

            <p><label>Email <input type="email" name="email" autocomplete="username" required></label></p>

            <p><label>Google Authenticator code<input name="otp" inputmode="numeric" pattern="[0-9]{6}" autocomplete="one-time-code" required></label></p>
            <p><label>Unused recovery code<input name="backup" type="password" autocomplete="off" required></label></p>

            <button type="submit">Verify both codes</button>
        </form>

        <p>Missing a code? Contact the site owner for identity verification.</p>

        <a href="/login">Back to login</a>
    </main>
</body>

</html>