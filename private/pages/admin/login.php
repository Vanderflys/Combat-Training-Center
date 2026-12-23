<?php
    require_once __DIR__ . '/../../security/TwoFactor.php';
    require_once __DIR__ . '/../../security/RateLimiter.php';

    if(!empty($_SESSION['authenticated'])) {
        header('Location: /dashboard');
        exit;
    }

    unset($_SESSION['password_reset']);

    $error = null;

    $_SESSION['csrf'] ??= bin2hex(random_bytes(32));

    if($_SERVER['REQUEST_METHOD'] === 'POST') {
        $email = $_POST['email'] ?? '';
        $password = $_POST['password'] ?? '';
        $csrf = $_POST['csrf'] ?? '';

        // CSRF token validation
        if (!is_string($csrf) || !hash_equals($_SESSION['csrf'], $csrf)) {
            http_response_code(403);
            exit('Invalid request');
        }

        // Rate limiting
        try {
            $retryAfter = RateLimiter::check($_SERVER['REMOTE_ADDR']);

            if ($retryAfter > 0) {
                http_response_code(429);
                header("Retry-After: $retryAfter");

                exit('Too many login attempts. Please try again later.');
            }

        } catch (Throwable $exception) {
            error_log($exception -> getMessage());

            http_response_code(503);
            exit('Login temporarily unavailable.');
        }

        // Credentials validation
        if (!is_string($email) || !is_string($password)) {
            $error = 'Invalid input.';

        } else {
            $email = strtolower(trim($email));

            $credentials = json_decode(file_get_contents(__DIR__ . '/../../credentials.json'), true, 512, JSON_THROW_ON_ERROR);
            $adminAccounts = $credentials['admin_accounts'] ?? [];

            $authenticatedAccount = null;
            $matchedId = null;

            foreach ($adminAccounts as $account) {
                $validEmail = password_verify($email, $account['email_hash']);
                $validPassword = password_verify($password, $account['password_hash']);

                if ($validEmail) {
                    $matchedId = $account['id'];
                }

                if ($validEmail && $validPassword) {
                    $authenticatedAccount = $account;
                }
            }

            try {
                if ($matchedId !== null && RateLimiter::passwordBlocked($matchedId, $authenticatedAccount !== null)) {
                    $authenticatedAccount = null;
                }

            } catch (Throwable $exception) {
                http_response_code(503);
                exit('Login temporarily unavailable.');
            }

            if ($authenticatedAccount !== null) {
                session_regenerate_id(true);

                $_SESSION['csrf'] = bin2hex(random_bytes(32));

                TwoFactor::start(
                    $authenticatedAccount['id'],
                    $authenticatedAccount['session_version'] ?? 0
                );

                header('Location: /verify');
                exit;
            }

            $error = 'Invalid email or password.';
        }
    }
?>

<!DOCTYPE html>
<html lang="en">
    <head>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0">
        <link rel="stylesheet" href="/assets/css/general.css">
        <title>Login</title>
    </head>

    <body>
        <h1>Login</h1>

        <?php if ($error): ?>
            <p class="error"><?php echo htmlspecialchars($error); ?></p>
        <?php endif; ?>

        <form method="POST" action="/login">
            <input type="hidden" name="csrf" value="<?php echo htmlspecialchars($_SESSION['csrf']); ?>">

            <label for="email">Email:</label>
            <input type="email" id="email" name="email" required>
            <br>
            <label for="password">Password:</label>
            <input type="password" id="password" name="password" required>
            <br>
            <button type="submit">Login</button>
        </form>

        <a href="/forgot-password">Forgot password?</a>
    </body>
</html>