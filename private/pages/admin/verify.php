<?php
    require_once __DIR__ . '/../../security/TwoFactor.php';

    if (!isset($_SESSION['two_factor'])) {
        header('Location: /login');
        exit;
    }

    $error = null;

    if ($_SERVER['REQUEST_METHOD'] === 'POST') {
        $code = $_POST['code'] ?? '';
        $csrf = $_POST['csrf'] ?? '';

        if (
            !is_string($csrf) ||
            !isset($_SESSION['csrf']) ||
            !hash_equals($_SESSION['csrf'], $csrf)
        ) {
            http_response_code(403);
            exit('Invalid request.');
        }

        try {
            $verified = is_string($code) && TwoFactor::verify($code);

        } catch (Throwable $exception) {
            error_log('TOTP verification unavailable.');
            http_response_code(503);
            exit('Verification temporarily unavailable.');
        }

        if ($verified) {
            session_regenerate_id(true);

            $_SESSION['authenticated'] = true;
            $_SESSION['created_at'] = time();
            $_SESSION['last_activity'] = time();
            $_SESSION['csrf'] = bin2hex(random_bytes(32));

            header('Location: /dashboard');
            exit;
        }

        if (!isset($_SESSION['two_factor'])) {
            header('Location: /login');
            exit;
        }

        $error = 'Invalid authentication or recovery code.';
    }
?>

<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport"
          content="width=device-width, initial-scale=1.0">
    <title>Two-factor authentication</title>
</head>
<body>
    <h1>Two-factor authentication</h1>

    <p>Enter your authenticator code or an unused recovery code.</p>

    <?php if ($error): ?>
        <p><?= htmlspecialchars($error) ?></p>
    <?php endif; ?>

    <form method="POST" action="/verify">
        <input
            type="hidden"
            name="csrf"
            value="<?= htmlspecialchars($_SESSION['csrf']) ?>"
        >

        <label for="code">
            Authentication or recovery code
        </label>

        <input
            type="text"
            id="code"
            name="code"
            autocomplete="one-time-code"
            maxlength="39"
            spellcheck="false"
            required
            autofocus
        >

        <button type="submit">Verify</button>
    </form>
</body>
</html>