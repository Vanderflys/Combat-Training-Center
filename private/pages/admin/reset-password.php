<?php
    require_once __DIR__ . '/../../security/PasswordReset.php';
    header('Cache-Control: no-store');

    if (!PasswordReset::pending()) {
        unset($_SESSION['password_reset']);
        header('Location: /forgot-password', true, 303);
        exit;
    }

    $error = null;

    if ($_SERVER['REQUEST_METHOD'] === 'POST') {
        PasswordReset::csrf();

        $password = $_POST['password'] ?? null;
        $confirm = $_POST['confirmation'] ?? null;

        if (!is_string($password) || !is_string($confirm) || $password !== $confirm) {
            $error = 'Passwords must match.';

        } else if (!mb_check_encoding($password, 'UTF-8') || mb_strlen($password, 'UTF-8') < 8 || mb_strlen($password, 'UTF-8') > 1024) {
            $error = 'Choose a password between 8 and 1,024 characters.';

        } else {
            try {
                $saved = PasswordReset::finish($password);
                $_SESSION = [];

                session_regenerate_id(true);
                header('Location: ' . ($saved ? '/login?reset=done' : '/forgot-password'), true, 303);

                exit;

            } catch (Throwable $e) {
                error_log('Password update failed at ' . basename($e->getFile()) . ' line ' . $e->getLine());
                http_response_code(503);

                $error = 'Unable to save. Try again before the verification expires.';
            }
        }
    }
?>

<!doctype html>
<html lang="en">

<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>Choose a password</title>
</head>

<body>
    <main>
        <h1>Choose a new password</h1>
        <p>Minimum of 8 characters.</p>

        <?php if ($error): ?><p role="alert"><?= htmlspecialchars($error) ?></p><?php endif; ?>

        <form method="post" action="/reset-password">
            <input type="hidden" name="csrf" value="<?= htmlspecialchars($_SESSION['csrf']) ?>">
            <p><label>New password
                <input type="password" name="password" autocomplete="new-password" required>
            </label></p>

            <p><label>Confirm password
                <input type="password" name="confirmation" autocomplete="new-password" required>
            </label></p>

            <button type="submit">Save password</button>
        </form>

        <a href="/login">Back to login</a>
    </main>
</body>

</html>