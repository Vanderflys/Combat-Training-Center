<?php
    if(!empty($_SESSION['authenticated'])) {
        header('Location: /dashboard');
        exit;
    }

    $error = null;

    $_SESSION['csrf'] ??= bin2hex(random_bytes(32));

    if($_SERVER['REQUEST_METHOD'] === 'POST') {
        $email = strtolower(trim($_POST['email'] ?? ''));
        $password = $_POST['password'] ?? '';
        $csrf = $_POST['csrf'] ?? '';

        if (!is_string($csrf) || !hash_equals($_SESSION['csrf'], $csrf)) {
            http_response_code(403);
            exit('invalid request');
        }

        if (!is_string($email) || !is_string($password)) {
            $error = 'Invalid input.';
        } else {
            $credentials = json_decode(file_get_contents(__DIR__ . '/../../credentials.json'), true, 512, JSON_THROW_ON_ERROR);
            $adminAccounts = $credentials['admin_accounts'] ?? [];

            foreach ($adminAccounts as $account) {
                if (password_verify($email, $account['emailHash']) && password_verify($password, $account['passwordHash'])) {
                    $_SESSION['authenticated'] = true;
                    header('Location: /dashboard');
                    exit;
                }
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
    <title>Login</title>
</head>
<body>
    <h1>Login</h1>
    <?php if ($error): ?>
        <p style="color: red;"><?php echo htmlspecialchars($error); ?></p>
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
</body>
</html>