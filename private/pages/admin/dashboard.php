<!DOCTYPE html>
<html lang="en">

<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Document</title>
</head>

<body>
    <h1>Dashboard</h1>
    <p>Welcome, <?php echo htmlspecialchars($_SESSION['email'] ?? 'User'); ?>!</p>

    <?php if (!empty($_SESSION['used_recovery_code'])): ?>
        <div role="alert">
            <p>You signed in using a recovery code.</p>
            <p>
                If you lost access to your authenticator,
                contact the website administrator to reset it.
            </p>
        </div>

        <?php unset($_SESSION['used_recovery_code']); ?>
    <?php endif; ?>

    <form method="POST" action="/logout">
        <input
            type="hidden"
            name="csrf"
            value="<?= htmlspecialchars($_SESSION['csrf']) ?>"
        >
        <button type="submit">Logout</button>
    </form>
</body>

</html>