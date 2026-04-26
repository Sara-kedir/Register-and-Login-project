<?php
if (session_status() === PHP_SESSION_NONE) session_start();
include_once('inc/connections.php');

// clear remember_token in DB for this user
if (!empty($_SESSION['id'])) {
    $uid = (int) $_SESSION['id'];
    $stmt = mysqli_prepare($conn, "UPDATE users SET remember_token = NULL WHERE id = ? LIMIT 1");
    mysqli_stmt_bind_param($stmt, 'i', $uid);
    mysqli_stmt_execute($stmt);
    mysqli_stmt_close($stmt);
}

// destroy session
$_SESSION = [];
if (ini_get("session.use_cookies")) {
    $params = session_get_cookie_params();
    setcookie(session_name(), '', time() - 42000,
        $params['path'], $params['domain'],
        $params['secure'], $params['httponly']
    );
}
session_destroy();

// clear remember and username cookies
$secure = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off');
setcookie('remember', '', time()-3600, '/', '', $secure, true);
setcookie('username', '', time()-3600, '/', '', $secure, true);

// redirect to login
header('Location: index.php');
exit;
?>