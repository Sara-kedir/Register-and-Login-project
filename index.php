<!-- > the first page will appear to the users when they open your website link is index file ,so whatever server you will upload in the server the first thing it will catch among hundreds of files is index-->

<?php
// AFTER: login page + auto-login via secure remember token + CSRF token generation

// Start session if not started already.
// WHAT: sessions keep per-user data on the server (like "logged in" state).
// WHY: all auth checks rely on session data, so start must be before use.
if (session_status() === PHP_SESSION_NONE) session_start();

include_once('inc/connections.php'); // brings $conn (DB connection) into this file

// Auto-login using remember token (verify hashed token in DB)
// WHAT: if user has a remember cookie we verify it against the DB and create a session.
// WHY: this allows "keep me signed in" without storing password in cookies.
if (empty($_SESSION['id'])) {
    $cookieUser = $_COOKIE['username'] ?? '';
    $cookieRemember = $_COOKIE['remember'] ?? '';
    if ($cookieUser !== '' && $cookieRemember !== '') {
        $u = $cookieUser;
        // Prepared statement to avoid SQL injection.
        $stmt = mysqli_prepare($conn, "SELECT id, username, remember_token FROM users WHERE username = ? LIMIT 1");
        mysqli_stmt_bind_param($stmt, 's', $u);
        mysqli_stmt_execute($stmt);
        $res = mysqli_stmt_get_result($stmt);
        $row = mysqli_fetch_assoc($res);
        mysqli_stmt_close($stmt);

        // WHAT: verify hashed token stored in DB with the raw token from cookie
        // WHY: storing only a hash in DB prevents token theft in case DB is leaked
        if ($row && !empty($row['remember_token']) && password_verify($cookieRemember, $row['remember_token'])) {
            // create a fresh session for this user
            session_regenerate_id(true);
            $_SESSION['id'] = $row['id'];
            $_SESSION['username'] = $row['username'];
            header('Location: home.php');
            exit;
        }
    }
}

// ensure CSRF token exists for forms
// WHAT: CSRF token is a random secret stored in session and sent with forms.
// WHY: prevents other sites from forcing the user to submit forms.
if (empty($_SESSION['csrf_token'])) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(16));
}
$csrf = $_SESSION['csrf_token'];
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Log in</title>
    <link rel='stylesheet' href='css/main.css'>
    
</head>
<body>
<div class="main">
<h1>Log in</h1>
<i>let's enjoy</i><br><br>

<!--
  WHAT: login form sends username, password, and CSRF token to login.php via POST.
  WHY: POST is used so the password does not appear in the URL.
-->
<form action="login.php" method="POST">
<input type="hidden" name="csrf_token" value="<?php echo htmlspecialchars($csrf, ENT_QUOTES, 'UTF-8'); ?>">

<!--
  Note: we pre-fill the username from a cookie for convenience.
  We use htmlspecialchars to avoid XSS if the cookie contains malicious characters.
  WHY: never echo raw user-controlled data into HTML.
-->
<input type="text" name="username" id="username" placeholder="username"
       value="<?php echo isset($_COOKIE['username']) ? htmlspecialchars($_COOKIE['username'], ENT_QUOTES, 'UTF-8') : ''; ?>"><br>

<!--
  The password field is left empty on purpose.
  WHY: never pre-fill password with cookie or visible token.
-->
<input type="password" name="password" id="password" placeholder="password" value=""><br>

<!-- remember-me checkbox -->
<label><input type="checkbox" name="keep" value="1"> keep me signed in</label><br>
<input type="submit" name="submit" value="Log in">
</form>

<h3>Or</h3><br>

<a id ='login' href="register.php">Register<a>
</div>

</body>
</html>