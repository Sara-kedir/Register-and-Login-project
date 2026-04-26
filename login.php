<?php
// AFTER: secure login handling with prepared statements, password_verify,
// session_regenerate_id, CSRF check and safe remember-token issued only AFTER auth.

// Start or resume a PHP session.
// WHY: Sessions let the server remember who you are between page loads.
//      session_start() must run before any output is sent to the browser.
if (session_status() === PHP_SESSION_NONE) session_start();

// Include the file that creates the database connection ($conn).
include_once('inc/connections.php');

// CSRF check
// WHAT: When the form is submitted (POST), we check a token to prevent CSRF attacks.
// WHY: CSRF (Cross-Site Request Forgery) would allow malicious sites to make the user submit forms
//      on your site without their consent. Checking a secret token stored in the session helps prevent that.
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (empty($_POST['csrf_token']) || !hash_equals($_SESSION['csrf_token'] ?? '', $_POST['csrf_token'])) {
        // If token is missing or does not match, stop processing.
        // We send a 400 Bad Request and exit to avoid running any login logic.
        http_response_code(400);
        die('Invalid CSRF token');
    }
}

// Read the username and password from the submitted form.
// Trim username to remove extra spaces typed by the user.
// We use the null coalescing operator (??) to avoid "undefined index" warnings.
$username = trim($_POST['username'] ?? '');
$password = $_POST['password'] ?? '';
// 'keep' is the "remember me" checkbox. If set, we store a persistent token later.
// We store it as integer 1 or 0 to make checks simple.
$keep = isset($_POST['keep']) ? 1 : 0;

// Only proceed with the main login logic if this is a POST request.
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    // Basic required-field check.
    // WHAT: ensure the user actually typed both username and password.
    // WHY: prevents unnecessary DB work and gives a clear error message to the user.
    if ($username === '' || $password === '') {
        $error = 'Please provide username and password.';
        // include('index.php') shows the login page again with the error.
        include('index.php');
        exit;
    }

    // prepared select
    // WHAT: prepare a SQL statement that looks for the user by username.
    // WHY: prepared statements prevent SQL injection by separating SQL code from data.
    $stmt = mysqli_prepare($conn, "SELECT id, username, password_hash FROM users WHERE username = ? LIMIT 1");
    mysqli_stmt_bind_param($stmt, 's', $username); // 's' means the placeholder is a string
    mysqli_stmt_execute($stmt);
    $res = mysqli_stmt_get_result($stmt);
    $row = mysqli_fetch_assoc($res);
    mysqli_stmt_close($stmt);

    // Default authentication flag is false.
    $auth_ok = false;

    // If a user row was found and there is a password_hash value...
    // WHAT: password_hash is produced by password_hash() when the user registered.
    // WHY: we prefer password_hash + password_verify because they use secure, salted algorithms.
    if ($row && !empty($row['password_hash'])) {
        // password_verify checks the plain $password against the stored hash.
        // WHAT: it returns true if the password is correct.
        // WHY: using password_verify avoids storing plain-text passwords and defends against leaks.
        if (password_verify($password, $row['password_hash'])) {
            $auth_ok = true;
        }
    }

    // If authentication failed, show a generic error and stop.
    // WHY generic? Do not reveal whether username or password was wrong — that helps avoid user enumeration.
    if (!$auth_ok) {
        $user_error = '<p id="error">Wrong username or password</p>';
        include_once('index.php');
        exit;
    }

    // Successful login:
    // 1) Regenerate the session id to avoid session fixation attacks.
    //    WHAT: session_regenerate_id(true) creates a new session id and deletes the old session.
    //    WHY: prevents an attacker from forcing a user to use a known session id.
    session_regenerate_id(true);

    // 2) Store minimal user info in the session.
    //    WHAT: we put id and username in $_SESSION so other pages know the user is logged in.
    //    WHY: sessions are server-side; storing only small non-secret values is best practice.
    $_SESSION['id'] = $row['id'];
    $_SESSION['username'] = $row['username'];

    // Remember-me: only now create token and store hashed token in DB
    // WHAT: if the user asked to be remembered, we create a random token, store a hash of it,
    //       and set the raw token in an HttpOnly cookie.
    // WHY:
    //  - We store only a hash in the DB (never the raw token) to protect against DB leaks.
    //  - We put the raw token in an HttpOnly cookie so JavaScript cannot read it.
    //  - We only create this token after successful login to avoid token abuse.
    if ($keep === 1) {
        // Create a secure random token. bin2hex(random_bytes(32)) gives a long random string.
        $token = bin2hex(random_bytes(32));
        // Hash the token before storing in DB. We can use password_hash here as it is one-way.
        $token_hash = password_hash($token, PASSWORD_DEFAULT);

        // Store hashed token in DB for this user using a prepared statement.
        $upd = mysqli_prepare($conn, "UPDATE users SET remember_token = ? WHERE id = ? LIMIT 1");
        mysqli_stmt_bind_param($upd, 'si', $token_hash, $row['id']);
        mysqli_stmt_execute($upd);
        mysqli_stmt_close($upd);

        // Decide whether to set the Secure flag on cookies:
        // $secure is true if the request uses HTTPS.
        $secure = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off');

        // PHP 7.3+ options; fallback will be okay in modern XAMPP
        // WHAT: setcookie with options array sets attributes on the cookie.
        // WHY:
        //  - 'expires' makes it persistent (30 days here).
        //  - 'path' defines where the cookie is sent.
        //  - 'secure' prevents sending cookie over HTTP (only send over HTTPS).
        //  - 'httponly' prevents JS from reading the cookie (mitigates XSS cookie theft).
        //  - 'samesite' helps reduce CSRF by limiting cross-site sends.
        setcookie('remember', $token, [
            'expires' => time() + 60*60*24*30,
            'path' => '/',
            'secure' => $secure,
            'httponly' => true,
            'samesite' => 'Lax'
        ]);
        // Also store username in a cookie for UX (so username field can be pre-filled).
        // NOTE: do not store passwords or sensitive data in cookies.
        setcookie('username', $row['username'], time()+60*60*24*30, '/', '', $secure, true);

        // remove any legacy password cookie if it exists (cleanup).
        // WHY: old code might have stored a password cookie; we explicitly clear it to avoid leaks.
        setcookie('password', '', time()-3600, '/', '', $secure, true);
    }

    // Redirect to the home page after successful login.
    header('Location: home.php');
    exit;
}

// If the request is not POST (for example GET or immediately enterd the link), we send the user back to index.php
// which contains the login form. This keeps this file focused on processing only(not displaying like index.php).
header('Location: index.php');
exit;
?>
