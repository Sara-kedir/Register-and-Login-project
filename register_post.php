<?php
//<!--this file deals with the data and decide if we accept it for database-->

// AFTER: secure registration; password_hash, prepared INSERT, CSRF and basic validation

// Start session and DB connection (we need $_SESSION for CSRF token and $conn for DB)
if (session_status() === PHP_SESSION_NONE) session_start();
include('inc/connections.php');

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    // If the page is accessed directly, redirect to the form.
    header('Location: register.php');
    exit;
}

$err_s = 0; // initialize error flag (0 = no error)
// CSRF
if (empty($_POST['csrf_token']) || !hash_equals($_SESSION['csrf_token'] ?? '', $_POST['csrf_token'])) {
    // Stop if CSRF token is missing or doesn't match.
    die('Invalid CSRF token');
}

// raw values
// Trim removes extra spaces from ends of username/email.
$username = trim($_POST['username'] ?? '');
$email    = trim($_POST['email'] ?? '');
$password = $_POST['password'] ?? '';

// birthday (optional)
// WHAT: we safely convert the submitted day/month/year into a formatted string.
// WHY: casting to int helps avoid unexpected strings or injection.
$birthday = '';
if (isset($_POST['birthday_month'], $_POST['birthday_day'], $_POST['birthday_year'])) {
    $m = (int) $_POST['birthday_month'];
    $d = (int) $_POST['birthday_day'];
    $y = (int) $_POST['birthday_year'];
    $birthday = sprintf('%02d-%02d-%04d', $d, $m, $y);
}

// initialize profile picture default and handle upload if present
$picture = 'no-profile-picture.webp';

if (!empty($_FILES['profile_picture']['name'] ?? '')) {
    $up = $_FILES['profile_picture'];

    // check upload errors
    if ($up['error'] === UPLOAD_ERR_OK) {

        // size limit: 3MB max
        if ($up['size'] > 3_000_000) {
            // Show friendly error and go back to form.
            $user_error = '<p id="error">Image too large (max 3MB)</p>';
            include('register.php');
            exit;
        }

        $tmp = $up['tmp_name'];
        $orig = basename($up['name']);
        $ext = strtolower(pathinfo($orig, PATHINFO_EXTENSION));

        // allowed extensions (client-side extension check is not enough, we check MIME too)
        $allowed_ext = ['jpg','jpeg','png','webp','gif'];

        // check real MIME type using finfo
        // WHAT: finfo reads the file contents on the server to get the real MIME type.
        // WHY: attackers can rename .php to .jpg; checking MIME helps avoid that.
        $finfo = new finfo(FILEINFO_MIME_TYPE);
        $mime = $finfo->file($tmp);

        $allowed_mime = [
            'image/jpeg' => 'jpg',
            'image/png'  => 'png',
            'image/gif'  => 'gif',
            'image/webp' => 'webp'
        ];

        if (
            in_array($ext, $allowed_ext, true) &&
            isset($allowed_mime[$mime]) &&
            is_uploaded_file($tmp)
        ) {
            // Prepare the upload directory.
            $targetDir = __DIR__ . '/../images/';
            if (!is_dir($targetDir)) {
                // Create directory with safe permissions.
                mkdir($targetDir, 0755, true);
            }

            // Create a unique file name to avoid collisions.
            $newName = uniqid('p_', true) . '.' . $ext;

            // Move the file from the temp location to our images folder.
            if (move_uploaded_file($tmp, $targetDir . $newName)) {
                $picture = $newName;
            }
        } else {
            $user_error = '<p id="error">Invalid image file type</p>';
            include('register.php');
            exit;
        }
    }
}

// gender normalization
$gender = '';
if (isset($_POST['gender'])) {
    // Normalize and validate the gender value.
    $gender = strtolower(trim($_POST['gender']));
    if (!in_array($gender, ['male', 'female'], true)) {
        $gender_error = '<p id="error">Please choose gender not a text! <p><br>';
        $err_s = 1;
    }
} else {
    $gender_error = '<p id="error">Please choose a gender  <p>';
    $err_s = 1;
}

// basic validations (username/email/password)
// WHAT: these checks make sure required fields exist and meet length/basic rules.
// WHY: early validation improves user experience and reduces bad data in DB.
if ($username === '') {
    $user_error = '<p id="error">Please enter username <p> ';
    $err_s = 1;
} elseif (strlen($username) < 6) {
    $user_error = '<p id="error">Your username needs to have a minimum of 6 letters <p> ';
    $err_s = 1;
} elseif (is_numeric($username)) {
    $user_error = '<p id="error">Please enter valid username not just a number <p>';
    $err_s = 1;
}

if ($email === '') {
    $email_error = '<p id="error">Please insert email  <p>';
    $err_s = 1;
} elseif (filter_var($email, FILTER_VALIDATE_EMAIL) === false) {
    $email_error = '<p id="error">Please enter a valid email <p>';
    $err_s = 1;
}

if ($birthday === '') {
    $birthday_error = '<p id="error">Please insert date of birthday <p> ';
    $err_s = 1;
}

if ($password === '') {
    $pass_error = '<p id="error">Please insert Password <p>';
    $err_s = 1;
} elseif (strlen($password) < 6) {
    $pass_error = '<p id="error">Your password needs to have minimum of 6 letters <p>';
    $err_s = 1;
}

// check username uniqueness (escape properly)
// NOTE: this block uses mysqli_real_escape_string for a quick uniqueness check.
// We also later use a prepared statement for a stronger uniqueness check.
$username_esc = mysqli_real_escape_string($conn, $username);
$check_user = "SELECT 1 FROM `users` WHERE username='$username_esc' LIMIT 1";
$check_result = mysqli_query($conn, $check_user);
if ($check_result && mysqli_num_rows($check_result) > 0) {
    $user_error = '<p id="error">sorry username already exist, change to another one <p>';
    $err_s = 1;
}

// if any errors, re-display form (register.php) which should read these variables and repopulate fields
if ($err_s !== 0) {
    include('register.php');
    exit;
}

// check username/email uniqueness using prepared statement (safer)
$stmt = mysqli_prepare($conn, "SELECT id FROM users WHERE username = ? OR email = ? LIMIT 1");
mysqli_stmt_bind_param($stmt, 'ss', $username, $email);
mysqli_stmt_execute($stmt);
$res = mysqli_stmt_get_result($stmt);
if ($res && mysqli_num_rows($res) > 0) {
    // If a user or email already exists, show a friendly message.
    mysqli_stmt_close($stmt);
    $err = 'Username or email already taken';
    include('register.php');
    exit;
}
mysqli_stmt_close($stmt);

// store password hash
// WHAT: password_hash creates a safe hash with salt.
// WHY: we NEVER store plain text passwords. If DB is leaked, hashes protect users.
$password_hash = password_hash($password, PASSWORD_DEFAULT);

// prepared insert (include password_hash column)
// WHY: prepared statements avoid SQL injection by keeping data separate from SQL.
$sql = "INSERT INTO users (username, email, profile_picture, birthday, gender, password_hash)
        VALUES (?, ?, ?, ?, ?, ?)";
$stmt = mysqli_prepare($conn, $sql);
mysqli_stmt_bind_param($stmt, 'ssssss',
    $username, $email, $picture, $birthday, $gender, $password_hash
);
if (!mysqli_stmt_execute($stmt)) {
    // If DB error occurs, we log the message safely and show a generic DB error to user.
    $db_err = mysqli_error($conn);
    $user_error = '<p id="error">Database error: ' . htmlspecialchars($db_err) . '</p>';
    include('register.php');
    exit;
}
mysqli_stmt_close($stmt);

// success: redirect to login page
header('Location: index.php');
exit;
?>