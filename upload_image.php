<?php
// AFTER: secure upload handling, CSRF, MIME validation, size limit, prepared DB update

// Start session and DB connection
if (session_status() === PHP_SESSION_NONE) session_start();
include_once('inc/connections.php');

// Require the user to be logged in
// WHY: only logged-in users should be allowed to upload profile images.
if (!isset($_SESSION['id'])) {
    header('Location: index.php');
    exit;
}

// Only allow POST requests (form submission)
if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    header('Location: home.php');
    exit;
}

// CSRF protection
// WHAT: verify the token to ensure the form came from our site.
if (empty($_POST['csrf_token']) || !hash_equals($_SESSION['csrf_token'] ?? '', $_POST['csrf_token'])) {
    die('Invalid CSRF token');
}

// Check that a file was uploaded
if (!isset($_FILES['file']) || $_FILES['file']['error'] === UPLOAD_ERR_NO_FILE) {
    $error = 'Please choose photo to upload!';
    include_once('home.php');
    exit;
}

$file = $_FILES['file'];
$file_tmp = $file['tmp_name'];
$file_size = $file['size'];
$file_error = $file['error'];

// handle PHP upload errors
// WHY: PHP has built-in upload error codes (UPLOAD_ERR_*). Check them to give clear messages.
if ($file_error === UPLOAD_ERR_INI_SIZE || $file_error === UPLOAD_ERR_FORM_SIZE) {
    $error = 'Your photo is too big!';
    include_once('home.php');
    exit;
}
if ($file_error !== UPLOAD_ERR_OK) {
    $error = 'Error uploading file';
    include_once('home.php');
    exit;
}

// size limit ~3MB
if ($file_size > 3_000_000) {
    $error = 'Your photo is too big!';
    include_once('home.php');
    exit;
}

// verify MIME and image contents using finfo (server-side check)
// WHAT: finfo reads the file contents to return a MIME type like image/jpeg
// WHY: do NOT rely only on the file extension because an attacker can rename files.
$finfo = new finfo(FILEINFO_MIME_TYPE);
$mime = $finfo->file($file_tmp);
$allowed = ['image/jpeg' => 'jpg', 'image/png' => 'png', 'image/gif' => 'gif', 'image/webp' => 'webp'];
if (!isset($allowed[$mime])) {
    $error = 'You cannot upload photo of this type!';
    include_once('home.php');
    exit;
}

// reject SVG explicitly (can contain JS)
// WHY: SVG files are XML and can embed JavaScript or external references — safer to block.
if ($mime === 'image/svg+xml') {
    $error = 'SVG uploads are not allowed.';
    include_once('home.php');
    exit;
}

// further check: ensure file is an uploaded file and actually an image
// getimagesize returns false for non-images
if (!is_uploaded_file($file_tmp) || getimagesize($file_tmp) === false) {
    $error = 'Invalid image file';
    include_once('home.php');
    exit;
}

// Build a safe unique filename and move the file to the images folder
$file_new_name = uniqid('', true) . '.' . $allowed[$mime];
$target = __DIR__ . '/images/' . $file_new_name;
if (!is_dir(__DIR__ . '/images')) mkdir(__DIR__ . '/images', 0755, true);

if (!move_uploaded_file($file_tmp, $target)) {
    $error = 'Failed to move uploaded file.';
    include_once('home.php');
    exit;
}

// update DB with prepared statement
// WHAT: we store the image filename in the user's profile record.
// WHY: keep file names on server and reference them from DB, do not store file contents in DB.
$stmt = mysqli_prepare($conn, "UPDATE users SET profile_picture = ? WHERE id = ? LIMIT 1");
mysqli_stmt_bind_param($stmt, 'si', $file_new_name, $_SESSION['id']);
mysqli_stmt_execute($stmt);
mysqli_stmt_close($stmt);

// Redirect to profile/home after successful upload
header('Location: home.php');
exit;
?>