<?php
if (session_status() === PHP_SESSION_NONE) session_start();
include('inc/connections.php');

if (!isset($_SESSION['id']) || !isset($_SESSION['username'])) {
    // If not logged in, send user back to login.
    header('Location: index.php');
    exit;
}

// fetch user via prepared statement
$user = $_SESSION['username'];

// WHY prepared: avoid SQL injection even though username comes from session
$stmt = mysqli_prepare($conn, "SELECT profile_picture FROM users WHERE username = ? LIMIT 1");
mysqli_stmt_bind_param($stmt, 's', $user);
mysqli_stmt_execute($stmt);
$res = mysqli_stmt_get_result($stmt);
$data = mysqli_fetch_assoc($res);
mysqli_stmt_close($stmt);

// Default image if user has none
$profile_picture = $data['profile_picture'] ?? 'no-profile-picture.webp';

// ensure CSRF token for form actions on this page
if (empty($_SESSION['csrf_token'])) $_SESSION['csrf_token'] = bin2hex(random_bytes(16));
$csrf = $_SESSION['csrf_token'];
?>
<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Home</title></head>
<body>
<a href="logout.php">Log out</a>

<!-- Added username display back for UX -->
<!-- WHAT: show the logged-in username on the page -->
<!-- WHY: helps the user confirm which account is active; escaped to prevent XSS -->
<p>Welcome, <?php echo htmlspecialchars($_SESSION['username'], ENT_QUOTES, 'UTF-8'); ?></p>

<div class="photo">
    <!--
      Escape the filename with htmlspecialchars to avoid reflected XSS inside the src attribute.
      WHAT: htmlspecialchars replaces special characters so they cannot break HTML.
      WHY: never inject raw user-controlled text into HTML attributes.
    -->
    <img src="images/<?php echo htmlspecialchars($profile_picture, ENT_QUOTES, 'UTF-8'); ?>" alt="profile" width="150">
</div>

<!-- Upload form: includes CSRF token and accepts images only -->
<form action="upload_image.php" method="post" enctype="multipart/form-data">
    <input type="hidden" name="csrf_token" value="<?php echo htmlspecialchars($csrf, ENT_QUOTES, 'UTF-8'); ?>">
    <input type="file" name="file" accept="image/*" required>
    <input type="submit" name="submit" value="Upload">
</form>
</body>
</html>