<?php

// Secure mysqli connection helper for the project
// Update $db with your database name and credentials

// This line makes mysqli throw exceptions and report errors.
// WHY: it helps to catch database problems early instead of silently failing.
mysqli_report(MYSQLI_REPORT_ERROR | MYSQLI_REPORT_STRICT);
$host = '127.0.0.1';        // database host (example)
$user = 'your_username';    // replace with your DB username
$pass = 'your_password';    // replace with your DB password
$db   = 'your_database';    // replace with your DB name
$dbPort = 3306;             // default MySQL port
// Connect
try {
    // WHAT: open a connection to MySQL using mysqli.
    // WHY: we use mysqli so we can run prepared statements later (safer).
    $conn = mysqli_connect($host, $user, $pass, $db,$dbPort);

    // WHAT: set the connection charset to utf8mb4 (supports emojis, wide chars).
    // WHY: avoids character-encoding bugs and some security issues with multibyte encodings.
    mysqli_set_charset($conn, 'utf8mb4');
} catch (Throwable $e) {
    // WHAT: if connection fails we log the error but do not show details to users.
    // WHY: showing DB error details to users can leak sensitive info that attackers can use.
    error_log('DB connection error: ' . $e->getMessage());
    http_response_code(500);
    exit('Database connection error');
}
?>


