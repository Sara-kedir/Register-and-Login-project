# Register & Login — Secure PHP Authentication Demo

## Short overview

A small PHP web application demonstrating a secure user registration and login flow with profile image uploads. The project focuses on secure development practices such as prepared statements, password hashing, CSRF protection, and safe file handling. It is designed as a learning project for both web development and penetration testing fundamentals.

---

## Key security highlight

One critical issue I identified and fixed:

* The "remember me" token was previously generated before authentication.
* This allowed me to assign a valid token to another user.
* Fixed by generating the token only after successful login.

This demonstrates understanding of real-world authentication flaws and secure session design.

---

## What I implemented

* User registration and login system (PHP + MySQL)
* Secure password storage using `password_hash()` and verification with `password_verify()`
* Prepared statements for all database queries to prevent SQL injection
* Session management with `session_regenerate_id()` to mitigate session fixation
* CSRF protection using per-session tokens
* Secure "remember me" functionality:

  * Random token stored in an HttpOnly cookie
  * Only the hashed token stored in the database
  * Token created only after successful authentication
* Secure file upload handling:

  * MIME type validation using `finfo`
  * Image validation using `getimagesize`
  * File size limits
  * Unique filenames
  * Blocking SVG uploads
  * `.htaccess` protection to prevent script execution
* Output escaping using `htmlspecialchars` to prevent XSS

---

## What I learned technically

* How authentication systems work internally (login, sessions, cookies)
* Proper usage of PHP password APIs (`password_hash` / `password_verify`)
* How prepared statements prevent SQL injection
* Session lifecycle and why session ID regeneration is important
* How CSRF attacks work and how to prevent them
* Secure file upload techniques and common bypass attempts
* Cookie security flags (HttpOnly, Secure, SameSite) and their purpose
* How to structure a small backend project with security in mind

---

## Security lessons gained

* Never trust user input — always validate on the server
* Never store plain-text passwords or weak hashes
* Always escape output to prevent XSS
* Authentication tokens must be handled carefully (generate, store, and clear securely)
* File uploads are high-risk and require multiple validation layers
* Defense in depth is critical (validation + tokens + secure cookies + server config)
* Small logic mistakes (like token timing) can lead to real vulnerabilities

---

## Security fixes and vulnerabilities addressed

During development, I identified and fixed several common web security issues:

* **SQL Injection**

  * Fixed by using prepared statements and parameter binding.

* **Weak password storage**

  * Replaced insecure methods with `password_hash()` and `password_verify()`.

* **Session fixation**

  * Mitigated using `session_regenerate_id(true)` after login.

* **CSRF (Cross-Site Request Forgery)**

  * Implemented CSRF tokens and validated them on all POST requests.

* **XSS (Cross-Site Scripting)**

  * Escaped all user input using `htmlspecialchars()`.

* **Insecure cookie handling**

  * Applied `HttpOnly`, `Secure`, and `SameSite` flags.

* **Unsafe file uploads**

  * Added multiple layers of validation (MIME, size, image checks)
  * Blocked SVG uploads
  * Used `.htaccess` to prevent script execution

* **Improper logout handling**

  * Cleared sessions and cookies securely

* **Database connection hardening**

  * Used `utf8mb4` charset and avoided exposing internal errors

---

## How this project helps in penetration testing

* Provides a safe environment to practice testing:

  * CSRF attacks
  * SQL injection attempts
  * File upload bypass techniques
  * Session fixation testing
  * Cookie manipulation
* Helps understand how vulnerabilities happen and how to fix them
* Builds a strong mindset for analyzing authentication and session logic

---

## How to run (quick)

1. Install XAMPP and place the project inside `htdocs`
2. Create a MySQL database
3. Update `connections.php` with your database credentials
4. Start Apache and MySQL from XAMPP
5. Open the project in your browser:

   ```
   http://localhost/<project-folder>/index.php
   ```
6. Clear cookies before testing "remember me" functionality

---

## Limitations & next improvements

* Not production-ready yet
* Suggested improvements:

  * Add rate limiting / account lockout
  * Implement email verification and password reset
  * Store secrets using environment variables
  * Enforce HTTPS in deployment
  * Add logging and monitoring

---

## How to present this in interviews

* Explain how login works step-by-step
* Describe a real vulnerability you fixed 
* Show how you tested your own application (CSRF, file upload, sessions)
* Explain why each security measure exists (not just how)

---
