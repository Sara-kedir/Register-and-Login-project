<?php
if (session_status() === PHP_SESSION_NONE) session_start();
if (empty($_SESSION['csrf_token'])) $_SESSION['csrf_token'] = bin2hex(random_bytes(16));
$csrf = $_SESSION['csrf_token'];
?>
<!--html and php><!-->

<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Register</title>
    <link rel='stylesheet' href='css/main.css'>
</head>
<body>
<div class="main">
<h1>Register</h1>
<i>It's very easy</i>
<br><br>

<!--
  WHAT: The registration form sends data to register_post.php via POST.
  enctype="multipart/form-data" is required for file uploads (profile picture).
  WHY: file uploads require the multipart encoding so PHP can read the uploaded file.
-->
<form action="register_post.php" method="POST" enctype="multipart/form-data"> <!-- if the user submit the register form it will reroute it to register_post.php file where we will deal with the conditions if it is true we accept it and it will go to the database ><!-->
<input type="hidden" name="csrf_token" value="<?php echo htmlspecialchars($csrf, ENT_QUOTES, 'UTF-8'); ?>">
<?php if(isset($user_error)){
    echo $user_error;
} ?>

<!--
  username: we disable autocapitalize for mobile devices so usernames keep exact case.
  WHY: usernames are often case-sensitive or need exact form from the user.
-->
<input type="text" name ="username" id="username" autocapitalize="off" placeholder="username" required><br>

<?php if(isset($user_error)){
    echo $email_error;
} ?>

<input type="email" name ="email" id="email" placeholder="mobile number or email" required><br>
<?php if(isset($pass_error)){
    echo $pass_error;
} ?>
<input type="password" name ="password" id="password" placeholder="new password" required><br>
<input type="password" name ="password2" id="password2" placeholder="repeat password" required><br>

<h7>Gender</h7>
<?php if(isset($gender_error)){
    echo $gender_error;
} ?>
<select name='gender' title='gender choose male or female'>
<option disabled selected>Choose</option>
<option value="male">Male</option>
<option value="female">Female</option>
</select>

    <!--  native select -->
<br>
<h7>Birthday</h7>
<?php if(isset($birthday_error)){
    echo $birthday_error;
} ?>
<label for="month"></label>
<select name="birthday_month" id="month">
    <option disabled selected value="">Month</option>
    <option value="1">January</option>
    <option value="2">February</option>
    <option value="3">March</option>
    <option value="4">April</option>
    <option value="5">May</option>
    <option value="6">June</option>
    <option value="7">July</option>
    <option value="8">August</option>
    <option value="9">September</option>
    <option value="10">October</option>
    <option value="11">November</option>
    <option value="12">December</option>
</select>
    <label for="day"> </label>
    <select name="birthday_day" id="day">
        <option disabled selected value="">Day</option> <!--Line 35 (<option value="">Day</option>) is a placeholder option. It shows the text "Day" in the dropdown and has an empty value (""). If the user leaves it selected the form will submit an empty string for that field. If you want it only as a non-selectable prompt, make it disabled and selected:<option value="" disabled selected>Day</option><-->
        <?php for ($d = 1; $d <= 31; $d++): ?>
            <option value="<?php echo $d; ?>"><?php echo $d; ?></option> <!--The line at 37 (<option value="<//?php echo $d; ?>"><//?php echo $d; ?></option>) is not written “twice” in error — it sets two different things on the same <option>:1-the value attribute (what is submitted with the form): value="<//?php echo $d; ?>"-2the visible label that the user sees between the tags: <//?php echo $d; ?> So the first echo is the submitted value, the second echo is the text shown in the menu. They are usually the same for simple numeric lists (days), but they can be different if needed.<-->
        <?php endfor; ?>
    </select>

<label for="year"> </label>
    <select name="birthday_year" id="year">
        <option disabled selected value="">Year</option>
        <?php
            $start = 1900;
            $end = (int)date('Y');
            for ($y = $end; $y >= $start; $y--):
        ?>
            <option value="<?php echo $y; ?>"><?php echo $y; ?></option>
        <?php endfor; ?>
    </select>
<br>
<input type="submit" name ="submit" id="submit" value="Register"><br> 

</form>    
<h3>Or</h3><br>

<a id='login' href="index.php">log in<a>
</div>

</body>
</html>