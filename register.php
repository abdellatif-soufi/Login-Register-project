<?php
session_start();
include "db.php";

$username = $email = $password = $confirm = "";
$errors = [];

if ($_SERVER["REQUEST_METHOD"] == "POST") {
    $username = trim($_POST['username']);
    $email = trim($_POST['email']);
    $password = $_POST['password'];
    $confirm = $_POST['confirm'];

    // Validation
    if (empty($username)) $errors[] = "Username required";
    if (empty($email) || !filter_var($email, FILTER_VALIDATE_EMAIL)) $errors[] = "Valid email required";
    if (empty($password)) $errors[] = "Password required";
    if ($password !== $confirm) $errors[] = "Passwords do not match";

    // Check duplicates
    $stmt = $conn->prepare("SELECT id FROM users WHERE username=? OR email=?");
    $stmt->bind_param("ss", $username, $email);
    $stmt->execute();
    $stmt->store_result();
    if ($stmt->num_rows > 0) $errors[] = "Username or Email already exists";
    $stmt->close();

    // Insert if no errors
    if (empty($errors)) {
        $hash = password_hash($password, PASSWORD_DEFAULT);
        $stmt = $conn->prepare("INSERT INTO users (username, email, password) VALUES (?, ?, ?)");
        $stmt->bind_param("sss", $username, $email, $hash);
        if ($stmt->execute()) {
            $_SESSION['success'] = "Registration successful! Login now.";
            header("Location: login.php");
            exit();
        } else {
            $errors[] = "Database error!";
        }
        $stmt->close();
    }
}
?>

<!DOCTYPE html>
<html lang="en">

<head>
    <meta charset="UTF-8">
    <title>Register</title>
    <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.2/dist/css/bootstrap.min.css" rel="stylesheet">
    <link rel="stylesheet" href="style.css">
</head>

<body class="bg-light">

    <div class="container mt-5">
        <div class="row justify-content-center">
            <div class="col-md-6 bg-white p-4 rounded shadow">
                <h3 class="text-center mb-4">Register</h3>

                <?php if (!empty($errors)): ?>
                    <div class="alert alert-danger">
                        <?php foreach ($errors as $e) echo "<p>$e</p>"; ?>
                    </div>
                <?php endif; ?>

                <form method="POST" onsubmit="return validateForm();">
                    <div class="mb-3">
                        <label>Username</label>
                        <input type="text" name="username" id="username" class="form-control" value="<?= htmlspecialchars($username) ?>">
                    </div>
                    <div class="mb-3">
                        <label>Email</label>
                        <input type="email" name="email" id="email" class="form-control" value="<?= htmlspecialchars($email) ?>">
                    </div>
                    <div class="mb-3">
                        <label>Password</label>
                        <input type="password" name="password" id="password" class="form-control">
                    </div>
                    <div class="mb-3">
                        <label>Confirm Password</label>
                        <input type="password" name="confirm" id="confirm" class="form-control">
                    </div>
                    <button type="submit" class="btn btn-primary w-100">Register</button>
                    <p class="mt-2 text-center">Already have account? <a href="login.php">Login</a></p>
                </form>
            </div>
        </div>
    </div>

    <script>
        function validateForm() {
            const username = document.getElementById('username').value.trim();
            const email = document.getElementById('email').value.trim();
            const password = document.getElementById('password').value;
            const confirm = document.getElementById('confirm').value;
            if (!username) {
                alert('Username required');
                return false;
            }
            if (!email || !email.includes('@')) {
                alert('Valid email required');
                return false;
            }
            if (!password) {
                alert('Password required');
                return false;
            }
            if (password !== confirm) {
                alert('Passwords do not match');
                return false;
            }
            return true;
        }
    </script>

</body>

</html>