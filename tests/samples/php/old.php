<?php
$id = $_GET['id'];
$r = mysqli_query($c, "SELECT * FROM users WHERE id = $id");
echo $_GET['name'];
echo htmlspecialchars($_GET['name']);
