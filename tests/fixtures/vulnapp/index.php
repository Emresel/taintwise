<?php
// Intentionally vulnerable sample for taintwise tests. Do not deploy.
$id = $_GET['id'];
$query = "SELECT * FROM users WHERE id = " . $id;
$sql = "SELECT * FROM users WHERE name = '$_GET[name]'";
include($_GET['page']);
echo $_GET['q'];
system("ping " . $_GET['host']);
$data = unserialize($_COOKIE['prefs']);
