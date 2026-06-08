<?php
define('DB_HOST',    'localhost');
define('DB_NAME',    'u734214128_banqueoapp');
define('DB_USER',    'u734214128_banqueoapp');
define('DB_PASS',    'MHbase11$$123');
define('DB_CHARSET', 'utf8mb4');

// API key de Anthropic — configúrala como variable de entorno en el servidor,
// nunca la pongas en el frontend. Ejemplo: ANTHROPIC_API_KEY=sk-ant-...
define('ANTHROPIC_API_KEY', getenv('ANTHROPIC_API_KEY') ?: '');

// CORS restringido a tu dominio. En desarrollo local puedes agregar 'http://localhost'
$allowed_origins = ['https://cuydoctor.com', 'https://www.cuydoctor.com'];
$origin = $_SERVER['HTTP_ORIGIN'] ?? '';
if (in_array($origin, $allowed_origins, true)) {
    header('Access-Control-Allow-Origin: ' . $origin);
} elseif (empty($origin)) {
    header('Access-Control-Allow-Origin: *');
}
header('Content-Type: application/json');
header('Access-Control-Allow-Methods: GET, POST, OPTIONS');
header('Access-Control-Allow-Headers: Content-Type');
header('X-Content-Type-Options: nosniff');
header('X-Frame-Options: DENY');

if ($_SERVER['REQUEST_METHOD'] === 'OPTIONS') { http_response_code(200); exit(); }

function getDB() {
    static $pdo = null;
    if ($pdo === null) {
        try {
            $dsn = "mysql:host=" . DB_HOST . ";dbname=" . DB_NAME . ";charset=" . DB_CHARSET;
            $pdo = new PDO($dsn, DB_USER, DB_PASS, [
                PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
                PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
                PDO::MYSQL_ATTR_INIT_COMMAND => "SET NAMES utf8mb4"
            ]);
        } catch (PDOException $e) {
            http_response_code(500);
            die(json_encode(['error' => 'DB connection failed: ' . $e->getMessage()]));
        }
    }
    return $pdo;
}

function respond($data, $code = 200) {
    http_response_code($code);
    echo json_encode($data, JSON_UNESCAPED_UNICODE);
    exit();
}

function getInput() {
    $raw = file_get_contents('php://input');
    return json_decode($raw, true) ?: [];
}
