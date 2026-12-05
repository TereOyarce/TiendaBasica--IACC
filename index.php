<?php
declare(strict_types=1);

require_once __DIR__ . '/payment_gateway.php';

$cookieLifetime = 12 * 60 * 60;
$sessionLifetime = 24 * 60 * 60;
$idleTimeout = 12 * 60 * 60;
$isHttps = isset($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off';

ini_set('session.use_strict_mode', '1');
ini_set('session.use_only_cookies', '1');
ini_set('session.gc_maxlifetime', (string) $sessionLifetime);
session_set_cookie_params([
    'lifetime' => $cookieLifetime,
    'path' => '/',
    'secure' => $isHttps,
    'httponly' => true,
    'samesite' => 'Lax',
]);

if (!session_start()) {
    throw new RuntimeException('No fue posible iniciar la sesión.');
}

header('Cache-Control: no-store, private');
header('X-Content-Type-Options: nosniff');

$scenarios = [
    1 => [
        'name' => 'NexoTech',
        'title' => 'Tecnología reacondicionada',
        'problem' => 'Un cliente busca una laptop por presupuesto y capacidad. Un atacante intenta reutilizar una cookie robada para consultar datos personales y efectuar compras.',
        'security' => [
            'Usar HTTPS en todo el sitio y cookies de sesión Secure, HttpOnly y SameSite=Lax; así se reduce la exposición de la cookie en tránsito y desde scripts.',
            'Activar el modo estricto de sesiones y regenerar el identificador con session_regenerate_id(true) al iniciar sesión o elevar privilegios, para mitigar fijación de sesión.',
            'No guardar números de tarjeta ni CVV en la sesión. Delegar el pago a una pasarela certificada y conservar solo el identificador/token de pago no sensible.',
            'Exigir token CSRF en cambios del carrito y validar los productos en el servidor; escapar el contenido al mostrarlo para evitar manipulación y XSS.',
        ],
        'continuity' => [
            'Configurar una cookie persistente de 12 horas y gc_maxlifetime de 24 horas, coordinando estos valores con el servidor para evitar que la recolección borre sesiones antes que la cookie.',
            'Aplicar expiración deslizante: registrar $_SESSION[ last_activity ] y actualizarla en cada solicitud válida; el prototipo renueva también la cookie.',
            'Enviar una señal de actividad cada cinco minutos solo mientras la pestaña esté visible. Al superar 12 horas sin actividad, informar que la sesión expiró y crear una sesión nueva.',
        ],
        'products' => [
            'lap-14' => ['name' => 'Laptop reacondicionada 14"', 'category' => 'Laptops', 'price' => 289900, 'description' => '16 GB RAM · SSD 512 GB · garantía de 12 meses'],
            'lap-15' => ['name' => 'Laptop reacondicionada 15"', 'category' => 'Laptops', 'price' => 349900, 'description' => '16 GB RAM · SSD 1 TB · pantalla Full HD'],
            'aud-01' => ['name' => 'Audífonos inalámbricos', 'category' => 'Accesorios', 'price' => 39900, 'description' => 'Cancelación de ruido · estuche de carga'],
            'tec-02' => ['name' => 'Monitor 27 pulgadas', 'category' => 'Monitores', 'price' => 179900, 'description' => 'Resolución QHD · soporte ajustable'],
        ],
        'promotion' => ['code' => 'TEC10', 'discount' => 10, 'message' => '10% de descuento en tu compra con el código TEC10.'],
    ],
    2 => [
        'name' => 'Canasta Viva',
        'title' => 'Despensa local y productos frescos',
        'problem' => 'Una familia filtra alimentos por categoría, dieta y precio para completar una compra semanal. En una promoción, un tercero intenta alterar cantidades o precios del carrito.',
        'security' => [
            'Mantener el carrito en la sesión del servidor como identificadores y cantidades; recuperar siempre el precio desde el catálogo del servidor, nunca desde campos enviados por el navegador.',
            'Proteger las operaciones POST con un token aleatorio validado mediante hash_equals y las cookies con HttpOnly, SameSite y Secure bajo HTTPS.',
            'Regenerar el ID después de autenticar la cuenta, invalidar la sesión al cerrar sesión y no guardar datos de pago ni información sensible de dieta en la sesión.',
            'Validar límites de cantidad y existencia antes de confirmar la compra; escapar nombres y filtros al renderizar para prevenir inyección de contenido.',
        ],
        'continuity' => [
            'Evitar cookies de sesión de corta duración: usar 12 horas y establecer gc_maxlifetime en 24 horas o más en PHP-FPM/servidor.',
            'Actualizar last_activity en cada búsqueda, filtro y acción del carrito para renovar la vigencia mientras el cliente navega activamente.',
            'Usar un heartbeat cada cinco minutos únicamente en una pestaña visible. Si la sesión realmente caduca, avisar y ofrecer recuperar el carrito desde una cuenta/base de datos, no extenderla indefinidamente.',
        ],
        'products' => [
            'fru-01' => ['name' => 'Caja de frutas de estación', 'category' => 'Frutas', 'price' => 12900, 'description' => 'Selección local · caja de 3 kg'],
            'veg-02' => ['name' => 'Canasta de verduras', 'category' => 'Verduras', 'price' => 9900, 'description' => 'Productos de temporada · caja de 2 kg'],
            'pan-03' => ['name' => 'Pan integral artesanal', 'category' => 'Panadería', 'price' => 3900, 'description' => 'Masa madre · horneado del día'],
            'leg-04' => ['name' => 'Legumbres surtidas', 'category' => 'Despensa', 'price' => 5900, 'description' => 'Lentejas y garbanzos · 1 kg'],
        ],
        'promotion' => ['code' => 'FRESCO10', 'discount' => 10, 'message' => '10% de descuento en tu compra con el código FRESCO10.'],
    ],
    3 => [
        'name' => 'Ruta Abierta',
        'title' => 'Experiencias y talleres reservables',
        'problem' => 'Una persona compara talleres por fecha, zona y nivel antes de reservar. Un atacante intenta aprovechar una sesión abierta para canjear varias veces un descuento o consultar reservas ajenas.',
        'security' => [
            'Asociar la sesión a una identidad autenticada y verificar autorización en el servidor para cada reserva; conocer un identificador de sesión no debe habilitar acceso a reservas ajenas.',
            'Regenerar el ID al iniciar sesión, usar HTTPS y cookies Secure/HttpOnly/SameSite, y destruir la sesión al cerrar sesión o ante una revocación.',
            'Validar los códigos promocionales y su uso único en una transacción de base de datos. No confiar en descuentos ni precios almacenados en el navegador o enviados por el cliente.',
            'Usar tokens CSRF en reservas/cancelaciones y no almacenar credenciales, datos de tarjeta ni detalles privados innecesarios en $_SESSION.',
        ],
        'continuity' => [
            'Definir una cookie de 12 horas y gc_maxlifetime de 24 horas, revisando también el límite configurado por el hosting, para que PHP no elimine la sesión antes de tiempo.',
            'Usar expiración deslizante basada en last_activity para renovar la sesión ante interacciones legítimas, sin omitir un límite de inactividad.',
            'Mantener actividad con heartbeat solo mientras la página de búsqueda esté visible. Informar el vencimiento; para conservar reservas/carritos entre dispositivos, persistirlos en la cuenta y no prolongar la sesión de autenticación sin límite.',
        ],
        'products' => [
            'tal-01' => ['name' => 'Taller de fotografía urbana', 'category' => 'Fotografía', 'price' => 24900, 'description' => 'Nivel inicial · sábado · zona centro'],
            'tal-02' => ['name' => 'Ruta guiada en bicicleta', 'category' => 'Aire libre', 'price' => 18900, 'description' => 'Nivel intermedio · domingo · incluye casco'],
            'tal-03' => ['name' => 'Cocina de temporada', 'category' => 'Gastronomía', 'price' => 32900, 'description' => 'Taller práctico · grupos pequeños'],
            'tal-04' => ['name' => 'Introducción a la cerámica', 'category' => 'Artes', 'price' => 27900, 'description' => 'Todos los niveles · materiales incluidos'],
        ],
        'promotion' => ['code' => 'RUTA15', 'discount' => 15, 'message' => '15% de descuento en tu compra con el código RUTA15.'],
    ],
];

$requestedVersion = $_GET['v'] ?? $_POST['v'] ?? '1';
if (!is_string($requestedVersion) && !is_int($requestedVersion)) {
    $requestedVersion = 'invalid';
}
$version = filter_var($requestedVersion, FILTER_VALIDATE_INT, [
    'options' => ['min_range' => 1, 'max_range' => 3],
]);
if ($version === false) {
    $version = 1;
}
$scenario = $scenarios[$version];

$expired = isset($_SESSION['last_activity'])
    && time() - (int) $_SESSION['last_activity'] > $idleTimeout;
if ($expired) {
    $_SESSION = [];
    if (!session_regenerate_id(true)) {
        throw new RuntimeException('No fue posible renovar el identificador de sesión.');
    }
    $_SESSION['flash'] = 'La sesión anterior venció por inactividad; se inició una nueva.';
}

$_SESSION['csrf'] ??= bin2hex(random_bytes(32));
$_SESSION['carts'] ??= [];
$_SESSION['searches'] ??= [];
$_SESSION['promotions'] ??= [];
$_SESSION['carts'][$version] ??= [];
$_SESSION['orders'] ??= [];
$_SESSION['orders'][$version] ??= [];

setcookie(session_name(), session_id(), [
    'expires' => time() + $cookieLifetime,
    'path' => '/',
    'secure' => $isHttps,
    'httponly' => true,
    'samesite' => 'Lax',
]);

function e(string $value): string
{
    return htmlspecialchars($value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

$csrf = (string) $_SESSION['csrf'];
$cartKey = (string) $version;
$cart = &$_SESSION['carts'][$cartKey];
$orders = &$_SESSION['orders'][$version];
$error = '';
$redirectOrder = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (isset($_GET['payment_webhook'])) {
        header('Content-Type: application/json; charset=utf-8');
        $secret = FakePaymentGateway::configuredSecret();
        if ($secret === null) {
            http_response_code(503);
            echo json_encode(['error' => 'La pasarela no está configurada.']);
            exit;
        }

        $body = file_get_contents('php://input');
        $signature = is_string($_SERVER['HTTP_X_PAYMENT_SIGNATURE'] ?? null)
            ? $_SERVER['HTTP_X_PAYMENT_SIGNATURE']
            : '';

        try {
            $updatedOrder = FakePaymentGateway::processNotification($body, $signature, $secret, $orders);
        } catch (InvalidArgumentException) {
            http_response_code(401);
            echo json_encode(['error' => 'Notificación o firma no válida.']);
            exit;
        } catch (OutOfBoundsException) {
            http_response_code(404);
            echo json_encode(['error' => 'Pedido no encontrado.']);
            exit;
        } catch (DomainException) {
            http_response_code(409);
            echo json_encode(['error' => 'La notificación no coincide con el pedido.']);
            exit;
        }

        if ($updatedOrder['status'] === 'approved') {
            $cart = [];
            unset($_SESSION['promotions'][$version]);
        }
        $_SESSION['last_activity'] = time();
        session_write_close();
        echo json_encode([
            'order_reference' => $updatedOrder['reference'],
            'status' => $updatedOrder['status'],
        ]);
        exit;
    }

    $action = is_string($_POST['action'] ?? null) ? $_POST['action'] : '';
    $postedToken = is_string($_POST['csrf'] ?? null) ? $_POST['csrf'] : '';

    if (!hash_equals($csrf, $postedToken)) {
        http_response_code(400);
        $error = 'Solicitud rechazada: el token de seguridad no es válido. Recarga la página e inténtalo otra vez.';
    } elseif ($action === 'heartbeat') {
        $_SESSION['last_activity'] = time();
        session_write_close();
        http_response_code(204);
        exit;
    } else {
        $productId = is_string($_POST['product_id'] ?? null) ? $_POST['product_id'] : '';
        $quantity = filter_var($_POST['quantity'] ?? null, FILTER_VALIDATE_INT, [
            'options' => ['min_range' => 1, 'max_range' => 99],
        ]);

        if ($action === 'add' && isset($scenario['products'][$productId]) && $quantity !== false) {
            $cart[$productId] = min(99, (int) ($cart[$productId] ?? 0) + $quantity);
            $_SESSION['flash'] = 'Producto agregado al carrito.';
        } elseif ($action === 'update' && isset($scenario['products'][$productId]) && $quantity !== false) {
            $cart[$productId] = $quantity;
            $_SESSION['flash'] = 'Cantidad actualizada.';
        } elseif ($action === 'remove' && isset($cart[$productId])) {
            unset($cart[$productId]);
            $_SESSION['flash'] = 'Producto quitado del carrito.';
        } elseif ($action === 'clear') {
            $cart = [];
            unset($_SESSION['promotions'][$version]);
            $_SESSION['flash'] = 'Carrito vaciado.';
        } elseif ($action === 'apply_promotion') {
            $promotionCode = $_POST['promotion_code'] ?? '';
            if (is_string($promotionCode) && strtoupper(trim($promotionCode)) === $scenario['promotion']['code']) {
                $_SESSION['promotions'][$version] = $scenario['promotion']['code'];
                $_SESSION['flash'] = 'Descuento aplicado al carrito.';
            } else {
                http_response_code(400);
                $error = 'El código promocional no es válido para esta tienda.';
            }
        } elseif ($action === 'checkout') {
            if ($cart === []) {
                http_response_code(400);
                $error = 'Agrega al menos un producto antes de continuar.';
            } elseif (FakePaymentGateway::configuredSecret() === null) {
                http_response_code(503);
                $error = 'La pasarela ficticia no está configurada. Define PAYMENT_GATEWAY_SECRET (32 caracteres o más) en el entorno del servidor.';
            } else {
                $checkoutSubtotal = 0;
                foreach ($cart as $checkoutProductId => $checkoutQuantity) {
                    if (isset($scenario['products'][$checkoutProductId])) {
                        $checkoutSubtotal += $scenario['products'][$checkoutProductId]['price'] * $checkoutQuantity;
                    }
                }
                $hasPromotion = ($_SESSION['promotions'][$version] ?? '') === $scenario['promotion']['code'];
                $checkoutDiscount = $hasPromotion
                    ? (int) floor($checkoutSubtotal * $scenario['promotion']['discount'] / 100)
                    : 0;
                $checkoutTotal = $checkoutSubtotal - $checkoutDiscount;
                $orderReference = strtoupper(bin2hex(random_bytes(16)));
                $payment = FakePaymentGateway::createPayment($orderReference, $checkoutTotal);
                $orderItems = [];
                foreach ($cart as $checkoutProductId => $checkoutQuantity) {
                    if (isset($scenario['products'][$checkoutProductId])) {
                        $orderItems[] = [
                            'name' => $scenario['products'][$checkoutProductId]['name'],
                            'quantity' => $checkoutQuantity,
                            'unit_price' => $scenario['products'][$checkoutProductId]['price'],
                        ];
                    }
                }
                $orders[$orderReference] = [
                    'reference' => $orderReference,
                    'payment_id' => $payment['payment_id'],
                    'total' => $checkoutTotal,
                    'status' => 'pending',
                    'items' => $orderItems,
                    'created_at' => time(),
                    'updated_at' => time(),
                ];
                $redirectOrder = $orderReference;
                $_SESSION['flash'] = 'Pedido creado. Completa el pago en la pasarela ficticia.';
            }
        } elseif ($action === 'simulate_payment') {
            $orderReference = is_string($_POST['order_reference'] ?? null)
                ? $_POST['order_reference']
                : '';
            $outcome = is_string($_POST['payment_outcome'] ?? null)
                ? $_POST['payment_outcome']
                : '';

            if (!isset($orders[$orderReference]) || !in_array($outcome, ['approved', 'rejected', 'pending'], true)) {
                http_response_code(400);
                $error = 'Pedido o resultado de pago no válido.';
            } elseif (FakePaymentGateway::configuredSecret() === null) {
                http_response_code(503);
                $error = 'La pasarela ficticia no está configurada. Define PAYMENT_GATEWAY_SECRET en el entorno del servidor.';
            } elseif ($orders[$orderReference]['status'] !== 'pending') {
                http_response_code(409);
                $error = 'Este pago ya fue finalizado; crea un nuevo pedido para volver a intentar.';
            } else {
                $secret = FakePaymentGateway::configuredSecret();
                $payment = [
                    'payment_id' => $orders[$orderReference]['payment_id'],
                    'order_reference' => $orderReference,
                    'amount' => $orders[$orderReference]['total'],
                ];
                $notification = FakePaymentGateway::createNotification(
                    $payment,
                    $outcome,
                    $secret
                );
                $updatedOrder = FakePaymentGateway::processNotification(
                    $notification['body'],
                    $notification['signature'],
                    $secret,
                    $orders
                );

                if ($updatedOrder['status'] === 'approved') {
                    $cart = [];
                    unset($_SESSION['promotions'][$version]);
                    $_SESSION['flash'] = 'Pago aprobado. El pedido ' . $orderReference . ' fue confirmado.';
                } elseif ($updatedOrder['status'] === 'rejected') {
                    $_SESSION['flash'] = 'Pago rechazado. El carrito se conservó para que puedas intentarlo de nuevo.';
                } else {
                    $_SESSION['flash'] = 'Pago pendiente. El pedido se actualizará al recibir una notificación.';
                }
                $redirectOrder = $orderReference;
            }
        } else {
            http_response_code(400);
            $error = 'Acción o datos inválidos. Revisa el producto y la cantidad (de 1 a 99).';
        }

        if ($error === '') {
            $_SESSION['last_activity'] = time();
            session_write_close();
            $orderQuery = $redirectOrder !== '' ? '&order=' . rawurlencode($redirectOrder) : '';
            header('Location: ?v=' . $version . $orderQuery . '#carrito', true, 303);
            exit;
        }
    }
}

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    $_SESSION['last_activity'] = time();
}

$previousSearch = $_SESSION['searches'][$version] ?? [];
$query = isset($_GET['q']) && is_string($_GET['q'])
    ? trim($_GET['q'])
    : (string) ($previousSearch['q'] ?? '');
$category = isset($_GET['category']) && is_string($_GET['category'])
    ? trim($_GET['category'])
    : (string) ($previousSearch['category'] ?? '');
$_SESSION['searches'][$version] = ['q' => $query, 'category' => $category];
$categories = array_values(array_unique(array_column($scenario['products'], 'category')));
$filteredProducts = array_filter(
    $scenario['products'],
    static function (array $product) use ($query, $category): bool {
        $matchesQuery = $query === ''
            || stripos($product['name'] . ' ' . $product['description'] . ' ' . $product['category'], $query) !== false;
        return $matchesQuery && ($category === '' || $product['category'] === $category);
    }
);

$flash = (string) ($_SESSION['flash'] ?? '');
unset($_SESSION['flash']);
$cartCount = array_sum($cart);
$cartTotal = 0;
foreach ($cart as $productId => $quantity) {
    if (isset($scenario['products'][$productId])) {
        $cartTotal += $scenario['products'][$productId]['price'] * $quantity;
    }
}
$promotionApplied = ($_SESSION['promotions'][$version] ?? '') === $scenario['promotion']['code'];
$discountTotal = $promotionApplied
    ? (int) floor($cartTotal * $scenario['promotion']['discount'] / 100)
    : 0;
$selectedOrderReference = isset($_GET['order']) && is_string($_GET['order']) ? $_GET['order'] : '';
$selectedOrder = $orders[$selectedOrderReference] ?? null;
?>
<!doctype html>
<html lang="es">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title><?= e($scenario['name']) ?> · <?= e($scenario['title']) ?></title>
    <style>
        :root { color-scheme: light; font-family: system-ui, sans-serif; color: #172033; background: #f3f5f8; }
        body { max-width: 1050px; margin: 0 auto; padding: 1.25rem; }
        header, section, article { background: white; border-radius: .75rem; padding: 1rem 1.25rem; margin: 1rem 0; }
        nav, form.filters, .row { display: flex; flex-wrap: wrap; gap: .75rem; align-items: center; }
        nav a, button { background: #174ea6; color: white; padding: .55rem .8rem; border: 0; border-radius: .4rem; text-decoration: none; cursor: pointer; }
        input, select { padding: .5rem; border: 1px solid #aeb8c7; border-radius: .35rem; }
        .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: .75rem; }
        .muted { color: #536176; } .notice { padding: .75rem; background: #e8f4ff; border-radius: .4rem; }
        .promotion { padding: .9rem 1rem; background: #fff3cd; border: 1px solid #f1d27a; border-radius: .5rem; }
        .error { padding: .75rem; background: #fff0ef; color: #8b1e17; border-radius: .4rem; }
        .payment-status { padding: .75rem; border-radius: .4rem; background: #edf2f7; }
        li { margin: .45rem 0; } table { width: 100%; border-collapse: collapse; } th, td { padding: .55rem; border-bottom: 1px solid #dce1e8; text-align: left; }
        @media (max-width: 600px) { body { padding: .6rem; } }
    </style>
</head>
<body>
<header>
    <h1><?= e($scenario['name']) ?> — <?= e($scenario['title']) ?></h1>
    <nav aria-label="Catálogos">
        <?php foreach ($scenarios as $number => $item): ?>
            <a href="?v=<?= $number ?>"><?= e($item['name']) ?></a>
        <?php endforeach; ?>
    </nav>
    <p class="muted">Carrito: <?= $cartCount ?> unidad(es)</p>
</header>

<main>
    <?php if ($flash !== ''): ?><p class="notice" role="status"><?= e($flash) ?></p><?php endif; ?>
    <?php if ($error !== ''): ?><p class="error" role="alert"><?= e($error) ?></p><?php endif; ?>

    <?php if (is_array($selectedOrder)): ?>
        <section aria-labelledby="payment-title">
            <h2 id="payment-title">Pasarela ficticia · pedido <?= e($selectedOrder['reference']) ?></h2>
            <p>Total: <strong>$<?= number_format($selectedOrder['total'], 0, ',', '.') ?></strong></p>
            <?php if ($selectedOrder['status'] === 'approved'): ?>
                <p class="payment-status" role="status">Pago exitoso: compra confirmada.</p>
            <?php elseif ($selectedOrder['status'] === 'rejected'): ?>
                <p class="error" role="status">Pago rechazado. El carrito sigue disponible para iniciar otro pago.</p>
            <?php else: ?>
                <p class="payment-status" role="status">Pago pendiente de confirmación.</p>
                <form method="post">
                    <input type="hidden" name="v" value="<?= $version ?>">
                    <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
                    <input type="hidden" name="action" value="simulate_payment">
                    <input type="hidden" name="order_reference" value="<?= e($selectedOrder['reference']) ?>">
                    <label>Resultado de prueba
                        <select name="payment_outcome">
                            <option value="approved">Aprobar pago</option>
                            <option value="rejected">Rechazar pago</option>
                            <option value="pending">Mantener pendiente</option>
                        </select>
                    </label>
                    <button type="submit">Enviar notificación de prueba</button>
                </form>
            <?php endif; ?>
        </section>
    <?php endif; ?>

    <aside class="promotion" role="status" aria-live="polite">
        <strong>Promoción activa:</strong> <?= e($scenario['promotion']['message']) ?>
    </aside>

    <section>
        <h2>Buscar productos o servicios</h2>
        <form class="filters" method="get">
            <input type="hidden" name="v" value="<?= $version ?>">
            <label>Palabras clave
                <input type="search" name="q" value="<?= e($query) ?>" placeholder="Nombre o descripción">
            </label>
            <label>Categoría
                <select name="category">
                    <option value="">Todas</option>
                    <?php foreach ($categories as $option): ?>
                        <option value="<?= e($option) ?>" <?= $category === $option ? 'selected' : '' ?>><?= e($option) ?></option>
                    <?php endforeach; ?>
                </select>
            </label>
            <button type="submit">Filtrar</button>
        </form>
        <div class="grid">
            <?php foreach ($filteredProducts as $productId => $product): ?>
                <article>
                    <h3><?= e($product['name']) ?></h3>
                    <p><?= e($product['description']) ?></p>
                    <p class="muted"><?= e($product['category']) ?> · $<?= number_format($product['price'], 0, ',', '.') ?></p>
                    <form method="post">
                        <input type="hidden" name="v" value="<?= $version ?>">
                        <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
                        <input type="hidden" name="action" value="add">
                        <input type="hidden" name="product_id" value="<?= e((string) $productId) ?>">
                        <label>Cantidad <input type="number" name="quantity" value="1" min="1" max="99" required></label>
                        <button type="submit">Agregar</button>
                    </form>
                </article>
            <?php endforeach; ?>
            <?php if ($filteredProducts === []): ?><p>No hay resultados para esos filtros.</p><?php endif; ?>
        </div>
    </section>

    <section id="carrito">
        <h2>Carrito de compra</h2>
        <?php if ($cart === []): ?>
            <p>Tu carrito está vacío.</p>
        <?php else: ?>
            <table>
                <thead><tr><th>Producto/servicio</th><th>Precio</th><th>Cantidad</th><th>Subtotal</th><th>Acciones</th></tr></thead>
                <tbody>
                    <?php foreach ($cart as $productId => $quantity): ?>
                        <?php if (!isset($scenario['products'][$productId])) { continue; } ?>
                        <?php $product = $scenario['products'][$productId]; ?>
                        <tr>
                            <td><?= e($product['name']) ?></td>
                            <td>$<?= number_format($product['price'], 0, ',', '.') ?></td>
                            <td>
                                <form class="row" method="post">
                                    <input type="hidden" name="v" value="<?= $version ?>">
                                    <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
                                    <input type="hidden" name="action" value="update">
                                    <input type="hidden" name="product_id" value="<?= e((string) $productId) ?>">
                                    <input type="number" name="quantity" value="<?= (int) $quantity ?>" min="1" max="99" aria-label="Cantidad de <?= e($product['name']) ?>">
                                    <button type="submit">Actualizar</button>
                                </form>
                            </td>
                            <td>$<?= number_format($product['price'] * $quantity, 0, ',', '.') ?></td>
                            <td>
                                <form method="post">
                                    <input type="hidden" name="v" value="<?= $version ?>">
                                    <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
                                    <input type="hidden" name="action" value="remove">
                                    <input type="hidden" name="product_id" value="<?= e((string) $productId) ?>">
                                    <button type="submit">Quitar</button>
                                </form>
                            </td>
                        </tr>
                    <?php endforeach; ?>
                </tbody>
                <tfoot><tr><th colspan="3">Total (calculado en el servidor)</th><th colspan="2">$<?= number_format($cartTotal, 0, ',', '.') ?></th></tr></tfoot>
            </table>
            <form method="post">
                <input type="hidden" name="v" value="<?= $version ?>">
                <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
                <input type="hidden" name="action" value="clear">
                <button type="submit">Vaciar carrito</button>
            </form>
            <form class="row" method="post">
                <input type="hidden" name="v" value="<?= $version ?>">
                <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
                <input type="hidden" name="action" value="apply_promotion">
                <label for="promotion-code">Código de descuento</label>
                <input id="promotion-code" name="promotion_code" autocomplete="off" placeholder="<?= e($scenario['promotion']['code']) ?>" required>
                <button type="submit">Aplicar</button>
            </form>
            <?php if ($promotionApplied): ?>
                <p class="notice">Descuento aplicado: −$<?= number_format($discountTotal, 0, ',', '.') ?></p>
            <?php endif; ?>
            <p><strong>Total a pagar: $<?= number_format($cartTotal - $discountTotal, 0, ',', '.') ?></strong></p>
            <form method="post">
                <input type="hidden" name="v" value="<?= $version ?>">
                <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
                <input type="hidden" name="action" value="checkout">
                <button type="submit">Continuar a la pasarela ficticia</button>
            </form>
        <?php endif; ?>
        <p class="muted">Entorno de prueba: la pasarela es simulada, no solicita datos de tarjeta y no realiza cobros reales.</p>
    </section>
</main>
<script>
(() => {
    const csrf = <?= json_encode($csrf, JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT) ?>;
    const version = <?= $version ?>;
    const ping = () => {
        if (document.visibilityState !== 'visible') return;
        fetch(`?v=${version}`, {
            method: 'POST',
            credentials: 'same-origin',
            headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
            body: new URLSearchParams({ action: 'heartbeat', csrf, v: String(version) })
        }).then(response => {
            if (!response.ok && response.status !== 204) {
                console.error('No se pudo renovar la actividad de la sesión.');
            }
        }).catch(error => console.error('Error al renovar la sesión:', error));
    };
    window.setInterval(ping, 5 * 60 * 1000);
})();
</script>
</body>
</html>
