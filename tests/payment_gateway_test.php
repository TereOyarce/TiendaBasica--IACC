<?php
declare(strict_types=1);

require_once __DIR__ . '/../payment_gateway.php';

function expect(bool $condition, string $message): void
{
    if (!$condition) {
        throw new RuntimeException($message);
    }
}

$secret = 'test-secret-with-at-least-32-characters';
$payment = FakePaymentGateway::createPayment('ORDER-123', 24900);
$orders = [
    'ORDER-123' => [
        'payment_id' => $payment['payment_id'],
        'total' => $payment['amount'],
        'status' => 'pending',
    ],
];

$approved = FakePaymentGateway::createNotification($payment, 'approved', $secret);
$updated = FakePaymentGateway::processNotification(
    $approved['body'],
    $approved['signature'],
    $secret,
    $orders
);
expect($updated['status'] === 'approved', 'El pago exitoso debe aprobar el pedido.');

$rejectedPayment = FakePaymentGateway::createPayment('ORDER-456', 9900);
$orders['ORDER-456'] = [
    'payment_id' => $rejectedPayment['payment_id'],
    'total' => $rejectedPayment['amount'],
    'status' => 'pending',
];
$rejected = FakePaymentGateway::createNotification($rejectedPayment, 'rejected', $secret);
$updated = FakePaymentGateway::processNotification(
    $rejected['body'],
    $rejected['signature'],
    $secret,
    $orders
);
expect($updated['status'] === 'rejected', 'El pago rechazado debe marcar el pedido como rechazado.');

$signatureRejected = false;
try {
    FakePaymentGateway::processNotification(
        $approved['body'],
        'sha256=' . str_repeat('0', 64),
        $secret,
        $orders
    );
} catch (InvalidArgumentException) {
    $signatureRejected = true;
}
expect($signatureRejected, 'Debe rechazarse una notificación con firma incorrecta.');

echo "Pruebas de pasarela ficticia: correctas\n";
