<?php
declare(strict_types=1);

final class FakePaymentGateway
{
    private const STATUSES = ['pending', 'approved', 'rejected'];

    public static function configuredSecret(): ?string
    {
        $secret = getenv('PAYMENT_GATEWAY_SECRET');
        if (!is_string($secret) || strlen($secret) < 32) {
            return null;
        }

        return $secret;
    }

    public static function createPayment(string $orderReference, int $amount): array
    {
        if ($amount < 1) {
            throw new InvalidArgumentException('El monto del pago debe ser positivo.');
        }

        return [
            'payment_id' => bin2hex(random_bytes(16)),
            'order_reference' => $orderReference,
            'amount' => $amount,
            'status' => 'pending',
        ];
    }

    public static function createNotification(array $payment, string $status, string $secret): array
    {
        if (!in_array($status, self::STATUSES, true)) {
            throw new InvalidArgumentException('Estado de pago no reconocido.');
        }

        $body = json_encode([
            'payment_id' => $payment['payment_id'],
            'order_reference' => $payment['order_reference'],
            'amount' => $payment['amount'],
            'status' => $status,
        ], JSON_THROW_ON_ERROR);

        return [
            'body' => $body,
            'signature' => 'sha256=' . hash_hmac('sha256', $body, $secret),
        ];
    }

    public static function processNotification(
        string $body,
        string $signature,
        string $secret,
        array &$orders
    ): array {
        if (strlen($body) > 4096) {
            throw new InvalidArgumentException('Notificación demasiado grande.');
        }

        $expectedSignature = 'sha256=' . hash_hmac('sha256', $body, $secret);
        if (!hash_equals($expectedSignature, $signature)) {
            throw new InvalidArgumentException('Firma de notificación no válida.');
        }

        try {
            $notification = json_decode($body, true, 16, JSON_THROW_ON_ERROR);
        } catch (JsonException $exception) {
            throw new InvalidArgumentException('Formato de notificación no válido.', 0, $exception);
        }

        if (
            !is_array($notification)
            || !is_string($notification['order_reference'] ?? null)
            || !is_string($notification['payment_id'] ?? null)
            || !is_int($notification['amount'] ?? null)
            || !is_string($notification['status'] ?? null)
            || !in_array($notification['status'], self::STATUSES, true)
        ) {
            throw new InvalidArgumentException('Datos de notificación incompletos o no válidos.');
        }

        $reference = $notification['order_reference'];
        if (!isset($orders[$reference])) {
            throw new OutOfBoundsException('Pedido no encontrado.');
        }

        $order = &$orders[$reference];
        if (
            !hash_equals((string) $order['payment_id'], $notification['payment_id'])
            || $order['total'] !== $notification['amount']
        ) {
            throw new DomainException('La notificación no coincide con el pago del pedido.');
        }

        $currentStatus = $order['status'];
        $newStatus = $notification['status'];
        if ($currentStatus !== 'pending' && $currentStatus !== $newStatus) {
            throw new DomainException('No se puede cambiar el estado de un pago ya finalizado.');
        }

        $order['status'] = $newStatus;
        $order['updated_at'] = time();

        return $order;
    }
}
