# Tienda básica

## Pasarela ficticia de pagos

El checkout crea un pedido en estado `pending`. La pasarela simulada puede confirmar el pago, rechazarlo o dejarlo pendiente. La aplicación no solicita ni almacena datos de tarjetas y no realiza cobros reales.

Configura un secreto de prueba en el entorno del servidor (mínimo 32 caracteres) e inicia PHP:

```bash
PAYMENT_GATEWAY_SECRET='local-test-secret-change-this-to-32-chars' php -S 127.0.0.1:8000
```

En el pedido, el selector de resultado simula la respuesta de la pasarela. El checkout conserva el carrito ante pagos pendientes o rechazados; lo vacía únicamente al aprobarse el pago.

La notificación servidor-a-servidor de prueba acepta `POST /?v=1&payment_webhook=1`, JSON con `payment_id`, `order_reference`, `amount` y `status`, y la cabecera `X-Payment-Signature: sha256=<HMAC-SHA256 del cuerpo>`. La firma se valida con `PAYMENT_GATEWAY_SECRET`; referencias, monto y transiciones de estado también se verifican.

Este prototipo guarda pedidos en la sesión para permitir probar el flujo sin base de datos. Para producción, se requiere una pasarela real y persistencia compartida de pedidos antes de procesar webhooks externos. Nunca uses el secreto de prueba como credencial de producción.

Ejecuta las pruebas del gateway con:

```bash
php tests/payment_gateway_test.php
```
