<?php

namespace WhatsAppCrypto\Services;

use Psr\Http\Message\StreamInterface;
use WhatsAppCrypto\Enums\MediaType;

class SidecarService
{
    private KeyService $keyService;

    public function __construct()
    {
        $this->keyService = new KeyService();
    }

    public function generateSidecar(StreamInterface $encryptedStream, string $mediaKey, MediaType $type): string
    {
        $keys = $this->keyService->expandKey($mediaKey, $type);
        $macKey = $keys['macKey'];
        $chunkSize = 64 * 1024; // 64K
        $overlap = 16;

        $sidecar = '';
        $buffer = '';
        $position = 0;
        $eof = false;

        // Читаем весь поток, чтобы получить зашифрованные данные без MAC
        $allData = '';
        while (!$encryptedStream->eof()) {
            $chunk = $encryptedStream->read(8192);
            if ($chunk === '') {
                break;
            }
            $allData .= $chunk;
        }

        // Удаляем последние 10 байт (MAC)
        $encryptedData = substr($allData, 0, -10);
        if ($encryptedData === false) {
            $encryptedData = '';
        }

        // Разбиваем на чанки и генерируем sidecar
        $dataLength = strlen($encryptedData);
        $n = 0;

        while (true) {
            $start = $n * $chunkSize;
            $end = min(($n + 1) * $chunkSize + $overlap, $dataLength);

            if ($start >= $dataLength) {
                break;
            }

            $chunk = substr($encryptedData, $start, $end - $start);

            // Подписываем чанк с помощью macKey
            $hmac = hash_hmac('sha256', $chunk, $macKey, true);
            $sidecar .= substr($hmac, 0, 10);

            $n++;

            if (($n * $chunkSize) >= $dataLength) {
                break;
            }
        }

        return $sidecar;
    }
}