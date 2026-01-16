<?php

require 'vendor/autoload.php';

use GuzzleHttp\Psr7\Utils;
use WhatsAppCrypto\CryptoStreamFactory;
use WhatsAppCrypto\Enums\MediaType;

$samplesDir = __DIR__ . '/samples';
$resultDir = __DIR__ . '/result';

if (!is_dir($resultDir)) {
    mkdir($resultDir, 0777, true);
}

$factory = new CryptoStreamFactory();
$originalFiles = glob("$samplesDir/*.original");

echo "--- WhatsApp Crypto Processing ---" . PHP_EOL;

foreach ($originalFiles as $originalPath) {
    $filename = basename($originalPath, '.original');
    $keyPath = "$samplesDir/$filename.key";

    if (!file_exists($keyPath)) {
        echo "[SKIP] Ключ для файла $filename не найден." . PHP_EOL;
        continue;
    }

    echo "Обработка: $filename..." . PHP_EOL;

    $mediaType = match (strtoupper($filename)) {
        'AUDIO' => MediaType::AUDIO,
        'VIDEO' => MediaType::VIDEO,
        'IMAGE' => MediaType::IMAGE,
        default => MediaType::DOCUMENT,
    };

    $mediaKey = file_get_contents($keyPath);

    // --- ШИФРОВАНИЕ ---
    $encryptedPath = "$resultDir/$filename.encrypted";
    $sourceStream = Utils::streamFor(fopen($originalPath, 'rb'));
    $encryptStream = $factory->createEncryptStream($sourceStream, $mediaKey, $mediaType);

    // Создаем поток для записи и сохраняем ссылку на него
    $encDestStream = Utils::streamFor(fopen($encryptedPath, 'wb'));
    Utils::copyToStream($encryptStream, $encDestStream);
    $encDestStream->close(); // Это закроет и файл $encryptedPath

    // --- ГЕНЕРАЦИЯ SIDECAR ---
    $sidecarPath = "$resultDir/$filename.sidecar";
    // Используем sidecar, сгенерированный во время шифрования
    $sidecarData = $encryptStream->getSidecar();
    file_put_contents($sidecarPath, $sidecarData);

    // --- ДЕШИФРОВАНИЕ ---
    $decryptedPath = "$resultDir/$filename.decrypted";
    $encSource = Utils::streamFor(fopen($encryptedPath, 'rb'));
    $decryptStream = $factory->createDecryptStream($encSource, $mediaKey, $mediaType);

    $decDestStream = Utils::streamFor(fopen($decryptedPath, 'wb'));
    Utils::copyToStream($decryptStream, $decDestStream);
    $decDestStream->close(); // Это закроет и файл $decryptedPath

    // --- ПРОВЕРКА ---
    $origHash = md5_file($originalPath);
    $decHash = md5_file($decryptedPath);

    echo "  - Оригинал MD5:  $origHash" . PHP_EOL;
    echo "  - Результат MD5: $decHash" . PHP_EOL;

    if ($origHash === $decHash) {
        echo "  - [OK] Файл успешно восстановлен." . PHP_EOL;
    } else {
        echo "  - [ERROR] Ошибка целостности!" . PHP_EOL;
    }
    echo "  - Sidecar создан (" . strlen($sidecarData) . " байт)." . PHP_EOL . PHP_EOL;
}

echo "Все процессы завершены." . PHP_EOL;