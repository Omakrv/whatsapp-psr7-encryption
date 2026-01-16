<?php

namespace WhatsAppCrypto;

use Psr\Http\Message\StreamInterface;
use WhatsAppCrypto\Enums\MediaType;
use WhatsAppCrypto\Services\KeyService;
use WhatsAppCrypto\Streams\EncryptStream;
use WhatsAppCrypto\Streams\DecryptStream;

class CryptoStreamFactory
{
    private KeyService $keyService;

    public function __construct()
    {
        $this->keyService = new KeyService();
    }

    public function createEncryptStream(StreamInterface $source, string $mediaKey, MediaType $type): StreamInterface
    {
        $keys = $this->keyService->expandKey($mediaKey, $type);
        return new EncryptStream($source, $keys['iv'], $keys['cipherKey'], $keys['macKey']);
    }

    public function createDecryptStream(StreamInterface $source, string $mediaKey, MediaType $type): StreamInterface
    {
        $keys = $this->keyService->expandKey($mediaKey, $type);
        return new DecryptStream($source, $keys['iv'], $keys['cipherKey'], $keys['macKey']);
    }

    public function generateSidecar(StreamInterface $encryptedStream, string $mediaKey, MediaType $type): string
    {
        $sidecarService = new \WhatsAppCrypto\Services\SidecarService();
        return $sidecarService->generateSidecar($encryptedStream, $mediaKey, $type);
    }
}


