<?php

namespace WhatsAppCrypto\Services;

use WhatsAppCrypto\Enums\MediaType;
use RuntimeException;

class KeyService
{
    private const EXPANDED_LENGTH = 112;

    public function expandKey(string $mediaKey, MediaType $type): array
    {
        // 1. Expand using HKDF SHA-256

        $mediaKeyExpanded = hash_hkdf(
            'sha256',
            $mediaKey,
            self::EXPANDED_LENGTH,
            $type->value
        );

        if ($mediaKeyExpanded === false) {
            throw new RuntimeException('HKDF key expansion failed.');
        }

        // 2. Split keys
        return [
            'iv'        => substr($mediaKeyExpanded, 0, 16),
            'cipherKey' => substr($mediaKeyExpanded, 16, 32),
            'macKey'    => substr($mediaKeyExpanded, 48, 32),
        ];
    }
}