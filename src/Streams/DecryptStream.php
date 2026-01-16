<?php

namespace WhatsAppCrypto\Streams;

use GuzzleHttp\Psr7\StreamDecoratorTrait;
use Psr\Http\Message\StreamInterface;
use RuntimeException;

class DecryptStream implements StreamInterface
{
    use StreamDecoratorTrait;

    private StreamInterface $stream;
    private string $cipherKey;
    private string $macKey;
    private string $currentIv;
    private $hmacContext;

    private string $cipherBuffer = '';
    private string $plainBuffer = '';
    private bool $streamEnded = false;

    private const MAC_LENGTH = 10;
    private const BLOCK_SIZE = 16;

    public function __construct(StreamInterface $stream, string $iv, string $cipherKey, string $macKey)
    {
        $this->stream = $stream;
        $this->currentIv = $iv;
        $this->cipherKey = $cipherKey;
        $this->macKey = $macKey;

        $this->hmacContext = hash_init('sha256', HASH_HMAC, $this->macKey);
        hash_update($this->hmacContext, $iv);
    }

    public function read($length): string
    {
        if ($length <= 0) return '';

        // Читаем из источника, пока не наберем достаточно расшифрованных данных
        while (strlen($this->plainBuffer) < $length && !$this->stream->eof()) {
            $chunk = $this->stream->read(8192);
            if ($chunk !== '') {
                $this->cipherBuffer .= $chunk;
                $this->processCipherBuffer();
            }
        }

        if ($this->stream->eof() && !$this->streamEnded) {
            $this->finalize();
        }

        $result = substr($this->plainBuffer, 0, $length);
        $this->plainBuffer = substr($this->plainBuffer, $length);
        return $result;
    }

    private function processCipherBuffer(): void
    {
        // Оставляем запас для MAC (10 байт) и последнего блока (16 байт)
        $keepSize = self::BLOCK_SIZE + self::MAC_LENGTH;
        $available = strlen($this->cipherBuffer) - $keepSize;

        if ($available > 0) {
            $processLen = (int)($available / self::BLOCK_SIZE) * self::BLOCK_SIZE;
            $ciphertext = substr($this->cipherBuffer, 0, $processLen);
            $this->cipherBuffer = substr($this->cipherBuffer, $processLen);

            hash_update($this->hmacContext, $ciphertext);
            $decrypted = openssl_decrypt(
                $ciphertext,
                'aes-256-cbc',
                $this->cipherKey,
                OPENSSL_RAW_DATA | OPENSSL_ZERO_PADDING,
                $this->currentIv
            );
            $this->currentIv = substr($ciphertext, -16);
            $this->plainBuffer .= $decrypted;
        }
    }

    private function finalize(): void
    {
        if ($this->streamEnded) return;

        if (strlen($this->cipherBuffer) < self::MAC_LENGTH) {
            throw new RuntimeException("Stream too short for MAC.");
        }

        $receivedMac = substr($this->cipherBuffer, -self::MAC_LENGTH);
        $lastCiphertext = substr($this->cipherBuffer, 0, -self::MAC_LENGTH);

        if ($lastCiphertext !== '') {
            hash_update($this->hmacContext, $lastCiphertext);
            $decrypted = openssl_decrypt(
                $lastCiphertext,
                'aes-256-cbc',
                $this->cipherKey,
                OPENSSL_RAW_DATA | OPENSSL_ZERO_PADDING,
                $this->currentIv
            );

            // Удаление PKCS7 Padding
            $padLen = ord(substr($decrypted, -1));
            if ($padLen > 0 && $padLen <= self::BLOCK_SIZE) {
                $padding = substr($decrypted, -$padLen);
                if ($padding === str_repeat(chr($padLen), $padLen)) {
                    $decrypted = substr($decrypted, 0, -$padLen);
                }
            }
            $this->plainBuffer .= $decrypted;
        }

        $calcMac = substr(hash_final($this->hmacContext, true), 0, self::MAC_LENGTH);
        if (!hash_equals($calcMac, $receivedMac)) {
            throw new RuntimeException("MAC Integrity Check Failed!");
        }

        $this->streamEnded = true;
    }

    public function eof(): bool
    {
        return $this->streamEnded && $this->plainBuffer === '';
    }
}