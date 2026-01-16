<?php

namespace WhatsAppCrypto\Streams;

use GuzzleHttp\Psr7\StreamDecoratorTrait;
use Psr\Http\Message\StreamInterface;

class EncryptStream implements StreamInterface
{
    use StreamDecoratorTrait;

    // Явное объявление свойства для устранения Deprecated предупреждения
    private StreamInterface $stream;

    private string $cipherKey;
    private string $macKey;
    private string $currentIv;
    private $hmacContext;

    private string $outputBuffer = '';
    private string $inputBuffer = '';
    private bool $eofReached = false;

    private const BLOCK_SIZE = 16;
    private const MAC_LENGTH = 10;

    // Переменные для генерации sidecar
    private array $sidecarChunks = [];
    private int $positionInStream = 0;
    private const CHUNK_SIZE = 64 * 1024; // 64K
    private const OVERLAP = 16;
    
    // Буфер для предыдущего чанка sidecar
    private ?string $previousSidecarChunk = null;

    public function __construct(
        StreamInterface $stream,
        string $iv,
        string $cipherKey,
        string $macKey
    ) {
        $this->stream = $stream;
        $this->currentIv = $iv;
        $this->cipherKey = $cipherKey;
        $this->macKey = $macKey;

        $this->hmacContext = hash_init('sha256', HASH_HMAC, $this->macKey);
        hash_update($this->hmacContext, $iv);
    }

    public function read($length): string
    {
        while (strlen($this->outputBuffer) < $length && !$this->eofReached) {
            $chunk = $this->stream->read(8192);

            if ($chunk === '') {
                $this->finalize();
                break;
            }

            $this->inputBuffer .= $chunk;
            $fullBlocksLen = (int)(strlen($this->inputBuffer) / self::BLOCK_SIZE) * self::BLOCK_SIZE;

            if ($fullBlocksLen > 0) {
                $dataToEncrypt = substr($this->inputBuffer, 0, $fullBlocksLen);
                $this->inputBuffer = substr($this->inputBuffer, $fullBlocksLen);

                $encrypted = openssl_encrypt(
                    $dataToEncrypt,
                    'aes-256-cbc',
                    $this->cipherKey,
                    OPENSSL_RAW_DATA | OPENSSL_ZERO_PADDING,
                    $this->currentIv
                );

                $this->currentIv = substr($encrypted, -16);
                hash_update($this->hmacContext, $encrypted);
                $this->outputBuffer .= $encrypted;
                
                // Обновляем позицию в потоке
                $this->positionInStream += strlen($encrypted);
                
                // Генерируем sidecar чанки по мере шифрования
                $this->processSidecarForEncryptedData($encrypted);
            }
        }

        $result = substr($this->outputBuffer, 0, $length);
        $this->outputBuffer = substr($this->outputBuffer, $length);
        return $result;
    }

    /**
     * Метод для обработки зашифрованных данных и генерации sidecar
     */
    private function processSidecarForEncryptedData(string $encryptedData): void
    {
        // Добавляем зашифрованные данные к временному буферу для sidecar
        $sidecarBuffer = '';
        if (isset($this->previousSidecarChunk)) {
            $sidecarBuffer = $this->previousSidecarChunk;
        }
        $sidecarBuffer .= $encryptedData;

        // Проверяем, нужно ли создать новый sidecar чанк
        $chunkStart = intval($this->positionInStream / self::CHUNK_SIZE) * self::CHUNK_SIZE;
        $chunkEnd = $chunkStart + self::CHUNK_SIZE + self::OVERLAP;
        
        // Создаем чанк для sidecar, если его размер достаточен
        while (strlen($sidecarBuffer) >= self::CHUNK_SIZE + self::OVERLAP) {
            $chunk = substr($sidecarBuffer, 0, self::CHUNK_SIZE + self::OVERLAP);
            $hmac = hash_hmac('sha256', $chunk, $this->macKey, true);
            $this->sidecarChunks[] = substr($hmac, 0, 10);
            $sidecarBuffer = substr($sidecarBuffer, self::CHUNK_SIZE); // Сдвигаем буфер на размер чанка
        }

        // Сохраняем остаток для следующей итерации
        $this->previousSidecarChunk = $sidecarBuffer;
    }

    private function finalize(): void
    {
        if ($this->eofReached) return;

        // PKCS7 Padding
        $padLen = self::BLOCK_SIZE - (strlen($this->inputBuffer) % self::BLOCK_SIZE);
        $paddedData = $this->inputBuffer . str_repeat(chr($padLen), $padLen);

        $encrypted = openssl_encrypt(
            $paddedData,
            'aes-256-cbc',
            $this->cipherKey,
            OPENSSL_RAW_DATA | OPENSSL_ZERO_PADDING,
            $this->currentIv
        );

        hash_update($this->hmacContext, $encrypted);
        $this->outputBuffer .= $encrypted;
        
        // Обрабатываем оставшиеся зашифрованные данные для sidecar
        $this->positionInStream += strlen($encrypted);
        if (isset($this->previousSidecarChunk)) {
            $this->previousSidecarChunk .= $encrypted;
        } else {
            $this->previousSidecarChunk = $encrypted;
        }
        
        // Обрабатываем последний чанк для sidecar
        if (isset($this->previousSidecarChunk) && strlen($this->previousSidecarChunk) > 0) {
            $hmac = hash_hmac('sha256', $this->previousSidecarChunk, $this->macKey, true);
            $this->sidecarChunks[] = substr($hmac, 0, 10);
        }

        $fullMac = hash_final($this->hmacContext, true);
        $this->outputBuffer .= substr($fullMac, 0, self::MAC_LENGTH);

        $this->eofReached = true;
    }

    public function eof(): bool
    {
        return $this->eofReached && $this->outputBuffer === '';
    }

    /**
     * Метод для получения сгенерированного sidecar
     */
    public function getSidecar(): string
    {
        return implode('', $this->sidecarChunks);
    }
}