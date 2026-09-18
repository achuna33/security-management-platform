<?php

declare(strict_types=1);

namespace AICodeaudit\PhpAnalysisWorker\Server;

/**
 * worker-v2 统一失败体（contracts/worker-v2/schema/error.schema.json）。
 * errorCode 值域与 Java/Go worker 输出相同 wire 串（TODO-017 契约）。
 */
final class WorkerError
{
    public const UNAUTHORIZED = 'UNAUTHORIZED';
    public const VALIDATION_FAILED = 'VALIDATION_FAILED';
    public const NOT_FOUND = 'NOT_FOUND';
    public const CONFLICT = 'CONFLICT';
    public const SCAN_RESOURCE_BUSY = 'SCAN_RESOURCE_BUSY';
    public const WORKER_RESULT_NOT_READY = 'WORKER_RESULT_NOT_READY';
    public const WORKER_RESULT_EXPIRED = 'WORKER_RESULT_EXPIRED';
    public const METHOD_NOT_ALLOWED = 'METHOD_NOT_ALLOWED';
    public const INTERNAL_ERROR = 'INTERNAL_ERROR';

    /**
     * @param array<string, mixed>|null $details
     * @return array<string, mixed>
     */
    public static function body(string $errorCode, string $message, bool $retryable = false, ?array $details = null): array
    {
        $body = [
            'success' => false,
            'errorCode' => $errorCode,
            'message' => $message,
            'retryable' => $retryable,
            'requestId' => bin2hex(random_bytes(8)),
        ];
        if ($details !== null) {
            $body['details'] = $details;
        }
        return $body;
    }
}
