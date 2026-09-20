<?php

declare(strict_types=1);

namespace AICodeaudit\PhpAnalysisWorker\Taint;

/**
 * Aligns with contracts/worker-v1/confidence-scale-v1.json
 * (Java TaintConfidencePolicy static map + traced PROVEN pin).
 */
final class ConfidenceScale
{
    public const PROVEN_TRACED = 1.0;
    public const PROVEN_STATIC = 0.95;
    public const CANDIDATE = 0.45;
    public const INCONCLUSIVE = 0.30;
    public const NEGATIVE = 0.40;

    private function __construct()
    {
    }
}
