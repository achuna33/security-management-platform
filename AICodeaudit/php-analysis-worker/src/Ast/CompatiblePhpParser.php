<?php

declare(strict_types=1);

namespace AICodeaudit\PhpAnalysisWorker\Ast;

use PhpParser\Error;
use PhpParser\ErrorHandler;
use PhpParser\Parser;
use PhpParser\ParserFactory;
use PhpParser\PhpVersion;

/**
 * 先按 newest grammar 解析；失败再回退 PHP 7.4。
 *
 * ThinkPHP 5 等仍使用已删除的 `$str{0}` 偏移写法，PHP 8 parser 会整文件失败，
 * 符号/调用边/污点 Sink 全部丢失。回退只发生在 newest 抛错的文件上。
 */
final class CompatiblePhpParser implements Parser
{
    private Parser $last;

    public function __construct(
        private Parser $primary,
        private Parser $legacy,
    ) {
        $this->last = $primary;
    }

    public static function create(): self
    {
        $factory = new ParserFactory();
        return new self(
            $factory->createForNewestSupportedVersion(),
            $factory->createForVersion(PhpVersion::fromComponents(7, 4)),
        );
    }

    public function parse(string $code, ?ErrorHandler $errorHandler = null): ?array
    {
        if ($errorHandler !== null) {
            $ast = $this->primary->parse($code, $errorHandler);
            if ($ast !== null) {
                $this->last = $this->primary;
                return $ast;
            }
            $legacyAst = $this->legacy->parse($code, $errorHandler);
            if ($legacyAst !== null) {
                $this->last = $this->legacy;
                return $legacyAst;
            }
            $this->last = $this->primary;
            return $ast;
        }

        try {
            $this->last = $this->primary;
            return $this->primary->parse($code);
        } catch (Error $primaryError) {
            try {
                $this->last = $this->legacy;
                return $this->legacy->parse($code);
            } catch (Error) {
                $this->last = $this->primary;
                throw $primaryError;
            }
        }
    }

    public function getTokens(): array
    {
        return $this->last->getTokens();
    }
}
