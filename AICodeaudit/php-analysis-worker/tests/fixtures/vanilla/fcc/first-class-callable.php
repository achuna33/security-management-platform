<?php
// 真实项目形态（Laravel/ThinkPHP）：一等公民可调用 foo(...) / $this->m(...) 是函数值引用而非调用，
// 不应触发 php-parser getArgs() 断言（assert(!$this->isFirstClassCallable())）导致整 run 失败
class Runner
{
    public function step(array $row): int
    {
        return count($row);
    }

    public function handlers(): array
    {
        return [
            'strlen'(...),
            'trim'(...),
            $this->step(...),
        ];
    }
}
$pipe = [
    'filter' => 'is_string'(...),
    'map' => 'strtoupper'(...),
];
