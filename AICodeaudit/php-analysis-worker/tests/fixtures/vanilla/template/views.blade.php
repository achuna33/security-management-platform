{{-- M-P2 Blade：{!! !!} 原样输出 vs {{ }} 转义 --}}
<html><body>
    <p>安全输出: {{ $comment }}</p>
    <p>原样输出: {!! $userBio !!}</p>
    <span>{!! $rawHtml !!}</span>
</body></html>
