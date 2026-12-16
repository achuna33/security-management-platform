import { useCallback } from 'react';
import { useSearchParams as useRouterSearchParams } from 'react-router-dom';
import type { URLSearchParamsInit } from 'react-router-dom';

/**
 * 写地址参数时的「最新值」从哪来。
 *
 * react-router 的 setSearchParams(fn) 给 fn 的是「本次渲染时」的地址，不是最新地址。
 * 同一次渲染里（或上一次导航还没落地时）两个地方先后写地址，后写的会基于旧地址，
 * 把先写的参数冲掉——例如打开证据抽屉：页签壳写了 panel=evidence，紧接着选中漏洞的
 * 副作用写 findingId，panel 就没了，刷新后抽屉打不开。
 *
 * 这里用一条模块级的写入链：同一拍里的后续写入基于前一次写入的结果往下改；
 * 最后一次写入已落地（地址等于它）或地址被别的导航改走时，链作废、从当前地址重新开始。
 */
type WriteChain = {
  /** 这条链起算时的地址 */
  base: string;
  value: URLSearchParams;
  /** 这条链写出去过的地址（含中间值） */
  written: Set<string>;
  last: string;
};

let chain: WriteChain | null = null;

const startChain = (currentSearch: string): WriteChain => {
  chain = { base: currentSearch, value: new URLSearchParams(currentSearch), written: new Set(), last: currentSearch };
  return chain;
};

/**
 * 基于最新地址改参数。mutate 就地改并返回 void，或返回一份新的参数。
 * currentSearch 传当前渲染拿到的地址（searchParams.toString()）。
 */
export function mutateLiveSearchParams(
  currentSearch: string,
  mutate: (next: URLSearchParams) => unknown,
): URLSearchParams {
  const landed = chain != null && currentSearch === chain.last;
  // 链上的某个较早写入先落地了、后面还有写入在途：接着这条链走，别把在途的冲掉
  const onChain = chain != null && (currentSearch === chain.base || chain.written.has(currentSearch));
  const active = !landed && onChain && chain ? chain : startChain(currentSearch);
  const returned = mutate(active.value) as URLSearchParamsInit | undefined | void;
  if (returned != null && returned !== active.value) {
    active.value = new URLSearchParams(returned as Record<string, string>);
  }
  const next = new URLSearchParams(active.value);
  const text = next.toString();
  active.written.add(text);
  active.last = text;
  return next;
}

/**
 * 与 react-router 的 useSearchParams 同签名；函数式写入一律基于最新地址（见 mutateLiveSearchParams）。
 * 一个页面里凡是用函数式更新写地址的地方都换成它，混用两种写法仍会互相冲掉。
 */
export function useLiveSearchParams() {
  const [searchParams, setSearchParamsRaw] = useRouterSearchParams();
  const current = searchParams.toString();
  const setSearchParams = useCallback(
    (nextInit?: URLSearchParamsInit | ((prev: URLSearchParams) => URLSearchParamsInit), options?: { replace?: boolean }) => {
      if (typeof nextInit === 'function') {
        setSearchParamsRaw(mutateLiveSearchParams(current, nextInit), options);
      } else {
        setSearchParamsRaw(nextInit ?? {}, options);
      }
    },
    [current, setSearchParamsRaw],
  );
  return [searchParams, setSearchParams] as const;
}
