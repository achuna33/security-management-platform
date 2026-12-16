import { describe, expect, it } from 'vitest';
import { mutateLiveSearchParams } from './useLiveSearchParams';

const set = (key: string, value: string) => (params: URLSearchParams) => {
  params.set(key, value);
};
const search = (params: URLSearchParams) => params.toString();

// 写入链是模块级的（跨渲染存活），所以每个用例从一个别的用例没写过的地址起步，链自然作废重来
describe('mutateLiveSearchParams（同一拍里先后写地址不互相冲掉）', () => {
  it('两次写入基于同一次渲染的旧地址：后一次保留前一次写上的参数', () => {
    const base = 'case=one';
    const first = mutateLiveSearchParams(base, set('panel', 'evidence'));
    const second = mutateLiveSearchParams(base, set('findingId', '15381'));
    expect(search(first)).toBe('case=one&panel=evidence');
    expect(search(second)).toBe('case=one&panel=evidence&findingId=15381');
  });

  it('最后一次写入落地后，从当前地址重新开始', () => {
    const base = 'case=two';
    mutateLiveSearchParams(base, set('panel', 'evidence'));
    const landed = mutateLiveSearchParams(`${base}&panel=evidence`, set('panel', 'components'));
    expect(search(landed)).toBe('case=two&panel=components');
    // 已落地的值不会被上一条链残留的参数污染
    const again = mutateLiveSearchParams(`${base}&panel=components`, set('findingId', '1'));
    expect(search(again)).toBe('case=two&panel=components&findingId=1');
  });

  it('较早的写入先落地、后面还有写入在途：接着链走，在途的参数不丢', () => {
    const base = 'case=three';
    mutateLiveSearchParams(base, set('b', '2'));
    mutateLiveSearchParams(base, set('c', '3'));
    // b=2 先落地，c=3 还在途
    const third = mutateLiveSearchParams(`${base}&b=2`, set('d', '4'));
    expect(search(third)).toBe('case=three&b=2&c=3&d=4');
  });

  it('地址被别的导航改走：链作废，从新地址开始', () => {
    mutateLiveSearchParams('case=four', set('panel', 'evidence'));
    const foreign = mutateLiveSearchParams('case=other&systemId=266', set('group', 'divergent'));
    expect(search(foreign)).toBe('case=other&systemId=266&group=divergent');
  });

  it('返回新参数对象的写法也认', () => {
    const base = 'case=five';
    const next = mutateLiveSearchParams(base, () => new URLSearchParams(`${base}&b=2`));
    expect(search(next)).toBe('case=five&b=2');
    const again = mutateLiveSearchParams(base, set('c', '3'));
    expect(search(again)).toBe('case=five&b=2&c=3');
  });
});
