import React from 'react';

export type SegmentedOption<T extends string> = {
  value: T;
  label: React.ReactNode;
  disabled?: boolean;
  title?: string;
};

export type SegmentedProps<T extends string> = {
  value: T;
  onChange: (next: T) => void;
  options: Array<SegmentedOption<T>>;
  /** 透明底（放在已是玻璃面板的容器里时用）。 */
  ghost?: boolean;
  /** 占满容器宽度，各项等分。 */
  fill?: boolean;
  ariaLabel?: string;
  className?: string;
};

/** iOS 风分段控件：单选组语义，带滑块式的选中过渡。 */
const Segmented = <T extends string,>({ value, onChange, options, ghost, fill, ariaLabel, className }: SegmentedProps<T>) => (
  <div
    className={['rgq-seg', ghost && 'rgq-seg--ghost', fill && 'rgq-seg--fill', className].filter(Boolean).join(' ')}
    role="radiogroup"
    aria-label={ariaLabel}
  >
    {options.map((option) => (
      <button
        key={option.value}
        type="button"
        role="radio"
        aria-checked={option.value === value}
        disabled={option.disabled}
        title={option.title}
        className="rgq-seg__item"
        onClick={() => {
          if (option.value !== value) onChange(option.value);
        }}
      >
        {option.label}
      </button>
    ))}
  </div>
);

export default Segmented;
