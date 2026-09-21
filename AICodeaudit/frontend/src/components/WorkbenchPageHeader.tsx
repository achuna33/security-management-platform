import type { ReactNode } from 'react';

interface WorkbenchPageHeaderProps {
  eyebrow?: string;
  title: string;
  description: string;
  actions?: ReactNode;
}

export default function WorkbenchPageHeader({
  eyebrow,
  title,
  description,
  actions,
}: WorkbenchPageHeaderProps) {
  return (
    <header className="workbench-page-header">
      <div>
        {eyebrow && <div className="workbench-eyebrow">{eyebrow}</div>}
        <h1>{title}</h1>
        <p>{description}</p>
      </div>
      {actions && <div className="workbench-page-header__actions">{actions}</div>}
    </header>
  );
}
