import React from 'react';

export function Badge({ label, tone = 'slate' }: { label: string; tone?: 'emerald' | 'amber' | 'red' | 'blue' | 'slate' }) {
  const styles: Record<string, string> = {
    emerald: 'bg-emerald-50 text-emerald-700 border-emerald-200',
    amber: 'bg-amber-50 text-amber-800 border-amber-200',
    red: 'bg-red-50 text-red-700 border-red-200',
    blue: 'bg-sky-50 text-sky-700 border-sky-200',
    slate: 'bg-slate-100 text-slate-700 border-slate-200',
  };
  return (
    <span className={`inline-flex items-center px-2 py-0.5 rounded-md text-[11px] font-medium border whitespace-nowrap ${styles[tone]}`}>
      {label}
    </span>
  );
}

export function severityTone(sev: string): 'emerald' | 'amber' | 'red' | 'blue' | 'slate' {
  switch (sev.toLowerCase()) {
    case 'critical':
      return 'red';
    case 'high':
      return 'amber';
    case 'medium':
      return 'blue';
    case 'low':
      return 'slate';
    default:
      return 'slate';
  }
}

export function endpointStatusTone(st: string): 'emerald' | 'amber' | 'red' | 'slate' {
  if (st === 'healthy') return 'emerald';
  if (st === 'degraded') return 'amber';
  if (st === 'down') return 'red';
  return 'slate';
}

export function botClassMeta(botClass: string): { label: string; tone: 'emerald' | 'amber' | 'red' | 'blue' } {
  switch (botClass) {
    case 'legitimate_human':
      return { label: 'Human', tone: 'emerald' };
    case 'legitimate_automation':
      return { label: 'Legit Automation', tone: 'blue' };
    case 'suspicious_bot':
      return { label: 'Suspicious Bot', tone: 'amber' };
    case 'malicious_bot':
      return { label: 'Malicious Bot', tone: 'red' };
    default:
      return { label: botClass, tone: 'blue' };
  }
}

export function KpiTile({
  label,
  value,
  subtext,
  accent,
}: {
  label: string;
  value: string | number;
  subtext?: string;
  accent?: 'default' | 'emerald' | 'amber' | 'red' | 'blue';
}) {
  const valueColor =
    accent === 'emerald'
      ? 'text-emerald-700'
      : accent === 'amber'
      ? 'text-amber-700'
      : accent === 'red'
      ? 'text-red-700'
      : accent === 'blue'
      ? 'text-sky-700'
      : 'text-slate-900';

  return (
    <div className="ops-card px-4 py-3.5">
      <div className="text-[11px] font-medium uppercase tracking-wider text-slate-500">{label}</div>
      <div className={`mt-1.5 text-2xl font-semibold tracking-tight font-mono-num ${valueColor}`}>{value}</div>
      {subtext ? <div className="mt-1 text-xs text-slate-500">{subtext}</div> : null}
    </div>
  );
}

export function SectionHeader({
  title,
  subtitle,
  actions,
}: {
  title: string;
  subtitle?: string;
  actions?: React.ReactNode;
}) {
  return (
    <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3 mb-5">
      <div>
        <h1 className="text-xl font-semibold tracking-tight text-slate-900">{title}</h1>
        {subtitle ? <p className="mt-0.5 text-sm text-slate-500">{subtitle}</p> : null}
      </div>
      {actions ? <div className="flex items-center gap-2 flex-wrap">{actions}</div> : null}
    </div>
  );
}

export function formatTimeAgo(iso: string | null | undefined): string {
  if (!iso) return '—';
  const date = new Date(iso);
  const diffSec = Math.max(0, Math.floor((Date.now() - date.getTime()) / 1000));
  if (diffSec < 60) return `${diffSec}s ago`;
  if (diffSec < 3600) return `${Math.floor(diffSec / 60)}m ago`;
  if (diffSec < 86400) return `${Math.floor(diffSec / 3600)}h ago`;
  return date.toLocaleDateString();
}
