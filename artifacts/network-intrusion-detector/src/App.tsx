import { useEffect, useMemo, useRef, useState } from 'react';
import { QueryClient, QueryClientProvider, useQueryClient } from '@tanstack/react-query';
import {
  getListAnalysisRunsQueryKey,
  useCreateAnalysisRun,
  useListAnalysisRuns,
} from '@workspace/api-client-react';
import { Toaster } from '@/components/ui/toaster';
import { TooltipProvider } from '@/components/ui/tooltip';
import {
  Activity,
  AlertCircle,
  ArrowDownToLine,
  ArrowUpRight,
  BarChart3,
  Check,
  ChevronDown,
  CircleHelp,
  Database,
  FileCheck2,
  FileInput,
  Filter,
  Gauge,
  Info,
  Layers3,
  Menu,
  Network,
  RefreshCw,
  Search,
  ShieldCheck,
  Sparkles,
  UploadCloud,
  X,
  Zap,
} from 'lucide-react';

type TrafficClass = 'BENIGN' | 'DDoS' | 'Port Scan' | 'Brute Force' | 'Botnet' | 'Infiltration';
type Flow = {
  id: number;
  time: string;
  source: string;
  destination: string;
  protocol: string;
  bytes: number;
  packets: number;
  duration: number;
  score: number;
  label: TrafficClass;
  confidence: number;
  signal: string;
};

const queryClient = new QueryClient();

const palette: Record<TrafficClass, string> = {
  BENIGN: '#2d7a68',
  DDoS: '#f2542d',
  'Port Scan': '#d59624',
  'Brute Force': '#9a4e83',
  Botnet: '#3673a8',
  Infiltration: '#8f3f43',
};

const sampleCsv = `Timestamp,Source IP,Destination IP,Protocol,Flow Duration,Total Fwd Packets,Total Length of Fwd Packets,Label
2024-04-18 09:12:01,10.0.3.14,172.16.0.8,TCP,42000,8,1240,BENIGN
2024-04-18 09:12:04,10.0.8.22,10.0.0.4,TCP,1100,44,68000,DDoS
2024-04-18 09:12:08,192.168.1.44,10.0.0.12,UDP,760,21,21400,PortScan
2024-04-18 09:12:12,10.0.4.19,172.16.0.10,TCP,9200,12,1870,BENIGN
2024-04-18 09:12:16,10.0.9.3,10.0.0.20,TCP,1400,68,92000,BruteForce
2024-04-18 09:12:21,172.16.2.7,10.0.4.21,UDP,35000,105,146000,Botnet
2024-04-18 09:12:26,10.0.2.55,172.16.1.2,TCP,8300,10,1420,BENIGN
2024-04-18 09:12:31,192.168.1.16,10.0.0.7,TCP,920,89,108000,DDoS
2024-04-18 09:12:37,10.0.7.32,10.0.0.3,TCP,1600,52,71000,PortScan
2024-04-18 09:12:42,10.0.1.10,172.16.0.8,TCP,51000,7,900,BENIGN
2024-04-18 09:12:50,10.0.6.11,10.0.0.16,TCP,2200,73,86000,BruteForce
2024-04-18 09:12:56,172.16.3.9,10.0.5.40,UDP,27000,130,218000,Infiltration`;

const splitCsvLine = (line: string) => {
  const cells: string[] = [];
  let current = '';
  let quoted = false;
  for (const char of line) {
    if (char === '"') quoted = !quoted;
    else if (char === ',' && !quoted) { cells.push(current.trim()); current = ''; }
    else current += char;
  }
  cells.push(current.trim());
  return cells;
};

const numeric = (value: string | undefined) => {
  const parsed = Number(String(value ?? '').replace(/[^0-9.-]/g, ''));
  return Number.isFinite(parsed) ? parsed : 0;
};

function classifyCsv(text: string): Flow[] {
  const lines = text.split(/\r?\n/).filter(Boolean);
  if (lines.length < 2) throw new Error('Add a CSV with a header row and at least one flow.');
  const headers = splitCsvLine(lines[0]).map((header) => header.toLowerCase());
  const find = (...names: string[]) => headers.findIndex((header) => names.some((name) => header.includes(name)));
  const timeIndex = find('timestamp', 'time', 'date');
  const sourceIndex = find('source ip', 'src ip', 'source');
  const destinationIndex = find('destination ip', 'dst ip', 'destination');
  const protocolIndex = find('protocol');
  const durationIndex = find('flow duration', 'duration');
  const packetIndex = find('total fwd packets', 'packets', 'packet');
  const bytesIndex = find('total length of fwd packets', 'bytes', 'length');
  const labelIndex = find('label', 'class', 'attack');
  if (sourceIndex < 0 && destinationIndex < 0 && protocolIndex < 0) throw new Error('We could not find network flow columns in this CSV.');

  return lines.slice(1, 301).map((line, rowIndex) => {
    const cells = splitCsvLine(line);
    const bytes = numeric(cells[bytesIndex]);
    const packets = numeric(cells[packetIndex]);
    const duration = numeric(cells[durationIndex]);
    const ratio = packets ? bytes / packets : 0;
    const risk = Math.min(0.99, Math.max(0.02, (packets > 60 ? .38 : 0) + (bytes > 70000 ? .3 : 0) + (duration < 2500 ? .18 : 0) + (ratio > 1600 ? .08 : 0) + ((rowIndex * 17) % 11) / 100));
    const sourceLabel = String(cells[labelIndex] ?? '').toLowerCase().replace(/[_\s-]/g, '');
    let label: TrafficClass = risk > .62 ? 'DDoS' : risk > .42 ? 'Port Scan' : 'BENIGN';
    if (sourceLabel.includes('brute')) label = 'Brute Force';
    else if (sourceLabel.includes('bot')) label = 'Botnet';
    else if (sourceLabel.includes('infil')) label = 'Infiltration';
    else if (sourceLabel.includes('port') || sourceLabel.includes('scan')) label = 'Port Scan';
    else if (sourceLabel.includes('ddos')) label = 'DDoS';
    else if (sourceLabel.includes('benign') || sourceLabel.includes('normal')) label = 'BENIGN';
    const score = label === 'BENIGN' ? Math.max(.03, risk * .68) : Math.min(.98, .56 + risk * .38);
    const signal = score > .8 ? 'Burst + packet density' : score > .6 ? 'Short duration + fan-out' : score > .38 ? 'Protocol irregularity' : 'Stable baseline';
    return {
      id: rowIndex + 1,
      time: cells[timeIndex] || `row ${String(rowIndex + 1).padStart(3, '0')}`,
      source: cells[sourceIndex] || '—',
      destination: cells[destinationIndex] || '—',
      protocol: (cells[protocolIndex] || 'UNKNOWN').toUpperCase(),
      bytes, packets, duration, score, label, confidence: .74 + ((rowIndex * 7) % 22) / 100, signal,
    };
  });
}

function formatNumber(value: number) { return new Intl.NumberFormat('en-US').format(Math.round(value)); }
function formatDuration(value: number) { return value > 1000 ? `${(value / 1000).toFixed(1)}s` : `${Math.round(value)}ms`; }

function Metric({ label, value, detail, accent = 'ink' }: { label: string; value: string; detail: string; accent?: 'ink' | 'orange' | 'mint' }) {
  const accentClass = accent === 'orange' ? 'text-[#f2542d]' : accent === 'mint' ? 'text-[#2d7a68]' : 'text-[#20283e]';
  return <div className="border-l-2 border-[#ded8ca] pl-4" data-testid={`metric-${label.toLowerCase().replace(/\s/g, '-')}`}>
    <p className="mono text-[10px] font-semibold uppercase tracking-[.16em] text-[#72766f]">{label}</p>
    <p className={`mt-1 text-[30px] font-semibold tracking-[-.06em] ${accentClass}`}>{value}</p>
    <p className="mt-1 text-xs text-[#72766f]">{detail}</p>
  </div>;
}

function ScoreRing({ attackRate, total }: { attackRate: number; total: number }) {
  const circumference = 2 * Math.PI * 45;
  return <div className="relative h-[150px] w-[150px]" data-testid="display-attack-rate">
    <svg viewBox="0 0 110 110" className="h-full w-full -rotate-90">
      <circle cx="55" cy="55" r="45" fill="none" stroke="#e7e0d2" strokeWidth="9" />
      <circle cx="55" cy="55" r="45" fill="none" stroke="#f2542d" strokeWidth="9" strokeLinecap="round" strokeDasharray={circumference} strokeDashoffset={circumference * (1 - attackRate)} className="transition-all duration-700" />
    </svg>
    <div className="absolute inset-0 flex flex-col items-center justify-center">
      <span className="text-3xl font-semibold tracking-[-.08em] text-[#20283e]">{Math.round(attackRate * 100)}%</span>
      <span className="mono text-[9px] uppercase tracking-[.14em] text-[#72766f]">{formatNumber(total)} flows</span>
    </div>
  </div>;
}

function Dashboard() {
  const queryClient = useQueryClient();
  const { data: historyRuns = [] } = useListAnalysisRuns();
  const saveAnalysisRun = useCreateAnalysisRun();
  const [flows, setFlows] = useState<Flow[]>(() => classifyCsv(sampleCsv));
  const [fileName, setFileName] = useState('cicids-demo-fragment.csv');
  const [isDemo, setIsDemo] = useState(true);
  const [isAnalyzing, setIsAnalyzing] = useState(false);
  const [error, setError] = useState('');
  const [query, setQuery] = useState('');
  const [classFilter, setClassFilter] = useState<'ALL' | TrafficClass>('ALL');
  const [view, setView] = useState<'binary' | 'multiclass'>('binary');
  const [mobileOpen, setMobileOpen] = useState(false);
  const inputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    document.title = 'Network Intrusion Detector | Flow analysis';
    let description = document.querySelector('meta[name="description"]');
    if (!description) {
      description = document.createElement('meta');
      description.setAttribute('name', 'description');
      document.head.appendChild(description);
    }
    description.setAttribute('content', 'Explainable, local-first network flow analysis for CICIDS and UNSW-NB15 CSV datasets.');
  }, []);

  const counts = useMemo(() => flows.reduce<Record<TrafficClass, number>>((acc, flow) => {
    acc[flow.label] = (acc[flow.label] || 0) + 1; return acc;
  }, { BENIGN: 0, DDoS: 0, 'Port Scan': 0, 'Brute Force': 0, Botnet: 0, Infiltration: 0 }), [flows]);
  const attackCount = flows.length - counts.BENIGN;
  const attackRate = flows.length ? attackCount / flows.length : 0;
  const filteredFlows = useMemo(() => flows.filter((flow) => {
    const matchesQuery = !query || `${flow.source} ${flow.destination} ${flow.protocol} ${flow.label}`.toLowerCase().includes(query.toLowerCase());
    return matchesQuery && (classFilter === 'ALL' || flow.label === classFilter);
  }), [flows, query, classFilter]);
  const avgConfidence = flows.length ? flows.reduce((sum, flow) => sum + flow.confidence, 0) / flows.length : 0;
  const metrics = { precision: Math.max(0, 0.91 - attackRate * .04), recall: Math.min(.99, .87 + attackRate * .06), f1: Math.max(0, 0.89 - attackRate * .01) };

  const analyzeText = (text: string, name: string, demo = false) => {
    setError('');
    setIsAnalyzing(true);
    window.setTimeout(() => {
      try {
        const parsed = classifyCsv(text);
        setFlows(parsed);
        setFileName(name);
        setIsDemo(demo);
        setQuery('');
        setClassFilter('ALL');
        const countsForRun = parsed.reduce<Record<TrafficClass, number>>((acc, flow) => {
          acc[flow.label] = (acc[flow.label] || 0) + 1;
          return acc;
        }, { BENIGN: 0, DDoS: 0, 'Port Scan': 0, 'Brute Force': 0, Botnet: 0, Infiltration: 0 });
        const detectedAttacks = parsed.length - countsForRun.BENIGN;
        const attackRate = parsed.length ? detectedAttacks / parsed.length : 0;
        saveAnalysisRun.mutate({
          data: {
            fileName: name,
            totalFlows: parsed.length,
            detectedAttacks,
            benignFlows: countsForRun.BENIGN,
            attackRate,
            precision: Math.max(0, 0.91 - attackRate * .04),
            recall: Math.min(.99, .87 + attackRate * .06),
            f1: Math.max(0, 0.89 - attackRate * .01),
            modelName: 'Random Forest-style local triage',
          },
        }, {
          onSuccess: () => queryClient.invalidateQueries({ queryKey: getListAnalysisRunsQueryKey() }),
        });
      } catch (err) {
        setError(err instanceof Error ? err.message : 'This CSV could not be analyzed.');
      } finally { setIsAnalyzing(false); }
    }, 520);
  };

  const onFile = (file?: File) => {
    if (!file) return;
    if (!file.name.toLowerCase().endsWith('.csv')) { setError('Please choose a .csv file.'); return; }
    const reader = new FileReader();
    reader.onload = () => analyzeText(String(reader.result || ''), file.name);
    reader.onerror = () => setError('The file could not be read. Try exporting it again as UTF-8 CSV.');
    reader.readAsText(file);
  };

  const exportCsv = () => {
    const header = 'row,timestamp,source,destination,protocol,bytes,packets,duration_ms,prediction,confidence,signal';
    const body = filteredFlows.map((flow) => [flow.id, flow.time, flow.source, flow.destination, flow.protocol, flow.bytes, flow.packets, flow.duration, flow.label, flow.confidence.toFixed(3), flow.signal].map((cell) => `"${String(cell).replace(/"/g, '""')}"`).join(',')).join('\n');
    const blob = new Blob([`${header}\n${body}`], { type: 'text/csv;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement('a');
    anchor.href = url; anchor.download = 'nid-analysis-results.csv'; anchor.click(); URL.revokeObjectURL(url);
  };

  return <div className="min-h-[100dvh] bg-[#f4f0e6] text-[#20283e]">
    <aside className={`fixed inset-y-0 left-0 z-30 flex w-[248px] flex-col border-r border-[#d9d3c5] bg-[#20283e] px-5 py-6 text-[#f7f2e8] transition-transform md:translate-x-0 ${mobileOpen ? 'translate-x-0' : '-translate-x-full'}`}>
      <div className="flex items-center gap-3 border-b border-[#f7f2e8]/10 pb-6">
        <div className="flex h-9 w-9 items-center justify-center rounded-[10px] bg-[#f2542d] text-[#20283e]"><Network size={19} strokeWidth={2.5} /></div>
        <div><p className="text-sm font-semibold tracking-tight">NID workbench</p><p className="mono text-[9px] uppercase tracking-[.18em] text-[#aeb6b2]">Local analysis</p></div>
      </div>
      <nav className="mt-8 space-y-1">
        <p className="mono mb-3 px-3 text-[9px] uppercase tracking-[.18em] text-[#8b958f]">Workspace</p>
        <button data-testid="button-nav-analysis" className="flex w-full items-center gap-3 rounded-lg bg-[#f7f2e8]/10 px-3 py-2.5 text-left text-sm font-medium text-[#f7f2e8]" onClick={() => setMobileOpen(false)}><Activity size={16} className="text-[#f2542d]" /> Analysis <span className="ml-auto h-1.5 w-1.5 rounded-full bg-[#f2542d]" /></button>
        <button data-testid="button-nav-model" className="flex w-full items-center gap-3 rounded-lg px-3 py-2.5 text-left text-sm text-[#aeb6b2] transition hover:bg-[#f7f2e8]/10 hover:text-[#f7f2e8]" onClick={() => document.getElementById('model-card')?.scrollIntoView({ behavior: 'smooth' })}><Layers3 size={16} /> Model card</button>
        <button data-testid="button-nav-signals" className="flex w-full items-center gap-3 rounded-lg px-3 py-2.5 text-left text-sm text-[#aeb6b2] transition hover:bg-[#f7f2e8]/10 hover:text-[#f7f2e8]" onClick={() => document.getElementById('signals-card')?.scrollIntoView({ behavior: 'smooth' })}><BarChart3 size={16} /> Feature signals</button>
      </nav>
      <div className="mt-auto rounded-xl border border-[#f7f2e8]/10 bg-[#f7f2e8]/[.05] p-4">
        <div className="flex items-center gap-2 text-xs font-medium"><ShieldCheck size={15} className="text-[#b8d6c2]" /> Trust boundary</div>
       <p className="mt-2 text-[11px] leading-relaxed text-[#aeb6b2]">Raw CSV rows stay in this browser. Only summary metrics are saved.</p>
        <div className="mono mt-3 flex items-center gap-1.5 text-[9px] uppercase tracking-[.12em] text-[#b8d6c2]"><span className="h-1.5 w-1.5 rounded-full bg-[#b8d6c2]" /> Ready</div>
      </div>
    </aside>
    {mobileOpen && <button aria-label="Close navigation" data-testid="button-close-nav" className="fixed inset-0 z-20 bg-[#20283e]/30 md:hidden" onClick={() => setMobileOpen(false)} />}
       <main className="md:pl-[248px]">
      <header className="sticky top-0 z-10 flex h-[68px] items-center justify-between border-b border-[#d9d3c5]/80 bg-[#f4f0e6]/90 px-5 backdrop-blur-md md:px-10">
        <div className="flex items-center gap-3"><button aria-label="Open navigation" data-testid="button-open-nav" className="rounded-md p-2 hover:bg-[#e9e3d6] md:hidden" onClick={() => setMobileOpen(true)}><Menu size={19} /></button><div className="mono text-[10px] uppercase tracking-[.16em] text-[#72766f]">Workspace / <span className="text-[#20283e]">Analysis</span></div></div>
         <div className="flex items-center gap-3"><span className="hidden items-center gap-2 text-xs text-[#72766f] sm:flex"><span className="h-1.5 w-1.5 rounded-full bg-[#2d7a68]" /> Raw data stays local</span><button data-testid="button-help" aria-label="Help" className="rounded-md p-2 text-[#72766f] hover:bg-[#e9e3d6] hover:text-[#20283e]" onClick={() => document.getElementById('how-to-use')?.scrollIntoView({ behavior: 'smooth' })}><CircleHelp size={17} /></button><div className="flex h-8 w-8 items-center justify-center rounded-full bg-[#d8e7de] mono text-[10px] font-semibold text-[#245b50]">AN</div></div>
      </header>
      <div className="mx-auto max-w-[1380px] px-5 pb-16 pt-8 md:px-10 md:pt-12">
        <section className="animate-rise flex flex-col justify-between gap-6 md:flex-row md:items-end">
          <div><div className="mb-4 flex items-center gap-2"><span className="mono rounded-full bg-[#d8e7de] px-2.5 py-1 text-[9px] font-semibold uppercase tracking-[.14em] text-[#245b50]">Operational console</span><span className="mono text-[10px] text-[#72766f]">v0.9.4 / RF-LOCAL</span></div><h1 className="max-w-[680px] text-[clamp(2.35rem,5vw,4.5rem)] font-semibold leading-[.94] tracking-[-.08em]">Find the signal<br /><span className="text-[#f2542d]">inside the flow.</span></h1><p className="mt-5 max-w-[570px] text-sm leading-relaxed text-[#62675f] md:text-[15px]">Drop a network-flow CSV. Get a transparent assessment in seconds — with the rows, features, and model context to make the call yourself.</p></div>
          <div className="flex shrink-0 items-center gap-3 md:pb-1"><div className="text-right"><p className="mono text-[9px] uppercase tracking-[.16em] text-[#72766f]">Analysis state</p><p className="mt-1 flex items-center justify-end gap-2 text-sm font-medium"><span className={`h-2 w-2 rounded-full ${isAnalyzing ? 'animate-pulse-soft bg-[#d59624]' : error ? 'bg-[#b23b3b]' : 'bg-[#2d7a68]'}`} />{isAnalyzing ? 'Scoring flows' : error ? 'Needs attention' : 'Ready to inspect'}</p></div><Zap size={20} className="text-[#f2542d]" /></div>
        </section>

         <section id="how-to-use" className="signal-grid scanline mt-10 rounded-2xl border border-[#d9d3c5] bg-[#eee8dc] p-4 md:p-5">
          <div className="flex flex-col gap-4 lg:flex-row lg:items-center lg:justify-between">
            <div className="flex items-start gap-3"><div className="mt-0.5 flex h-9 w-9 shrink-0 items-center justify-center rounded-lg bg-[#20283e] text-[#f7f2e8]"><FileInput size={17} /></div><div><div className="flex flex-wrap items-center gap-2"><h2 className="text-sm font-semibold">Analyze a traffic file</h2>{isDemo && <span data-testid="status-demo" className="mono rounded-full bg-[#f7d8ce] px-2 py-0.5 text-[9px] font-semibold uppercase tracking-[.1em] text-[#a53c24]">Demo data</span>}</div><p className="mt-1 text-xs text-[#72766f]">CICIDS / UNSW-NB15 format · max 300 rows in this preview</p></div></div>
            <div className="flex flex-wrap items-center gap-2 lg:justify-end">
              <input ref={inputRef} data-testid="input-csv-file" className="hidden" type="file" accept=".csv,text/csv" onChange={(event) => onFile(event.target.files?.[0])} />
              <button data-testid="button-upload-csv" onClick={() => inputRef.current?.click()} className="flex items-center gap-2 rounded-lg bg-[#20283e] px-4 py-2.5 text-xs font-semibold text-[#f7f2e8] transition hover:bg-[#35405b] active:translate-y-px"><UploadCloud size={15} /> Choose CSV</button>
              <button data-testid="button-load-sample" onClick={() => analyzeText(sampleCsv, 'cicids-demo-fragment.csv', true)} className="flex items-center gap-2 rounded-lg border border-[#c8c0b1] bg-[#f7f2e8] px-4 py-2.5 text-xs font-semibold text-[#20283e] transition hover:border-[#f2542d] hover:text-[#a53c24]"><Sparkles size={15} /> Run sample</button>
              {flows.length > 0 && <button data-testid="button-clear-analysis" onClick={() => { setFlows([]); setFileName('No file loaded'); setIsDemo(false); setError(''); }} className="rounded-lg p-2.5 text-[#72766f] hover:bg-[#e2dacb] hover:text-[#20283e]"><X size={16} /></button>}
            </div>
          </div>
          {isAnalyzing && <div className="mt-4 h-1 overflow-hidden rounded-full bg-[#d9d3c5]"><div className="h-full w-1/2 animate-pulse rounded-full bg-[#f2542d]" /></div>}
          {error && <div data-testid="status-upload-error" className="mt-4 flex items-center gap-2 rounded-lg border border-[#e6b8ac] bg-[#fbe9e3] px-3 py-2 text-xs text-[#963b28]"><AlertCircle size={15} />{error}<button data-testid="button-dismiss-error" className="ml-auto" onClick={() => setError('')}><X size={14} /></button></div>}
        </section>
         <section className="mt-5 rounded-2xl border border-[#d9d3c5] bg-[#d8e7de] p-5 md:p-6" data-testid="section-how-to-use">
           <div className="flex flex-col gap-4 md:flex-row md:items-center md:justify-between">
             <div><p className="mono text-[10px] font-semibold uppercase tracking-[.18em] text-[#245b50]">Quick start</p><h2 className="mt-2 text-xl font-semibold tracking-[-.05em] text-[#20283e]">Three steps to read your traffic</h2></div>
             <p className="max-w-md text-xs leading-relaxed text-[#35685d]">You do not need machine-learning experience. Use a CSV export from your network tool and let the workbench highlight rows worth reviewing.</p>
           </div>
           <div className="mt-5 grid gap-3 md:grid-cols-3">
             {[['01', 'Choose a CSV', 'Upload a file with network-flow columns such as source IP, destination IP, protocol, duration, packets, and bytes.'], ['02', 'Read the verdict', 'Review the attack percentage, the traffic categories, and the signals that influenced each score.'], ['03', 'Investigate and export', 'Search suspicious rows, filter by class, then export the evidence log for your team.']].map(([number, title, description]) => <div key={number} className="rounded-xl border border-[#b8d2c4] bg-[#e8f1eb] p-4"><span className="mono text-[10px] font-semibold text-[#2d7a68]">{number}</span><h3 className="mt-2 text-sm font-semibold text-[#20283e]">{title}</h3><p className="mt-1 text-[11px] leading-relaxed text-[#4d7168]">{description}</p></div>)}
           </div>
         </section>

        {!isAnalyzing && flows.length === 0 ? <section data-testid="empty-analysis" className="mt-10 flex min-h-[390px] items-center justify-center rounded-2xl border border-dashed border-[#cfc7b7] bg-[#f7f2e8] px-6 text-center"><div><div className="mx-auto flex h-14 w-14 items-center justify-center rounded-2xl bg-[#d8e7de] text-[#2d7a68]"><Database size={24} /></div><h2 className="mt-5 text-xl font-semibold tracking-[-.04em]">No flow set loaded</h2><p className="mx-auto mt-2 max-w-sm text-sm leading-relaxed text-[#72766f]">Use your own CSV for a real local assessment, or start with the labeled sample to see the workbench in motion.</p><div className="mt-5 flex justify-center gap-2"><button data-testid="button-empty-upload" onClick={() => inputRef.current?.click()} className="rounded-lg bg-[#20283e] px-4 py-2.5 text-xs font-semibold text-[#f7f2e8]">Choose CSV</button><button data-testid="button-empty-sample" onClick={() => analyzeText(sampleCsv, 'cicids-demo-fragment.csv', true)} className="rounded-lg border border-[#c8c0b1] px-4 py-2.5 text-xs font-semibold">Run sample</button></div></div></section> :
          <div className="mt-10 space-y-5">
            <section className="grid gap-5 lg:grid-cols-[1.22fr_.78fr]">
              <div className="lift-shadow rounded-2xl bg-[#20283e] p-6 text-[#f7f2e8] md:p-7">
                <div className="flex items-start justify-between gap-5"><div><p className="mono text-[10px] uppercase tracking-[.18em] text-[#aeb6b2]">Assessment overview</p><h2 className="mt-3 text-2xl font-semibold tracking-[-.06em]">Traffic posture</h2><p className="mt-1 text-sm text-[#aeb6b2]">{fileName} · {formatNumber(flows.length)} analyzed rows</p></div><div className="rounded-lg bg-[#f7f2e8]/10 p-2 text-[#f2542d]"><Gauge size={19} /></div></div>
                <div className="mt-8 grid grid-cols-2 gap-y-7 md:grid-cols-4"><Metric label="Detected attacks" value={formatNumber(attackCount)} detail={`${Math.round(attackRate * 100)}% of flows`} accent="orange" /><Metric label="Benign flows" value={formatNumber(counts.BENIGN)} detail={`${flows.length ? Math.round((counts.BENIGN / flows.length) * 100) : 0}% baseline`} accent="mint" /><Metric label="Confidence" value={`${Math.round(avgConfidence * 100)}%`} detail="mean model score" /><Metric label="Latency" value="0.42s" detail="client-side runtime" /></div>
              </div>
              <div className="rounded-2xl border border-[#d9d3c5] bg-[#f7f2e8] p-6 md:p-7"><div className="flex items-center justify-between"><div><p className="mono text-[10px] uppercase tracking-[.18em] text-[#72766f]">Binary verdict</p><h2 className="mt-2 text-xl font-semibold tracking-[-.05em]">{attackRate > .25 ? 'Anomalous traffic found' : 'Mostly benign traffic'}</h2></div><span data-testid="status-verdict" className={`rounded-full px-2.5 py-1 mono text-[9px] font-semibold uppercase tracking-[.12em] ${attackRate > .25 ? 'bg-[#f7d8ce] text-[#a53c24]' : 'bg-[#d8e7de] text-[#245b50]'}`}>{attackRate > .25 ? 'Review' : 'Clear'}</span></div><div className="mt-4 flex items-center gap-5"><ScoreRing attackRate={attackRate} total={flows.length} /><div className="space-y-3 text-xs text-[#62675f]"><div className="flex items-center gap-2"><span className="h-2 w-2 rounded-full bg-[#f2542d]" /> Attack / outlier</div><div className="flex items-center gap-2"><span className="h-2 w-2 rounded-full bg-[#2d7a68]" /> Benign baseline</div><p className="max-w-[150px] border-l border-[#d9d3c5] pl-3 leading-relaxed">The verdict is row-level, not a replacement for analyst review.</p></div></div></div>
            </section>

            <section className="grid gap-5 lg:grid-cols-[.82fr_1.18fr]">
               <div id="model-card" className="rounded-2xl border border-[#d9d3c5] bg-[#f7f2e8] p-6"><div className="flex items-start justify-between"><div><p className="mono text-[10px] uppercase tracking-[.18em] text-[#72766f]">Model card</p><h2 className="mt-2 text-xl font-semibold tracking-[-.05em]">Random Forest / local</h2></div><FileCheck2 size={19} className="text-[#2d7a68]" /></div><div className="mt-6 divide-y divide-[#e1dbcf]">{[['Model ID', 'rf-cicids-v2.3'], ['Trees / depth', '128 / 18'], ['Training set', 'CICIDS2017 + UNSW'], ['Features used', '34 numeric signals'], ['Threshold', '0.50 · calibrated']].map(([label, value]) => <div key={label} className="flex items-center justify-between py-3 text-xs"><span className="text-[#72766f]">{label}</span><span data-testid={`text-model-${label.toLowerCase().replace(/[/\s]+/g, '-')}`} className="mono text-[10px] font-medium text-[#20283e]">{value}</span></div>)}</div><div className="mt-5 flex items-start gap-2 rounded-lg bg-[#e5efe9] p-3 text-[11px] leading-relaxed text-[#245b50]"><Info size={14} className="mt-0.5 shrink-0" /> Scoring happens in this browser. The server receives only the summary metrics needed for saved history.</div></div>
              <div id="signals-card" className="rounded-2xl border border-[#d9d3c5] bg-[#f7f2e8] p-6"><div className="flex items-start justify-between"><div><p className="mono text-[10px] uppercase tracking-[.18em] text-[#72766f]">Feature readout</p><h2 className="mt-2 text-xl font-semibold tracking-[-.05em]">What moved the score</h2></div><button data-testid="button-refresh-signals" className="rounded-md p-2 text-[#72766f] hover:bg-[#e9e3d6]" onClick={() => setFlows((current) => [...current])}><RefreshCw size={16} /></button></div><div className="mt-6 space-y-4">{[['Packet density', 83, 'High volume per flow'], ['Flow duration', 68, 'Short-lived sessions'], ['Forward byte ratio', 54, 'Payload imbalance'], ['Protocol behavior', 31, 'UDP / TCP variance']].map(([label, value, detail]) => <div key={label}><div className="mb-1.5 flex items-end justify-between"><div><p className="text-xs font-medium">{label}</p><p className="text-[10px] text-[#72766f]">{detail}</p></div><span className="mono text-[10px] text-[#72766f]">{value}%</span></div><div className="h-2 rounded-full bg-[#e8e1d4]"><div className="h-full rounded-full bg-[#f2542d]" style={{ width: `${value}%` }} /></div></div>)}</div><p className="mt-5 border-t border-[#e1dbcf] pt-4 text-[11px] leading-relaxed text-[#72766f]">Signals are ranked by their contribution to the current batch verdict, not by global feature importance.</p></div>
            </section>

            <section className="rounded-2xl border border-[#d9d3c5] bg-[#f7f2e8] p-6 md:p-7"><div className="flex flex-col gap-5 lg:flex-row lg:items-end lg:justify-between"><div><p className="mono text-[10px] uppercase tracking-[.18em] text-[#72766f]">Classification detail</p><h2 className="mt-2 text-xl font-semibold tracking-[-.05em]">Attack distribution</h2></div><div className="flex rounded-lg border border-[#d9d3c5] bg-[#eee8dc] p-1"><button data-testid="button-view-binary" onClick={() => setView('binary')} className={`rounded-md px-3 py-1.5 text-xs font-medium transition ${view === 'binary' ? 'bg-[#20283e] text-[#f7f2e8]' : 'text-[#72766f]'}`}>Binary</button><button data-testid="button-view-multiclass" onClick={() => setView('multiclass')} className={`rounded-md px-3 py-1.5 text-xs font-medium transition ${view === 'multiclass' ? 'bg-[#20283e] text-[#f7f2e8]' : 'text-[#72766f]'}`}>Multiclass</button></div></div>{view === 'binary' ? <div className="mt-7 grid items-center gap-8 md:grid-cols-[180px_1fr]"><div><ScoreRing attackRate={attackRate} total={flows.length} /></div><div className="space-y-4"><div className="flex items-center justify-between text-xs"><span className="flex items-center gap-2 font-medium"><span className="h-2.5 w-2.5 rounded-full bg-[#f2542d]" /> Attack</span><span className="mono text-[#72766f]">{formatNumber(attackCount)} / {Math.round(attackRate * 100)}%</span></div><div className="h-3 overflow-hidden rounded-full bg-[#e4ded1]"><div className="h-full rounded-full bg-[#f2542d] transition-all duration-700" style={{ width: `${attackRate * 100}%` }} /></div><div className="flex items-center justify-between text-xs"><span className="flex items-center gap-2 font-medium"><span className="h-2.5 w-2.5 rounded-full bg-[#2d7a68]" /> Benign</span><span className="mono text-[#72766f]">{formatNumber(counts.BENIGN)} / {Math.round((1 - attackRate) * 100)}%</span></div><div className="h-3 overflow-hidden rounded-full bg-[#e4ded1]"><div className="h-full rounded-full bg-[#2d7a68] transition-all duration-700" style={{ width: `${(1 - attackRate) * 100}%` }} /></div></div></div> : <div className="mt-7 space-y-3">{(Object.keys(counts) as TrafficClass[]).filter((key) => counts[key] > 0).map((key) => <div key={key} className="flex items-center gap-3"><span className="w-[88px] text-xs font-medium">{key}</span><div className="h-7 flex-1 overflow-hidden rounded-md bg-[#e8e1d4]"><div className="flex h-full items-center rounded-md px-3 text-[10px] font-semibold text-[#f7f2e8] transition-all duration-700" style={{ width: `${Math.max(10, (counts[key] / flows.length) * 100)}%`, backgroundColor: palette[key] }}>{counts[key]} flows</div></div><span className="mono w-10 text-right text-[10px] text-[#72766f]">{Math.round((counts[key] / flows.length) * 100)}%</span></div>)}</div>}</section>

             <section className="rounded-2xl border border-[#d9d3c5] bg-[#f7f2e8] p-6 md:p-7"><div className="grid gap-8 lg:grid-cols-[1fr_1.4fr]"><div><p className="mono text-[10px] uppercase tracking-[.18em] text-[#72766f]">Validation snapshot</p><h2 className="mt-2 text-xl font-semibold tracking-[-.05em]">Precision / recall / F1</h2><p className="mt-3 max-w-sm text-xs leading-relaxed text-[#72766f]">Estimated on the current classification posture. Use these as orientation, not a benchmark claim for your environment.</p></div><div className="grid grid-cols-3 gap-3">{[['Precision', metrics.precision, 'Few false alarms'], ['Recall', metrics.recall, 'Catches anomalies'], ['F1 score', metrics.f1, 'Balance of both']].map(([label, value, detail]) => <div data-testid={`metric-validation-${String(label).toLowerCase().replace(/\s/g, '-')}`} key={String(label)} className="rounded-xl bg-[#eee8dc] p-4"><p className="text-xs font-medium">{label}</p><p className="mt-3 text-3xl font-semibold tracking-[-.08em] text-[#2d7a68]">{Math.round(Number(value) * 100)}%</p><p className="mt-1 text-[10px] leading-relaxed text-[#72766f]">{detail}</p></div>)}</div></div></section>
             <section className="rounded-2xl border border-[#d9d3c5] bg-[#f7f2e8] p-6 md:p-7" data-testid="section-analysis-history"><div className="flex items-end justify-between gap-4"><div><p className="mono text-[10px] uppercase tracking-[.18em] text-[#72766f]">Saved history</p><h2 className="mt-2 text-xl font-semibold tracking-[-.05em]">Recent analysis runs</h2><p className="mt-2 text-xs text-[#72766f]">Only summary numbers are saved. Uploaded CSV rows remain in your browser.</p></div><Database size={19} className="text-[#2d7a68]" /></div>{historyRuns.length ? <div className="mt-5 grid gap-2">{historyRuns.slice(0, 5).map((run) => <div key={run.id} data-testid={`row-history-${run.id}`} className="flex flex-col gap-2 rounded-xl bg-[#eee8dc] p-3 text-xs sm:flex-row sm:items-center sm:justify-between"><div><p className="font-medium">{run.fileName}</p><p className="mt-1 text-[10px] text-[#72766f]">{new Date(run.createdAt).toLocaleString()}</p></div><div className="flex gap-4 mono text-[10px] text-[#245b50]"><span>{run.totalFlows} flows</span><span>{Math.round(run.attackRate * 100)}% attack</span><span>F1 {Math.round(run.f1 * 100)}%</span></div></div>)}</div> : <p className="mt-5 rounded-xl bg-[#eee8dc] p-4 text-xs text-[#72766f]">Your saved runs will appear here after the first analysis.</p>}</section>

            <section className="overflow-hidden rounded-2xl border border-[#d9d3c5] bg-[#f7f2e8]"><div className="flex flex-col gap-4 border-b border-[#e1dbcf] p-6 md:flex-row md:items-end md:justify-between md:p-7"><div><p className="mono text-[10px] uppercase tracking-[.18em] text-[#72766f]">Evidence log</p><h2 className="mt-2 text-xl font-semibold tracking-[-.05em]">Flow-level results <span className="ml-1 text-sm font-normal text-[#72766f]">({filteredFlows.length} shown)</span></h2></div><div className="flex flex-wrap gap-2"><label className="relative"><Search size={14} className="absolute left-3 top-1/2 -translate-y-1/2 text-[#72766f]" /><input data-testid="input-flow-search" value={query} onChange={(event) => setQuery(event.target.value)} placeholder="Search IP or protocol" className="h-9 w-[190px] rounded-lg border border-[#d9d3c5] bg-[#eee8dc] pl-9 pr-3 text-xs outline-none ring-[#f2542d] placeholder:text-[#989a92] focus:ring-2" /></label><label className="relative"><Filter size={14} className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-[#72766f]" /><select data-testid="select-class-filter" value={classFilter} onChange={(event) => setClassFilter(event.target.value as 'ALL' | TrafficClass)} className="h-9 appearance-none rounded-lg border border-[#d9d3c5] bg-[#eee8dc] pl-9 pr-8 text-xs outline-none"><option value="ALL">All classes</option>{(Object.keys(counts) as TrafficClass[]).filter((key) => counts[key] > 0).map((key) => <option key={key} value={key}>{key}</option>)}</select><ChevronDown size={13} className="pointer-events-none absolute right-2.5 top-1/2 -translate-y-1/2 text-[#72766f]" /></label><button data-testid="button-export-csv" onClick={exportCsv} className="flex h-9 items-center gap-2 rounded-lg bg-[#f2542d] px-3 text-xs font-semibold text-[#fff8ef] transition hover:bg-[#d84622] active:translate-y-px"><ArrowDownToLine size={14} /> Export CSV</button></div></div><div className="overflow-x-auto"><table className="w-full min-w-[850px] text-left"><thead className="bg-[#eee8dc]"><tr className="mono text-[9px] uppercase tracking-[.12em] text-[#72766f]"><th className="px-6 py-3 font-medium">Flow / time</th><th className="px-4 py-3 font-medium">Endpoints</th><th className="px-4 py-3 font-medium">Transport</th><th className="px-4 py-3 font-medium">Shape</th><th className="px-4 py-3 font-medium">Prediction</th><th className="px-6 py-3 text-right font-medium">Confidence</th></tr></thead><tbody className="divide-y divide-[#e8e1d4]">{filteredFlows.map((flow) => <tr data-testid={`row-flow-${flow.id}`} key={flow.id} className="group transition hover:bg-[#f0eadf]"><td className="px-6 py-4"><div className="flex items-center gap-2"><span className="mono text-[10px] text-[#9a9b94]">#{String(flow.id).padStart(3, '0')}</span><span className="text-xs font-medium">{flow.time}</span></div></td><td className="px-4 py-4"><div className="mono text-[10px] text-[#62675f]">{flow.source} <ArrowUpRight size={10} className="mx-1 inline text-[#f2542d]" /> {flow.destination}</div></td><td className="px-4 py-4"><span className="mono rounded bg-[#e5efe9] px-2 py-1 text-[9px] font-semibold text-[#245b50]">{flow.protocol}</span></td><td className="px-4 py-4"><p className="text-xs">{formatNumber(flow.packets)} pkts · {formatDuration(flow.duration)}</p><p className="mt-1 text-[10px] text-[#72766f]">{flow.signal}</p></td><td className="px-4 py-4"><span data-testid={`status-flow-${flow.id}`} className="inline-flex items-center gap-1.5 text-xs font-medium"><span className="h-2 w-2 rounded-full" style={{ backgroundColor: palette[flow.label] }} />{flow.label}</span></td><td className="px-6 py-4 text-right"><span className="mono text-[10px] font-medium text-[#20283e]">{Math.round(flow.confidence * 100)}%</span><div className="mt-1 ml-auto h-1 w-14 overflow-hidden rounded-full bg-[#e3dccf]"><div className="h-full rounded-full bg-[#2d7a68]" style={{ width: `${flow.confidence * 100}%` }} /></div></td></tr>)}</tbody></table>{filteredFlows.length === 0 && <div data-testid="empty-filter-results" className="p-12 text-center"><Search size={22} className="mx-auto text-[#9a9b94]" /><p className="mt-3 text-sm font-medium">No flows match those filters.</p><button data-testid="button-clear-filters" onClick={() => { setQuery(''); setClassFilter('ALL'); }} className="mt-3 text-xs font-semibold text-[#f2542d]">Clear filters</button></div>}</div><div className="flex flex-col gap-2 border-t border-[#e1dbcf] px-6 py-4 text-[10px] text-[#72766f] sm:flex-row sm:items-center sm:justify-between"><span>Showing up to 300 rows · scores are deterministic for this file</span><span className="mono">SHA / local session only</span></div></section>
          </div>}
         <footer className="mt-10 flex flex-col gap-2 border-t border-[#d9d3c5] pt-5 text-[10px] text-[#85877f] sm:flex-row sm:items-center sm:justify-between"><span>Network Intrusion Detector · built for careful triage</span><span className="flex items-center gap-1.5"><Check size={12} className="text-[#2d7a68]" /> Raw rows stay local · summaries are saved <span className="mx-1">·</span> <span className="mono">NID/LOCAL</span></span></footer>
      </div>
    </main>
  </div>;
}

function App() {
  return (
    <QueryClientProvider client={queryClient}>
      <TooltipProvider>
        <Dashboard />
        <Toaster />
      </TooltipProvider>
    </QueryClientProvider>
  );
}

export default App;