/**
 * Typed bridge to the Rust commands. Everything here is a no-op in a plain
 * browser (the design preview), so the UI never fakes a forensic result.
 */

import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
export type { UnlistenFn };
import { open } from "@tauri-apps/plugin-dialog";

export const isDesktop = (): boolean =>
  typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;

export type ImageMeta = { path: string; name: string; size: number };
export type VolProbe = {
  path: string;
  version: string;
  sha256: string;
  supported: boolean;
  warning: string | null;
};
export type InfoRow = { key: string; value: string };

export type CaseRecord = {
  id: string;
  imagePath: string;
  imageName: string;
  imageSize: number;
  sha256: string;
  createdUtc: string;
  analyst: string;
  caseDir: string;
  status: string;
  volVersion: string | null;
  osName: string | null;
  osFamily: string | null;
};

export type CaseListItem = {
  id: string;
  imageName: string;
  imageSize: number;
  sha256: string;
  createdUtc: string;
  status: string;
  osName: string | null;
  osFamily: string | null;
  score: number | null;
  level: string | null;
};

export type PluginRun = {
  id: number;
  plugin: string;
  startedUtc: string;
  finishedUtc: string | null;
  exitCode: number | null;
  rows: number | null;
  durationMs: number | null;
  ok: boolean;
  /** True only when a typed parser produced rows for this plugin. */
  analyzed: boolean;
  rowsTruncated: boolean;
  keptRows: number | null;
  rawTruncated: boolean;
  error: string | null;
};

export type ProcRow = {
  pid: number;
  ppid: number;
  name: string;
  path: string | null;
  cmd: string | null;
  createdUtc: string | null;
  exitedUtc: string | null;
  depth: number;
  sourcePlugin: string | null;
  sourceLine: number | null;
};

export type NetRow = {
  owner: string;
  pid: number;
  proto: string;
  localAddr: string;
  localPort: number;
  foreignAddr: string;
  foreignPort: number;
  state: string;
  createdUtc: string | null;
  sourcePlugin: string | null;
  sourceLine: number | null;
};

export type TimelineRow = { utc: string; kind: string; label: string; source: string; tone: string };

export type MemRow = {
  pid: number;
  process: string;
  protection: string;
  startVpn: string;
  /** False on regions stored before their first bytes were checked. */
  headerRead: boolean;
  endVpn: string;
  sourcePlugin: string | null;
  sourceLine: number | null;
};

/** A rule match with the bytes that produced it. */
export type FindingRow = {
  kind: "proc" | "net" | "mem";
  pid: number;
  ruleId: string;
  tone: "danger" | "warn" | "review" | "info";
  state: string;
  weight: number;
  evidence: string;
  target: string | null;
  sourcePlugin: string | null;
  sourceLine: number | null;
  attackId: string | null;
  attackName: string | null;
  attackTactic: string | null;
};

export type AssessmentRow = {
  score: number;
  level: "high" | "sus" | "clean";
  matched: number;
  evaluatedUtc: string;
  rulesCount: number;
  warning: string | null;
};

export type RulesInfo = { path: string; count: number; warning: string | null };

export type ContradictionRow = {
  kind: string;
  pid: number;
  name: string;
  detail: string;
  source: string;
};

export type SearchHit = {
  kind: string;
  caseId: string;
  title: string;
  detail: string;
  pid: number | null;
};

export type CaseDetail = {
  record: CaseRecord;
  info: InfoRow[];
  runs: PluginRun[];
  procs: ProcRow[];
  net: NetRow[];
  timeline: TimelineRow[];
  mem: MemRow[];
  findings: FindingRow[];
  assessment: AssessmentRow | null;
  contradictions: ContradictionRow[];
};

export type SettingsSnapshot = {
  volPath: string;
  symbolsPath: string;
  offline: boolean;
  parallelism: string;
  caseDir: string;
  analyst: string;
};

const IMAGE_EXT = ["raw", "mem", "dmp", "vmem", "lime", "bin"];

/** Native picker; returns null in the browser preview. */
export async function pickImage(): Promise<ImageMeta | null> {
  if (!isDesktop()) return null;
  const picked = await open({
    multiple: false,
    directory: false,
    title: "VEXORA — memory image",
    filters: [
      { name: "Memory image", extensions: IMAGE_EXT },
      { name: "All files", extensions: ["*"] },
    ],
  });
  if (typeof picked !== "string") return null;
  return invoke<ImageMeta>("image_meta", { path: picked });
}

export async function pickFolder(title: string): Promise<string | null> {
  if (!isDesktop()) return null;
  const picked = await open({ multiple: false, directory: true, title });
  return typeof picked === "string" ? picked : null;
}

export const imageMeta = (path: string) => invoke<ImageMeta>("image_meta", { path });
export const hashImage = (path: string) => invoke<string>("hash_image", { path });
export const verifyImage = (caseId: string) => invoke<{ caseId: string; expected: string; computed: string; matches: boolean; size: number }>("verify_image_hash", { caseId });
/** Result of re-hashing the evidence image against the digest stored with the case. */
export type ImageVerdict = {
  state: "match" | "changed" | "missing" | "unreadable";
  storedSha256: string;
  currentSha256: string | null;
  storedSize: number;
  currentSize: number | null;
  durationMs: number;
  detail: string;
};

export const probeVol = (configured: string) => invoke<VolProbe>("probe_vol", { configured });
export const verifyCaseImage = (caseId: string) =>
  invoke<ImageVerdict>("verify_image", { caseId });

export type EngineIntegrity = {
  state: "verified" | "failed" | "pending" | "missing";
  checked: number;
  modified: string[];
  missing: string[];
  added: string[];
  detail: string;
};

export const engineIntegrity = () => invoke<EngineIntegrity>("engine_integrity");

export type SymbolPrep = {
  dir: string;
  files: number;
  bytes: number;
  kernel: string | null;
  cached: boolean;
  kernels: string[];
};

export type SymbolCache = { dir: string; files: number; bytes: number; kernels: string[] };

export const symbolsCache = (symbolsDir: string) =>
  invoke<SymbolCache>("symbols_cache", { symbolsDir });

export type PluginDiscovery = { installed: string[]; missing: string[]; unlisted: string[] };

export const discoverPlugins = (volPath: string) =>
  invoke<PluginDiscovery>("vol_plugins", { volPath });

/** Downloads this image's kernel symbols into a folder later runs reuse offline. */
export const prepareSymbols = (input: {
  image: string;
  volPath: string;
  symbolsDir: string;
  timeoutSecs?: number | null;
}) =>
  invoke<SymbolPrep>("prepare_symbols", {
    image: input.image,
    volPath: input.volPath,
    symbolsDir: input.symbolsDir,
    timeoutSecs: input.timeoutSecs ?? null,
  });
export const listCases = () => invoke<CaseListItem[]>("list_cases");
export const getCase = (id: string) => invoke<CaseDetail>("get_case", { id });
export const rulesInfo = () => invoke<RulesInfo>("rules_info");

export type ExportFormat = "json" | "docx" | "pdf" | "stix" | "misp";
export type ExportResult = { path: string; bytes: number; sha256: string; format: string };

export const exportReport = (input: {
  caseId: string;
  format: ExportFormat;
  template: string;
  includeTree: boolean;
  includeMitre: boolean;
  includeIoc: boolean;
  includeYara: boolean;
  includeFiles: boolean;
  verifyImage: boolean;
  reportLang?: string;
}) => invoke<ExportResult>("export_report", { input });

export type AuditChain = {
  ok: boolean;
  entries: number;
  head: string;
  brokenAt: number | null;
  checkedUtc: string;
};

export type SealReport = { name: string; size: number; sha256: string };

export type SealInfo = {
  sealed: boolean;
  sealedUtc: string | null;
  sealHash: string | null;
  chainOk: boolean;
  chainEntries: number;
  chainHead: string;
  brokenAt: number | null;
  reports: SealReport[];
  reportsMatch: boolean | null;
  sealHashMatches: boolean | null;
  reopenReason: string | null;
  /** Null on a seal made without a signature. */
  signature: string | null;
};

export type AuditCheckpoint = {
  version: number;
  exportedUtc: string;
  caseId: string;
  caseEntries: number;
  caseHead: string;
  globalEntries: number;
  globalHead: string;
  path: string;
  signature: string;
  publicKey: string;
};

export type PackageResult = {
  path: string;
  bytes: number;
  sha256: string;
  files: number;
  sealed: boolean;
  createdUtc: string;
  chainHead: string;
};

export const auditChain = () => invoke<AuditChain>("audit_chain");
export const sealState = (caseId: string) => invoke<SealInfo>("seal_state", { caseId });
export const sealCase = (caseId: string, signed: boolean) =>
  invoke<SealInfo>("seal_case", { caseId, signed });
export const reopenCase = (caseId: string, reason: string) =>
  invoke<SealInfo>("reopen_case", { caseId, reason });
export const exportPackage = (caseId: string) => invoke<PackageResult>("export_package", { caseId });
export const exportAuditCheckpoint = (caseId: string) =>
  invoke<AuditCheckpoint>("export_audit_checkpoint_cmd", { caseId });

export type PackageVerifyFile = {
  path: string;
  sizeOk: boolean;
  hashOk: boolean;
  expectedSize: number;
  actualSize: number;
  expectedSha256: string;
  actualSha256: string;
};

export type PackageCheck = {
  name: string;
  ok: boolean;
  detail: string;
};

export type PackageVerifyResult = {
  ok: boolean;
  manifestOk: boolean;
  chainOk: boolean;
  sealOk: boolean;
  signatureOk: boolean;
  /** Sealed without a signature: consistent, but anyone could recompute it. */
  unsigned: boolean;
  files: PackageVerifyFile[];
  missing: string[];
  extra: string[];
  checks: PackageCheck[];
  message: string;
};

export type RestoreResult = {
  caseId: string;
  caseDir: string;
  files: number;
  verified: boolean;
};

export const verifyPackage = (path: string) => invoke<PackageVerifyResult>("verify_package_cmd", { path });
export const restorePackage = (path: string) => invoke<RestoreResult>("restore_package_cmd", { path });

export async function pickPackage(): Promise<string | null> {
  if (!isDesktop()) return null;
  const picked = await open({
    multiple: false,
    directory: false,
    title: "VEXORA — case package",
    filters: [{ name: "Case package", extensions: ["zip"] }, { name: "All files", extensions: ["*"] }],
  });
  return typeof picked === "string" ? picked : null;
}

export type NoteRow = {
  id: number;
  caseId: string;
  targetKind: string;
  targetId: string | null;
  text: string;
  tag: string | null;
  status: string;
  createdUtc: string;
};

export const addNote = (input: {
  caseId: string;
  targetKind: string;
  targetId?: string | null;
  text: string;
  tag?: string | null;
  status: string;
}) => invoke<number>("add_note", { input });
export const listNotes = (caseId: string) => invoke<NoteRow[]>("list_notes", { caseId });
export const setNoteStatus = (id: number, status: string) => invoke<void>("set_note_status", { id, status });
export const deleteNote = (id: number) => invoke<void>("delete_note", { id });

export const detectContradictions = (caseId: string) =>
  invoke<ContradictionRow[]>("detect_contradictions", { caseId });
export const globalSearch = (query: string, limit?: number) =>
  invoke<SearchHit[]>("global_search", { query, limit });

export const readRawOutput = (caseId: string, plugin: string) =>
  invoke<string>("read_raw_output", { caseId, plugin });

export type GraphNode = {
  id: string;
  kind: string;
  label: string;
  detail: string;
  pid: number | null;
};

export type GraphEdge = {
  from: string;
  to: string;
  kind: string;
  verified: boolean;
  evidence: string;
  sourcePlugin: string | null;
  sourceLine: number | null;
};

export type GraphData = {
  nodes: GraphNode[];
  edges: GraphEdge[];
};

export const fetchGraph = (caseId: string) =>
  invoke<GraphData>("graph_data", { caseId });

export type DiffItem = {
  key: string;
  label: string;
  detail: string;
  status: "added" | "removed" | "changed";
  baselinePid: number | null;
  targetPid: number | null;
  baselineValue: string | null;
  targetValue: string | null;
};

export type CompareResult = {
  baselineCaseId: string;
  targetCaseId: string;
  baselineImage: string;
  targetImage: string;
  processes: DiffItem[];
  connections: DiffItem[];
  tasks: DiffItem[];
};

export const compareCases = (baselineCaseId: string, targetCaseId: string) =>
  invoke<CompareResult>("compare_cases", { baselineCaseId, targetCaseId });

export type IocHit = {
  ioc: string;
  iocType: string;
  caseId: string;
  kind: string;
  title: string;
  detail: string;
  pid: number | null;
  sourcePlugin: string | null;
  sourceLine: number | null;
};

export type IocSearchResult = {
  iocs: string[];
  hits: IocHit[];
  casesScanned: number;
  truncated: boolean;
  hashedFiles: number;
  note: string;
};

export const iocSearch = (caseIds: string[], iocsText: string) =>
  invoke<IocSearchResult>("ioc_search", { caseIds, iocsText });

export type FlagHit = {
  source: string;
  path: string;
  offset: number;
  encoding: string;
  value: string;
  context: string;
  scannedUtc?: string;
};

export type FlagScanResult = {
  hits: FlagHit[];
  scannedBytes: number;
  scannedFiles: number;
  truncated: boolean;
  cancelled: boolean;
  saved: number;
  saveError: string | null;
  note: string;
};

export type FlagProgress = {
  stage: string;
  path: string;
  percent: number;
  bytes: number;
  total: number;
  hits: number;
};

export type FlagScanInput = {
  caseId: string;
  keywords: string[];
  includeDumps?: boolean;
  includeUtf16?: boolean;
  maxHits?: number | null;
  minLen?: number | null;
};

export const flagScan = (input: FlagScanInput) =>
  invoke<FlagScanResult>("flag_scan", { input });

export const stopFlagScan = () => invoke<void>("stop_flag_scan");

export const flagHits = (caseId: string) =>
  invoke<FlagHit[]>("flag_hits", { caseId });

export const flagExportCsv = (hits: FlagHit[], path: string) =>
  invoke<number>("flag_export_csv", { hits, path });

export function onFlagProgress(cb: (p: FlagProgress) => void): Promise<UnlistenFn> {
  if (!isDesktop()) return Promise.resolve(() => {});
  return listen<FlagProgress>("fs://flags", (event) => cb(event.payload));
}

export const iocExportCsv = (hits: IocHit[], path: string) =>
  invoke<number>("ioc_export_csv", { hits, path });

export const readTextFile = (path: string) => invoke<string>("read_text_file", { path });

export type YaraStatus = { available: boolean; reason: string; raw: string };

export const yaraStatus = (volPath: string) => invoke<YaraStatus>("yara_status", { volPath });

export type YaraScanInput = {
  caseId: string;
  plugin: string;
  rulesPath: string;
  volPath: string;
  symbolsPath: string;
  offline: boolean;
  parallelism: string;
  timeoutSecs?: number | null;
};

export type YaraRuleCount = { rule: string; plugin: string; count: number };

export type YaraScanResult = {
  plugin: string;
  rulesPath: string;
  rows: Record<string, unknown>[];
  rawPath: string;
  rulesSha256: string;
  stored: number;
  truncated: boolean;
  counts: YaraRuleCount[];
  note: string;
};

export const yaraScan = (input: YaraScanInput) => invoke<YaraScanResult>("yara_scan", { input });

export type YaraFileScanInput = {
  caseId: string;
  rulesPath: string;
  root: string;
  volPath: string;
  paths?: string[] | null;
  maxFiles?: number | null;
};

export type YaraFileMatch = {
  rule: string;
  namespace: string | null;
  tags: string[];
  path: string;
  rel: string;
};

export type EnrichmentHit = {
  provider: string;
  hash: string;
  status: string;
  verdict: string;
  detail: string;
  cached: boolean;
  fetchedUtc: string;
};

export type EnrichmentResult = {
  provider: string;
  hits: EnrichmentHit[];
  queried: number;
  cached: number;
  rateLimited: boolean;
  note: string;
};

export type EnrichmentKeysStatus = { virustotal: boolean; malwarebazaar: boolean; hashlookup: boolean };

export const enrichmentLookup = (input: {
  caseId: string;
  provider: string;
  hashes: string[];
  refresh?: boolean;
}) => invoke<EnrichmentResult>("enrichment_lookup", { input });

export const enrichmentKeysStatus = () => invoke<EnrichmentKeysStatus>("enrichment_keys_status");

export const setEnrichmentKey = (provider: string, key: string) =>
  invoke<void>("set_enrichment_key", { provider, key });

export type YaraFileScanResult = {
  matches: YaraFileMatch[];
  scanned: number;
  skipped: number;
  stored: number;
  truncated: boolean;
  rulesPath: string;
  rulesSha256: string;
  note: string;
};

export const yaraScanFiles = (input: YaraFileScanInput) =>
  invoke<YaraFileScanResult>("yara_scan_files", { input });

export type YaraMatchRow = {
  rule: string;
  component: string | null;
  target: string | null;
  pid: number | null;
  offset: string | null;
  value: string | null;
  plugin: string;
  rulesPath: string;
  rulesSha256: string;
  scannedUtc: string;
};

export type YaraStored = {
  rows: YaraMatchRow[];
  counts: YaraRuleCount[];
  total: number;
};

export const yaraMatches = (caseId: string, limit?: number) =>
  invoke<YaraStored>("yara_matches", { caseId, limit });

/** One rule after folding every scanner that matched it into a single line. */
export type MergedYaraRule = {
  rule: string;
  confidence: "high" | "medium" | "low";
  plugins: string[];
  matches: number;
  processes: number;
  offsets: number;
  sampleTarget: string | null;
  reason: string;
};

export type YaraMerged = { rules: MergedYaraRule[]; total: number; note: string };

export const yaraMerged = (caseId: string, limit?: number) =>
  invoke<YaraMerged>("yara_merged", { caseId, limit });

/** Rows written, matches the case holds, and whether the export cap was hit. */
export type YaraExport = { rows: number; total: number; truncated: boolean };

export const yaraExportCsv = (caseId: string, path: string) =>
  invoke<YaraExport>("yara_export_csv", { caseId, path });

export type YaraProgress = { caseId: string; plugin: string; percent: number; line: string };

export function onYaraProgress(cb: (p: YaraProgress) => void): Promise<UnlistenFn> {
  return listen<YaraProgress>("fs://yara", (event) => cb(event.payload));
}

export type FileHashRow = {
  name: string;
  path: string;
  size: number;
  sha256: string;
  dumpedUtc: string;
};

export type DumpFilesInput = {
  caseId: string;
  volPath: string;
  symbolsPath: string;
  offline: boolean;
  parallelism: string;
  pid?: number | null;
  filter?: string | null;
  timeoutSecs?: number | null;
};

export type DumpFilesResult = {
  dir: string;
  files: number;
  bytes: number;
  skipped: number;
  rows: FileHashRow[];
  note: string;
};

export const dumpFiles = (input: DumpFilesInput) =>
  invoke<DumpFilesResult>("dump_files", { input });

export type CaseStorage = {
  caseDir: string;
  rawBytes: number;
  dumpBytes: number;
  reportsBytes: number;
  totalBytes: number;
  dumpFiles: number;
  yaraMatches: number;
  fileHashes: number;
};

export const caseStorage = (caseId: string) => invoke<CaseStorage>("case_storage", { caseId });
export const clearDumps = (caseId: string) => invoke<CaseStorage>("clear_dumps", { caseId });
export const deleteCase = (caseId: string, confirmId: string) =>
  invoke<void>("delete_case", { caseId, confirmId });

export type CreateCaseInput = {
  imagePath: string;
  sha256: string;
  caseDir: string;
  analyst: string;
  volVersion: string | null;
};

export const createCase = (input: CreateCaseInput) => invoke<CaseRecord>("create_case", { input });

export type RunInput = {
  caseId: string;
  plugin: string;
  volPath: string;
  symbolsPath: string;
  offline: boolean;
  parallelism: string;
  timeoutSecs?: number | null;
};

export const runInfo = (input: RunInput) => invoke<CaseDetail>("run_info", { input });

export type DetectOsInput = {
  caseId?: string | null;
  volPath: string;
  imagePath: string;
  offline: boolean;
  symbolsPath: string;
  parallelism?: string;
  timeoutSecs?: number | null;
};

export type OsDetection = {
  family: string;
  banner: string;
  supported: boolean;
};

export const detectOs = (input: DetectOsInput) => invoke<OsDetection>("detect_os", { input });

export const auditNote = (caseId: string, action: string, detail: string) =>
  invoke<void>("audit_note", { caseId, action, detail });

export type ScanInput = {
  caseId: string;
  plugins: string[];
  volPath: string;
  symbolsPath: string;
  offline: boolean;
  parallelism: string;
  timeoutSecs?: number | null;
  /** Skip plugins that already succeeded; an empty list reuses the saved plan. */
  resume?: boolean;
};

export const runScan = (input: ScanInput) => invoke<CaseDetail>("run_scan", { input });

/** Average cost of a plugin on this machine, from the runs that finished. */
export type PluginTiming = { plugin: string; secs: number; samples: number };

export type ScanEstimate = {
  totalSecs: number;
  samples: number;
  perPlugin: PluginTiming[];
  unknown: string[];
};

export const scanEstimate = (plugins: string[]) =>
  invoke<ScanEstimate>("scan_estimate", { plugins });

/** One investigation question, answered from the stored case data. */
export type Question = {
  id: string;
  prompt: string;
  /** "usual": only findings of an ordinary kind, listed but asking for nothing. */
  status: "flagged" | "usual" | "clear" | "unknown";
  answer: string;
  evidence: string[];
  pids: number[];
  needs: string;
};

export const investigationQuestions = (caseId: string) =>
  invoke<Question[]>("investigation_questions", { caseId });

export type InjectionRegion = {
  start: string;
  end: string;
  protection: string;
  sizeBytes: number | null;
  execWrite: boolean;
};

export type InjectionProcess = {
  pid: number;
  process: string;
  score: number;
  verdict: string;
  reasons: string[];
  regions: InjectionRegion[];
  peers: string[];
};

export type LabReport = { processes: InjectionProcess[]; regions: number; note: string };

export const injectionLab = (caseId: string) => invoke<LabReport>("injection_lab", { caseId });

export type EvtxRow = {
  utc: string;
  provider: string;
  eventId: string;
  channel: string;
  computer: string;
  pid: number | null;
  process: string | null;
  verdict: "matched" | "before-process" | "no-process";
  source: string;
};

export type EvtxLedger = { rows: EvtxRow[]; total: number };

export type EvtxImport = {
  imported: number;
  linked: number;
  beforeProcess: number;
  source: string;
  durationMs: number;
};

export const importEvtx = (input: { caseId: string; path: string; limit?: number }) =>
  invoke<EvtxImport>("import_evtx", { input });

export const evtxEvents = (caseId: string, limit?: number) =>
  invoke<EvtxLedger>("evtx_events", { caseId, limit });
export const stopScan = (caseId?: string) =>
  invoke<void>("stop_scan", { caseId: caseId ?? null });

export type PersistenceFinding = {
  os: string;
  kind: string;
  path: string;
  detail: string;
  mitre: string | null;
  confidence: "confirmed" | "suspicious" | "benign";
  sha256: string | null;
  sourcePid: number | null;
  sourceProcess: string | null;
};

export const analyzePersistence = (root: string, caseId?: string | null) =>
  invoke<PersistenceFinding[]>("analyze_persistence", { root, caseId: caseId ?? null });

export type ScanProgress = {
  caseId: string;
  plugin: string;
  index: number;
  done: number;
  total: number;
  state: string;
  etaSeconds?: number | null;
  percent?: number | null;
  skipped?: number;
};

export function onScanProgress(cb: (p: ScanProgress) => void): Promise<UnlistenFn> {
  return listen<ScanProgress>("fs://scan", (event) => cb(event.payload));
}

export type HashProgress = { done: number; total: number; percent: number };

export type UpdateInfo = {
  version: string;
  notes: string;
  date: string | null;
};

export const checkUpdate = (): Promise<UpdateInfo | null> =>
  invoke<UpdateInfo | null>("check_update");

export const installUpdate = (): Promise<void> => invoke<void>("install_update");

export function onHashProgress(cb: (p: HashProgress) => void): Promise<UnlistenFn> {
  // Outside the Tauri shell there is no event bridge; subscribing would only
  // throw into the console of the plain browser preview.
  if (!isDesktop()) return Promise.resolve(() => {});
  return listen<HashProgress>("fs://hash", (event) => cb(event.payload));
}
