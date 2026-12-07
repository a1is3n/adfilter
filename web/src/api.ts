// REST API istemcisi. Kimlik çerezle gider (HttpOnly; JS okuyamaz); durum
// değiştiren isteklere oturumun CSRF token'ı eklenir.

export class ApiError extends Error {
  constructor(
    public status: number,
    message: string,
  ) {
    super(message);
  }
}

let csrfToken = "";
let onUnauthorized: () => void = () => {};

export function setCsrfToken(t: string) {
  csrfToken = t;
}

export function setUnauthorizedHandler(fn: () => void) {
  onUnauthorized = fn;
}

export interface Response<T> {
  data: T;
  etag: string | null;
}

export async function request<T>(
  method: string,
  path: string,
  body?: unknown,
  headers: Record<string, string> = {},
): Promise<Response<T>> {
  const h: Record<string, string> = { Accept: "application/json", ...headers };
  if (body !== undefined) h["Content-Type"] = "application/json";
  if (method !== "GET" && csrfToken) h["X-CSRF-Token"] = csrfToken;
  const res = await fetch(path, {
    method,
    headers: h,
    body: body === undefined ? undefined : JSON.stringify(body),
    credentials: "same-origin",
  });
  if (res.status === 401 && !path.startsWith("/api/auth/")) {
    onUnauthorized();
  }
  if (!res.ok) {
    let msg = res.statusText;
    try {
      const j = await res.json();
      if (j?.error) msg = j.error;
    } catch {
      /* gövde JSON değil */
    }
    throw new ApiError(res.status, msg);
  }
  // 204/202 gibi gövdesiz başarılı cevaplarda JSON okunmaz.
  const text = res.status === 204 ? "" : await res.text();
  const data = (text ? JSON.parse(text) : undefined) as T;
  return { data, etag: res.headers.get("ETag") };
}

export const api = {
  get: <T>(path: string) => request<T>("GET", path).then((r) => r.data),
  post: <T>(path: string, body?: unknown) => request<T>("POST", path, body ?? {}).then((r) => r.data),
  put: <T>(path: string, body: unknown, etag?: string | null) =>
    request<T>("PUT", path, body, etag ? { "If-Match": etag } : {}).then((r) => r.data),
  patch: <T>(path: string, body: unknown) => request<T>("PATCH", path, body).then((r) => r.data),
  del: (path: string) => request<void>("DELETE", path).then(() => undefined),
};

// ---- tipler (API'nin JSON biçimleri) ----

export type Perm = "view" | "manage" | "logs";

export interface Me {
  username: string;
  display_name: string;
  permissions: Perm[];
  csrf_token: string;
  method: "form" | "sso";
  expires_at: string;
  idle_timeout_seconds: number;
}

export interface Group {
  sid?: string;
  name: string;
}

export interface Schedule {
  days?: string[];
  start?: string;
  end?: string;
}

export type SelectorType = "user" | "group" | "ip" | "subnet";

export interface RuleSelector {
  type: SelectorType;
  selector: string;
  sid: string;
  // Aynı seçicinin (aynı kişi, grup veya ağ) geçtiği diğer kurallar; uyarı içindir.
  also_in?: number[];
}

export interface Rule {
  id: number;
  // Temsilci seçici (ilk; kilitli kuralda ilk ip/subnet); eski istemciler için.
  type: SelectorType;
  selector: string;
  sid: string;
  selectors: RuleSelector[];
  policy_id: number;
  priority: number;
  locked: boolean;
  enabled: boolean;
  schedule: Schedule | null; // ilk aralık (eski istemciler için)
  schedules: Schedule[]; // herhangi biri tutarsa kural etkin; boş => her zaman
  comment: string;
  version: number;
}

export type BlockResponse = "nxdomain" | "zero_ip" | "block_page";

export interface Policy {
  id: number;
  name: string;
  blocked_categories: string[];
  // Merkezi listenin bu politikaya uygulanan etkin girdileri (salt okunur).
  whitelist: string[];
  blacklist: string[];
  safesearch: boolean;
  allowlist_only: boolean;
  is_default?: boolean;
  block_response: BlockResponse;
  version: number;
}

export type ListKind = "allow" | "block";
export type ListScope = "all" | "all_except_allowlist_only" | "policies";

export interface ListEntry {
  id: number;
  kind: ListKind;
  domain: string;
  scope: ListScope;
  policy_ids: number[];
  scope_text: string;
  note: string;
  created_by: string;
  expires_at: string | null;
  expired: boolean;
  version: number;
  created_at: string;
  updated_at: string;
}

export interface Category {
  id: number;
  name: string;
  description: string;
  builtin: boolean;
  sha256: string;
  domain_count: number;
  block_response: "" | BlockResponse;
  list_updated_at: string | null;
  version: number;
}

export interface Source {
  id: number;
  category_id: number;
  category: string;
  kind: "ut1" | "hagezi" | "url";
  url: string;
  interval_seconds: number;
  enabled: boolean;
  status: "new" | "ok" | "error" | "pending";
  last_attempt_at: string | null;
  last_success_at: string | null;
  last_error: string;
  domain_count: number;
  pending_count: number;
  pending_reason: string;
  version: number;
}

export interface Session {
  ip: string;
  username: string;
  user_sid: string;
  groups: Group[] | null;
  source: string;
  last_seen: string;
  expires_at: string;
  policy_id: number;
  policy_name: string;
  rule_id: number;
  reason: string;
  display_name?: string; // RADIUS kişisi: ad soyad (username maskeli)
  person?: number; // RADIUS kişi numarası (tam kullanıcı adı: /api/v1/people/{id})
}

export interface LogRow {
  ts: string;
  node: string;
  client_ip: string;
  src_port: number; // istemcinin kaynak portu; eski satırlarda 0
  proto: string; // udp, tcp; eski satırlarda boş
  username: string;
  grp: string;
  qname: string;
  qtype: string;
  action: "allow" | "block";
  reason: string;
  match_kind: string;
  matched: string;
  cname: string;
  upstream?: string;
  category: string; // engelleyen kategori
  categories: string[] | null; // adın bulunduğu tüm kategoriler (izinli sorguda da)
  rule_id: number;
  selector: string; // kuralın eşleşen seçicisi ("group:IT"); eski satırlarda boş
  list_entry: number;
  policy_id: number;
  rcode: string;
  latency_ms: number;
  display_name?: string; // RADIUS kişisi: ad soyad (username maskeli)
  person?: number;
}

export interface SimResult {
  domain: string;
  exempt: boolean;
  exempt_match?: string;
  forwarded?: string[];
  action: "allow" | "block";
  rule_id: number;
  selector?: string; // kuralın eşleşen seçicisi ("group:IT")
  schedule_range?: Schedule; // kural birden çok aralık taşıyorsa o an tutan
  policy: { id: number; name: string } | null;
  reason_code?: string;
  reason?: string;
  match_kind?: string;
  category?: string;
  matched?: string;
  list_entry?: { id: number; scope: string };
  block_response?: string;
  explanation: string;
  session: { source: "simulated" | "active" | "none"; username?: string; groups?: Group[]; display_name?: string; person?: number };
  note: string;
}

export interface RoleGroup {
  sid: string;
  name: string;
}

export interface Settings {
  version: number;
  admin_tokens_enabled: boolean | null;
  log_retention_days: number;
  log_summary_retention_days: number;
  block_page_contact: string;
  block_page_ipv4: string;
  block_page_ipv6: string;
  default_policy: number;
  timezone: string;
  block_ttl: number | null;
  exempt_domains: string[] | null;
  log_exempt: boolean;
  session_ttl_seconds: number;
  shared_hosts: string[] | null;
  forwarders: Forwarder[] | null;
  upstreams: string[] | null;
  system_forwarders?: string[];
  [key: string]: unknown;
}

export interface Forwarder {
  domain: string;
  servers: string[];
}

export interface RolesView {
  roles: { admins: RoleGroup[]; viewers: RoleGroup[]; log_viewers: RoleGroup[] };
  unresolved: string[];
  source: string;
}

export interface AuditEntry {
  id: number;
  ts: string;
  actor: string;
  action: string;
  entity: string;
  entity_key: string;
  before?: unknown;
  after?: unknown;
  remote_addr: string;
}

// ---- dashboard, raporlar, sistem durumu, bildirimler ----

export interface Totals {
  total: number;
  blocked: number;
  avg_latency_ms: number;
  users: number;
  clients: number;
}

export interface Point {
  t: string;
  total: number;
  blocked: number;
}

export interface CategoryCount {
  category: string;
  blocked: number;
  users: number;
  clients: number;
}

export interface DomainCount {
  domain: string;
  category: string;
  blocked: number;
  users: number;
  clients: number;
}

export interface GroupCount {
  group: string;
  total: number;
  blocked: number;
  blocked_pct: number;
  users: number;
  top_category: string;
}

export interface UserCount {
  username: string;
  group: string;
  total: number;
  blocked: number;
  blocked_pct: number;
  clients: number;
  top_category: string;
  display_name?: string;
  person?: number;
}

export interface Dashboard {
  from: string;
  to: string;
  timezone: string;
  bucket: "hour" | "day";
  totals: Totals;
  series: Point[];
  categories: CategoryCount[];
  top_blocked: DomainCount[];
  top_users?: UserCount[]; // yalnızca logs yetkisi
}

export interface Alert {
  key: string;
  kind: string;
  severity: "warning" | "critical" | "info";
  title: string;
  detail: string;
  first_seen: string;
  last_seen: string;
  notified_at: string | null;
  resolved_at: string | null;
}

export interface LogStatus {
  queue_len: number;
  queue_cap: number;
  spool_enabled: boolean;
  spool_bytes: number;
  spool_max: number;
  dropped: number;
  writing: boolean;
  last_error?: string;
  last_error_at?: string;
  last_ok_at?: string;
}

export interface Episode {
  start: string;
  end?: string;
  loaded?: string[];
  missing?: string[];
}

export interface NodeStatus {
  id: number;
  name: string;
  connected: boolean;
  streams: number;
  last_seen_at: string | null;
  last_addr: string;
  last_version: number;
  report_stale: boolean;
  report: {
    received_at: string;
    report: {
      node: string;
      version: number;
      started_at: string;
      emergency?: Episode[];
      missing_lists: number;
      log?: LogStatus;
      gelf_dropped: number;
    };
  } | null;
}

export interface CertStatus {
  name: string;
  subject: string;
  not_after?: string;
  days_left: number;
  error?: string;
}

export interface SystemStatus {
  generated_at: string;
  started_at: string;
  state_version: number;
  active_sessions: number;
  nodes: NodeStatus[];
  directory: {
    url: string;
    ok: boolean;
    error?: string;
    last_ok?: string;
    last_error?: string;
    cert_not_after?: string;
    keytab_kvno: number;
    ad_kvno: number;
    keytab_error?: string;
    decrypt_failures_10m: number;
  } | null;
  sources: (Source & { fail_count: number })[];
  clickhouse: { configured: boolean; ok: boolean; error?: string };
  certificates: CertStatus[];
  gelf: { address: string; tls: boolean; dropped: number };
  alerts: Alert[];
}

export interface Notify {
  smtp: { host: string; port: number; security: "starttls" | "tls" | "none"; username: string; from: string };
  smtp_password_set: boolean;
  smtp_password_error?: string;
  alerts_enabled: boolean;
  alert_recipients: string[];
  report: {
    enabled: boolean;
    recipients: string[];
    period: "weekly" | "daily";
    weekday: number;
    hour: number;
    include_users: boolean;
    top_n: number;
  };
  report_last_sent: string | null;
  version: number;
}

// RADIUS kişisi (GET /api/v1/people/{id}; logs yetkisi, audit'e yazılır).
export interface Person {
  id: number;
  username: string;
  display_name: string;
  groups: string[];
  last_seen: string;
}
