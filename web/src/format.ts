// Zaman ve metin biçimleri (Türkçe, Europe/Istanbul).

const TZ = "Europe/Istanbul";

const dateTime = new Intl.DateTimeFormat("tr-TR", {
  timeZone: TZ,
  day: "2-digit",
  month: "2-digit",
  year: "numeric",
  hour: "2-digit",
  minute: "2-digit",
  second: "2-digit",
});

const timeOnly = new Intl.DateTimeFormat("tr-TR", {
  timeZone: TZ,
  hour: "2-digit",
  minute: "2-digit",
  second: "2-digit",
});

export function fmtDateTime(s: string | Date): string {
  return dateTime.format(typeof s === "string" ? new Date(s) : s);
}

export function fmtTime(s: string): string {
  const d = new Date(s);
  return timeOnly.format(d) + "." + String(d.getMilliseconds()).padStart(3, "0");
}

const rtf = new Intl.RelativeTimeFormat("tr", { numeric: "auto" });

export function fmtRelative(s: string, now = Date.now()): string {
  const sec = Math.round((new Date(s).getTime() - now) / 1000);
  const abs = Math.abs(sec);
  if (abs < 60) return rtf.format(sec, "second");
  if (abs < 3600) return rtf.format(Math.round(sec / 60), "minute");
  if (abs < 86400) return rtf.format(Math.round(sec / 3600), "hour");
  return rtf.format(Math.round(sec / 86400), "day");
}

// datetime-local girdisi (İstanbul saati) <-> ISO.
export function toLocalInput(d: Date): string {
  const parts = new Intl.DateTimeFormat("sv-SE", {
    timeZone: TZ,
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
  }).format(d);
  return parts.replace(" ", "T");
}

export function fromLocalInput(v: string): string {
  // Türkiye 2016'dan beri sabit UTC+3.
  return v ? new Date(v + ":00+03:00").toISOString() : "";
}

export const selectorTypes: Record<string, string> = {
  user: "Kullanıcı",
  group: "Grup",
  ip: "IP",
  subnet: "Subnet",
};

// Cümle içindeki tür adları ("grup IT", "IP 10.1.2.3"). Türkçe küçük harfe
// çevirmek "IP"yi "ıp" yapar; bu yüzden ayrı tablo.
export const selectorTypesInline: Record<string, string> = {
  user: "kullanıcı",
  group: "grup",
  ip: "IP",
  subnet: "subnet",
};

// selectorText "group:Destek_Bilgi" → "grup Destek_Bilgi" (log ve simülasyondaki
// eşleşen seçici).
export function selectorText(s: string): string {
  const i = s.indexOf(":");
  if (i < 0) return s;
  const t = s.slice(0, i);
  return `${selectorTypesInline[t] ?? t} ${s.slice(i + 1)}`;
}

// selectorKey seçicinin karşılaştırma anahtarıdır (sunucudaki
// policy.SelectorKey'in yaklaşığı; yalnızca uyarı için): ad büyük/küçük harf
// duyarsız, kullanıcıda alan adı atılır, ip /32 subnet'le aynıdır.
export function selectorKey(s: { type: string; selector: string; sid?: string }): string {
  const v = s.selector.trim().toLowerCase();
  switch (s.type) {
    case "ip":
      return `net|${v}/${v.includes(":") ? 128 : 32}`;
    case "subnet":
      return `net|${v}`;
    case "user":
      return s.sid ? `user|sid|${s.sid.toUpperCase()}` : `user|${v.replace(/^.*\\/, "").replace(/@.*$/, "")}`;
    default:
      return s.sid ? `group|sid|${s.sid.toUpperCase()}` : `group|${v}`;
  }
}


export const reasonText: Record<string, string> = {
  locked_network: "Kilitli ağ kuralı",
  user: "Kullanıcı kuralı",
  group: "Grup kuralı",
  network: "Ağ kuralı",
  default: "Varsayılan politika",
  exempt: "Muaf domain",
  forwarded: "Koşullu yönlendirme",
};

export const dayNames: [string, string][] = [
  ["pzt", "Pzt"],
  ["sal", "Sal"],
  ["çar", "Çar"],
  ["per", "Per"],
  ["cum", "Cum"],
  ["cmt", "Cmt"],
  ["paz", "Paz"],
];

type Schedule = { days?: string[]; start?: string; end?: string };

export function scheduleText(s: Schedule | null): string {
  if (!s) return "";
  const days = s.days?.length
    ? s.days.map((d) => dayNames.find(([k]) => k === d)?.[1] ?? d).join(", ")
    : "Her gün";
  return `${days} ${s.start || "00:00"}–${s.end || "24:00"}`;
}

export const permText: Record<string, string> = {
  manage: "Yönetici",
  view: "İzleyici",
  logs: "Log görüntüleyici",
};

export const blockResponseText: Record<string, string> = {
  nxdomain: "NXDOMAIN",
  zero_ip: "0.0.0.0 / ::",
  block_page: "Engelleme sayfası",
  "": "Politikaya göre",
};

export function intervalText(sec: number): string {
  if (sec % 86400 === 0) return `${sec / 86400} gün`;
  if (sec % 3600 === 0) return `${sec / 3600} saat`;
  return `${Math.round(sec / 60)} dk`;
}

const num = new Intl.NumberFormat("tr-TR");

export function fmtNum(n: number): string {
  return num.format(n);
}

export function fmtPct(part: number, whole: number): string {
  if (!whole) return "%0";
  return "%" + (Math.round((1000 * part) / whole) / 10).toLocaleString("tr-TR");
}

export function fmtBytes(n: number): string {
  if (n >= 1 << 30) return (n / (1 << 30)).toLocaleString("tr-TR", { maximumFractionDigits: 1 }) + " GB";
  if (n >= 1 << 20) return (n / (1 << 20)).toLocaleString("tr-TR", { maximumFractionDigits: 1 }) + " MB";
  return Math.round(n / 1024).toLocaleString("tr-TR") + " KB";
}

// Dashboard ve raporların hazır zaman aralıkları.
export const ranges: [string, string][] = [
  ["24h", "Son 24 saat"],
  ["7d", "Son 7 gün"],
  ["30d", "Son 30 gün"],
  ["90d", "Son 90 gün"],
];

const hourFmt = new Intl.DateTimeFormat("tr-TR", { timeZone: TZ, hour: "2-digit", minute: "2-digit" });
const dayFmt = new Intl.DateTimeFormat("tr-TR", { timeZone: TZ, day: "2-digit", month: "2-digit" });

export function fmtBucket(s: string, bucket: "hour" | "day"): string {
  const d = new Date(s);
  return bucket === "hour" ? hourFmt.format(d) : dayFmt.format(d);
}

export const weekdayNames = ["Pazar", "Pazartesi", "Salı", "Çarşamba", "Perşembe", "Cuma", "Cumartesi"];

// clientAddr log satırının istemci adresini kaynak port ve protokolle yazar
// ("10.1.2.3:51234 (udp)", IPv6: "[2001:db8::1]:51234 (tcp)"); portu
// olmayan eski satırlarda yalnızca IP.
export function clientAddr(r: { client_ip: string; src_port?: number; proto?: string }): string {
  if (!r.src_port) return r.client_ip;
  const host = r.client_ip.includes(":") ? `[${r.client_ip}]` : r.client_ip;
  return `${host}:${r.src_port}` + (r.proto ? ` (${r.proto})` : "");
}

// rowCategories sorgu logu listesinin kategori hücresini hazırlar. main
// engelleyen kategoridir (yalnızca engelde; custom-blacklist,
// not-allowlisted gibi özel değerler dahil). extra adın diğer kategorileridir
// (izinli satırda hepsi); en fazla max tanesi gösterilir, kalanı more'dadır.
export function rowCategories(
  r: { action: string; category: string; categories?: string[] | null },
  max = 3,
): { main: string; extra: string[]; more: number } {
  const main = r.action === "block" ? r.category : "";
  const rest = (r.categories ?? []).filter((c) => c !== main);
  return { main, extra: rest.slice(0, max), more: Math.max(0, rest.length - max) };
}

// personText kullanıcının gösterimidir: RADIUS kişisinde "Ad Soyad
// (*******1234)" (API kullanıcı adını maskeli gönderir), diğerlerinde
// kullanıcı adı.
export function personText(r: { username?: string; display_name?: string }): string {
  const u = r.username ?? "";
  return r.display_name ? `${r.display_name} (${u})` : u;
}

// sourceText oturum kaynağının adıdır.
export function sourceText(s: string): string {
  return s === "heartbeat" ? "Kerberos" : s === "radius" ? "RADIUS" : s;
}
