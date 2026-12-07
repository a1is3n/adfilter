import { useCallback, useEffect, useState } from "react";
import { api, request, type Forwarder, type Policy, type RolesView, type Settings } from "../api";
import { ErrorBox, Field, PageHeader, Spinner, errText, useToast } from "../ui";
import NotifySettings from "./NotifySettings";

const roles: { key: keyof RolesView["roles"]; title: string; description: string }[] = [
  { key: "admins", title: "Yöneticiler", description: "Kurallar, politikalar, kategoriler, oturumlar ve ayarlarda tam yetki. Ham sorgu loglarını içermez." },
  { key: "viewers", title: "İzleyiciler", description: "Dashboard toplamları ve aktif oturum sayısı, raporlar (kullanıcı raporu hariç), kurallar (kullanıcı kuralları gizli), politikalar, kategoriler ve sistem durumunu salt okunur görür." },
  { key: "log_viewers", title: "Log görüntüleyiciler", description: "Ham sorgu loglarını, aktif oturumları, en aktif kullanıcıları ve kullanıcı raporunu görür (KVKK). Log aramaları ve raporlar denetim kaydına yazılır." },
];

const lines = (s: string) =>
  s
    .split(/[\s,]+/)
    .map((x) => x.trim())
    .filter(Boolean);

export default function SettingsPage() {
  const toast = useToast();
  const [st, setSt] = useState<Settings | null>(null);
  const [etag, setEtag] = useState<string | null>(null);
  const [rv, setRv] = useState<RolesView | null>(null);
  const [policies, setPolicies] = useState<Policy[]>([]);
  // Satır listeleri yazarken bölünmesin diye metin olarak tutulur.
  const [exemptText, setExemptText] = useState("");
  const [sharedText, setSharedText] = useState("");
  const [upstreamText, setUpstreamText] = useState("");
  // Yönlendirmelerin sunucuları da yazarken bölünmesin diye metin tutulur.
  const [fwd, setFwd] = useState<{ domain: string; servers: string }[]>([]);
  const fromDoc = (d: Settings) => {
    setExemptText((d.exempt_domains ?? []).join("\n"));
    setSharedText((d.shared_hosts ?? []).join("\n"));
    setUpstreamText((d.upstreams ?? []).join("\n"));
    setFwd((d.forwarders ?? []).map((f) => ({ domain: f.domain, servers: f.servers.join(", ") })));
  };
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    try {
      const [r, roles, pols] = await Promise.all([
        request<Settings>("GET", "/api/v1/settings"),
        api.get<RolesView>("/api/v1/web/roles"),
        api.get<Policy[]>("/api/v1/policies"),
      ]);
      setSt(r.data);
      setEtag(r.etag);
      setRv(roles);
      setPolicies(pols);
      fromDoc(r.data);
    } catch (e) {
      setError(errText(e));
    }
  }, []);
  useEffect(() => {
    load();
  }, [load]);

  if (!st || !rv) return error ? <ErrorBox error={error} /> : <Spinner />;
  const tokensOn = st.admin_tokens_enabled !== false;

  async function save() {
    setBusy(true);
    setError("");
    try {
      const forwarders: Forwarder[] = fwd
        .filter((f) => f.domain.trim() || f.servers.trim())
        .map((f) => ({ domain: f.domain.trim(), servers: lines(f.servers) }));
      const body: Record<string, unknown> = {
        ...st,
        exempt_domains: lines(exemptText),
        shared_hosts: lines(sharedText),
        upstreams: lines(upstreamText),
        forwarders,
      };
      delete body.version;
      delete body.updated_at;
      delete body.system_forwarders;
      const r = await request<Settings>("PUT", "/api/v1/settings", body, etag ? { "If-Match": etag } : {});
      setSt(r.data);
      setEtag(r.etag);
      fromDoc(r.data);
      toast("ok", "Ayarlar kaydedildi");
    } catch (e) {
      setError(errText(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <PageHeader title="Ayarlar" description="DNS ve oturum, erişim, engelleme sayfası, log saklama, Graylog ve e-posta.">
        <button className="btn-primary" onClick={save} disabled={busy}>
          Kaydet
        </button>
      </PageHeader>
      <ErrorBox error={error} />

      <section className="card mb-6 p-4">
        <div className="mb-3 flex flex-wrap items-baseline justify-between gap-2">
          <h2 className="font-semibold">Web arayüzü rolleri</h2>
          <span className="text-xs text-slate-500 dark:text-slate-400">Salt okunur · kaynak: {rv.source}</span>
        </div>
        {rv.unresolved.length > 0 && (
          <p className="mb-3 rounded-md bg-amber-50 p-2.5 text-sm text-amber-800 dark:bg-amber-950/50 dark:text-amber-300">
            Dizinde çözülemeyen gruplar (yetki vermez): {rv.unresolved.join(", ")}
          </p>
        )}
        <div className="grid grid-cols-1 gap-4 xl:grid-cols-3">
          {roles.map((r) => (
            <div key={r.key} className="rounded-lg border border-slate-200 p-3 dark:border-slate-800">
              <h3 className="text-sm font-semibold">{r.title}</h3>
              <p className="mt-1 mb-2 text-xs text-slate-500 dark:text-slate-400">{r.description}</p>
              <ul className="flex flex-col gap-1.5">
                {rv.roles[r.key].map((g) => (
                  <li key={g.sid} className="rounded-md bg-slate-50 px-2.5 py-1.5 dark:bg-slate-800/60">
                    <div className="text-sm font-medium">{g.name || "(adı okunamadı)"}</div>
                    <div className="font-mono text-[11px] text-slate-500">{g.sid}</div>
                  </li>
                ))}
                {rv.roles[r.key].length === 0 && <li className="text-sm text-slate-400">Grup yok</li>}
              </ul>
            </div>
          ))}
        </div>
      </section>

      <section className="card mb-6 p-4">
        <h2 className="font-semibold">DNS ve oturum</h2>
        <p className="mt-1 mb-3 text-sm text-slate-500 dark:text-slate-400">
          Değişiklikler DNS düğümlerine birkaç saniye içinde ulaşır; yeniden başlatma gerekmez.
        </p>
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-2 xl:grid-cols-4">
          <Field label="Varsayılan politika (kuralı olmayanlar)">
            <select className="w-full" value={st.default_policy} onChange={(e) => setSt({ ...st, default_policy: Number(e.target.value) })}>
              {policies.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.name}
                  {p.allowlist_only ? " (yalnızca beyaz liste)" : ""}
                </option>
              ))}
            </select>
          </Field>
          <Field label="Saat dilimi (zamanlamalı kurallar)">
            <input
              className="w-full font-mono"
              placeholder="Europe/Istanbul"
              value={st.timezone ?? ""}
              onChange={(e) => setSt({ ...st, timezone: e.target.value })}
            />
          </Field>
          <Field label="Oturum süresi (sn, 0: 900)">
            <input
              type="number"
              min={0}
              max={86400}
              className="w-full"
              value={st.session_ttl_seconds ?? 0}
              onChange={(e) => setSt({ ...st, session_ttl_seconds: Number(e.target.value) })}
            />
          </Field>
          <Field label="Engelleme cevabı TTL (sn, boş: 60)">
            <input
              type="number"
              min={0}
              max={86400}
              className="w-full"
              value={st.block_ttl ?? ""}
              onChange={(e) => setSt({ ...st, block_ttl: e.target.value === "" ? null : Number(e.target.value) })}
            />
          </Field>
        </div>
        <div className="mt-4 grid grid-cols-1 gap-4 lg:grid-cols-2">
          <div>
            <Field label="Muaf domainler (filtre uygulanmaz; alt domainler dahil)">
              <textarea
                className="h-28 w-full font-mono text-xs"
                placeholder="example.internal"
                value={exemptText}
                onChange={(e) => setExemptText(e.target.value)}
              />
            </Field>
            <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
              Her zaman muaf (listede olmasa da): <span className="font-mono">in-addr.arpa</span>, <span className="font-mono">ip6.arpa</span>, filtre
              adresi ve engelleme sayfası adı.
            </p>
            <label className="mt-2 flex items-center gap-2 text-sm">
              <input type="checkbox" checked={!!st.log_exempt} onChange={(e) => setSt({ ...st, log_exempt: e.target.checked })} />
              Muaf domain sorgularını da logla
            </label>
          </div>
          <div>
            <Field label="Paylaşılan makineler (IP veya subnet; her satıra bir tane)">
              <textarea
                className="h-28 w-full font-mono text-xs"
                placeholder="10.0.5.20&#10;10.0.6.0/28"
                value={sharedText}
                onChange={(e) => setSharedText(e.target.value)}
              />
            </Field>
            <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
              Terminal sunucusu gibi çok kullanıcılı adreslerde oturum açılmaz; yalnızca IP ve ağ kuralları uygulanır.
            </p>
          </div>
        </div>
      </section>

      <section className="card mb-6 p-4">
        <h2 className="font-semibold">Koşullu yönlendirme ve dış DNS</h2>
        <p className="mt-1 mb-3 text-sm text-slate-500 dark:text-slate-400">
          Yönlendirilen domainler (alt domainleriyle) filtreye girmeden belirtilen sunuculara sorulur; sorgu logunda "yönlendirildi" olarak
          görünür. Her değişiklik denetim kaydına ve Graylog'a (<span className="font-mono">dns_forwarding_changed</span>) yazılır.
        </p>
        <div className="grid grid-cols-1 gap-6 xl:grid-cols-3">
          <div className="xl:col-span-2">
            <table className="w-full text-sm">
              <thead>
                <tr className="text-left text-xs text-slate-500">
                  <th className="pb-1.5 font-medium">Domain</th>
                  <th className="pb-1.5 font-medium">DNS sunucuları (IP veya IP:port, en fazla 4)</th>
                  <th className="w-10" />
                </tr>
              </thead>
              <tbody>
                {(st.system_forwarders ?? []).map((d) => (
                  <tr key={"sys-" + d} className="text-slate-500">
                    <td className="py-1 pr-2 font-mono">{d}</td>
                    <td className="py-1 pr-2">AD DNS (düğüm Corefile'ı: AD_DNS_1/2)</td>
                    <td className="py-1">
                      <span className="rounded bg-slate-100 px-1.5 py-0.5 text-[11px] dark:bg-slate-800">sistem</span>
                    </td>
                  </tr>
                ))}
                {fwd.map((f, i) => (
                  <tr key={i}>
                    <td className="py-1 pr-2">
                      <input
                        className="w-full font-mono"
                        placeholder="ortak.example"
                        value={f.domain}
                        onChange={(e) => setFwd(fwd.map((x, j) => (j === i ? { ...x, domain: e.target.value } : x)))}
                      />
                    </td>
                    <td className="py-1 pr-2">
                      <input
                        className="w-full font-mono"
                        placeholder="10.50.0.10, 10.50.0.11"
                        value={f.servers}
                        onChange={(e) => setFwd(fwd.map((x, j) => (j === i ? { ...x, servers: e.target.value } : x)))}
                      />
                    </td>
                    <td className="py-1">
                      <button className="btn-ghost p-1.5 text-red-600 dark:text-red-400" aria-label="Yönlendirmeyi kaldır" onClick={() => setFwd(fwd.filter((_, j) => j !== i))}>
                        ×
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
            <button className="btn-secondary mt-2" onClick={() => setFwd([...fwd, { domain: "", servers: "" }])}>
              Yönlendirme ekle
            </button>
            <p className="mt-2 text-xs text-slate-500 dark:text-slate-400">
              Sistem kayıtları API'ye ulaşılamasa da çalışır ve buradan değiştirilemez. Kök, TLD'ler ve genel sonekler (com, com.tr) kabul edilmez.
              Bir yönlendirmenin bütün sunucularına ulaşılamazsa o domain SERVFAIL döner ve düğüm uyarısı oluşur.
            </p>
          </div>
          <div>
            <Field label="Dış DNS sunucuları (her satıra bir tane, en fazla 4)">
              <textarea
                className="h-28 w-full font-mono text-xs"
                placeholder="1.1.1.1&#10;9.9.9.9"
                value={upstreamText}
                onChange={(e) => setUpstreamText(e.target.value)}
              />
            </Field>
            <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
              Boşsa düğümün Corefile'ındaki UPSTREAM_1/2 kullanılır. Acil durum modunda ve buradaki sunucuların hepsine ulaşılamadığında da o
              kullanılır.
            </p>
          </div>
        </div>
      </section>

      <div className="grid grid-cols-1 gap-6 xl:grid-cols-3">
        <section className="card p-4">
          <h2 className="font-semibold">Engelleme sayfası</h2>
          <p className="mt-1 mb-3 text-sm text-slate-500 dark:text-slate-400">
            "Engelleme sayfası" cevabında engellenen ad bu adrese (filtre sunucusunun IP'si) çözülür.
          </p>
          <div className="flex flex-col gap-3">
            <Field label="Erişim talebi e-postası">
              <input
                className="w-full"
                type="email"
                placeholder="it@example.com"
                value={st.block_page_contact ?? ""}
                onChange={(e) => setSt({ ...st, block_page_contact: e.target.value })}
              />
            </Field>
            <Field label="IPv4">
              <input className="w-full font-mono" value={st.block_page_ipv4 ?? ""} onChange={(e) => setSt({ ...st, block_page_ipv4: e.target.value })} />
            </Field>
            <Field label="IPv6 (isteğe bağlı)">
              <input className="w-full font-mono" value={st.block_page_ipv6 ?? ""} onChange={(e) => setSt({ ...st, block_page_ipv6: e.target.value })} />
            </Field>
          </div>
        </section>
        <section className="card p-4">
          <h2 className="font-semibold">Yönetici token'ları</h2>
          <p className="mt-1 mb-3 text-sm text-slate-500 dark:text-slate-400">
            Yapılandırmadaki token'lar DC'ye ulaşılamadığında acil erişim yoludur. Her kullanım denetim kaydına yazılır.
          </p>
          <label className="flex items-center gap-2">
            <input type="checkbox" checked={tokensOn} onChange={(e) => setSt({ ...st, admin_tokens_enabled: e.target.checked })} />
            Yönetici token'ları kullanılabilir
          </label>
          {!tokensOn && (
            <p className="mt-3 rounded-md bg-amber-50 p-2.5 text-sm text-amber-800 dark:bg-amber-950/50 dark:text-amber-300">
              Kapalıyken DC'ye ulaşılamazsa panele erişim olmaz; token'ları yeniden açmak için web girişi gerekir.
            </p>
          )}
        </section>
        <section className="card p-4">
          <h2 className="font-semibold">Sorgu logu saklama</h2>
          <p className="mt-1 mb-3 text-sm text-slate-500 dark:text-slate-400">0 varsayılanı kullanır (ham 90 gün, özetler 365 gün).</p>
          <div className="grid grid-cols-2 gap-3">
            <Field label="Ham loglar (gün)">
              <input
                type="number"
                min={0}
                max={1095}
                className="w-full"
                value={st.log_retention_days}
                onChange={(e) => setSt({ ...st, log_retention_days: Number(e.target.value) })}
              />
            </Field>
            <Field label="Saatlik özetler (gün)">
              <input
                type="number"
                min={0}
                max={3650}
                className="w-full"
                value={st.log_summary_retention_days}
                onChange={(e) => setSt({ ...st, log_summary_retention_days: Number(e.target.value) })}
              />
            </Field>
          </div>
        </section>
        <section className="card p-4">
          <h2 className="font-semibold">Graylog (GELF)</h2>
          <p className="mt-1 mb-3 text-sm text-slate-500 dark:text-slate-400">
            API ve DNS düğümleri kendi loglarını ve denetim kayıtlarını GELF TCP ile gönderir. Ham DNS sorgu logları gönderilmez.
            Graylog'a ulaşılamazsa loglar düşürülür ve metrikte sayılır; servisler etkilenmez.
          </p>
          <div className="flex flex-col gap-3">
            <Field label="Adres (host:port, boş => kapalı)">
              <input
                className="w-full font-mono"
                placeholder="graylog.example.internal:12201"
                value={(st.gelf_address as string) ?? ""}
                onChange={(e) => setSt({ ...st, gelf_address: e.target.value })}
              />
            </Field>
            <label className="flex items-center gap-2 text-sm">
              <input type="checkbox" checked={!!st.gelf_tls} onChange={(e) => setSt({ ...st, gelf_tls: e.target.checked })} />
              TLS (sertifika iç CA ve sistem kökleriyle doğrulanır)
            </label>
          </div>
        </section>
      </div>
      <NotifySettings />
    </>
  );
}
