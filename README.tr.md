# adfilter — Active Directory entegre DNS filtresi

adfilter, Windows domainleri için bir DNS filtresidir. Politikaları **AD
kullanıcısı, AD grubu, IP veya subnet** bazında uygular: kategori listeleri,
beyaz/kara liste, zamanlama, SafeSearch, engelleme sayfası ve kullanıcı bazlı
raporlanabilen sorgu logu. Kontrol düzlemi Go ile yazılmış bir API ve React
arayüzüdür; veri düzlemi, kontrol düzlemine ulaşılamadığında son snapshot ile
çalışmayı sürdüren bir CoreDNS eklentisidir.

English: [README.md](README.md) · Kurulum ve işletim rehberi (tam):
[KURULUM.md](KURULUM.md) · Installation (English): [INSTALLATION.md](INSTALLATION.md)

## Nasıl çalışır

```
 PC (GPO görevi, curl --negotiate) ──HTTPS 443 /api/heartbeat──┐
 yönetici (tarayıcı: SSO veya form) ─ HTTPS 443 /, /api/v1 ────▶ adfilter-api ──▶ PostgreSQL
                                                    LDAPS 636 │   │   ▲   (kurallar, oturumlar, audit)
                              Samba / Windows AD DC ◀──────────┘   │   │
                              (GSSAPI, keytab)         gRPC 8443   │   │ HTTPS 9443
                                                   (token + TLS)   ▼   ▼
                                         adfilter-dns (CoreDNS + eklenti) ×N ──HTTPS 9443──▶ ClickHouse
                                         bellekte snapshot, diskte son durum              (sorgu logu,
                                         sorgu logu kuyruğu + disk tamponu                 saatlik özetler)
 adfilter-api, adfilter-dns ──GELF TCP──▶ Graylog        adfilter-api ──SMTP──▶ uyarılar, zamanlanmış rapor
 adfilter-backup ──pg_dump + ClickHouse özetleri──▶ yedek dizini
```

- **Ajan olmadan kimlik.** Her PC'deki zamanlanmış görev `/api/heartbeat`'i
  Kerberos (SPNEGO) ile çağırır. API bileti LDAPS üzerinden kullanıcının SID'i
  ve gruplarına çevirir, `IP → kullanıcı, gruplar` eşlemesini DNS düğümlerine
  yayar. AD'siz misafir ağları için RADIUS/hotspot oturum API'si vardır.
- **Kural çözümü.** Kurallar kullanıcı, grup, IP veya subnet seçer (bir
  kuralda birden çok seçici olabilir) ve bir politikaya işaret eder. Sıra:
  istemciyi kapsayan *kilitli* IP/subnet kuralı varsa kimliğe bakılmadan o
  uygulanır; yoksa IP'de etkin oturum varsa kullanıcı kuralı, sonra en yüksek
  öncelikli grup kuralı; yoksa en belirli IP/subnet kuralı; hiçbiri yoksa
  varsayılan politika. Paylaşılan IP'lerde oturum adımı atlanır, RADIUS
  (hotspot) oturumlarında kullanıcı kuralına bakılmaz, zamanlaması o an etkin
  olmayan kurallar yok sayılır. Politika; kategori
  listeleri (UT1, Hagezi, özel URL), merkezi beyaz/kara liste, zamanlama,
  SafeSearch ve engelleme cevabını (NXDOMAIN, sıfır IP ya da engelleme
  sayfası) birleştirir.
- **Dayanıklı veri düzlemi.** Düğümler durumu gRPC akışıyla alır (delta,
  gerekirse tam snapshot), diske yazar ve API ya da veritabanı düşse de son
  snapshot ile cevap vermeyi sürdürür. Snapshot'sız ve API'siz açılan düğüm,
  imaja gömülü acil durum yapılandırmasıyla DNS'i ayakta tutar.
- **Gözlemlenebilirlik.** Sorgu logları ClickHouse'a gider (düğüm başına
  yalnızca INSERT yetkili hesap); dashboard, raporlar ve CSV dışa aktarımı
  API'dendir. Servis logları ve audit olayları GELF ile Graylog'a
  gönderilebilir. Prometheus metrikleri, e-posta uyarıları ve haftalık rapor
  yerleşiktir.
- **Güvenlik varsayılanları.** Düğüm token'ları özetlenmiş saklanır, her yerde
  TLS, yalnızca AES keytab, LDAP kanal bağlama, CSRF korumalı web oturumları,
  AD'de rol grupları (`DNSFilter-Admins`, `-Viewers`, `-LogViewers`), heartbeat
  ve girişte istek sınırları, PostgreSQL ve ClickHouse özet yedekleri.

## Bileşenler

| Bileşen | Görev |
|---|---|
| `cmd/adfilter-api` | Kontrol düzlemi: REST API, web arayüzü, heartbeat, gRPC durum akışı, uyarılar, raporlar |
| `cmd/adfilter-dns`, `plugin/adfilter` | adfilter eklentili CoreDNS (API modu veya statik YAML modu) |
| `cmd/adfilter-backup` | Zamanlanmış PostgreSQL dump ve ClickHouse özet yedeği / geri yükleme |
| `web/` | React + TypeScript + Tailwind arayüzü; API binary'sine gömülür |
| `deploy/` | docker compose dosyaları, Corefile, ClickHouse ayarları, MikroTik ve acil durum örnekleri |

## Hızlı başlangıç

Gereksinimler: Docker Engine 24+ ve compose v2 kurulu Linux, bir AD domaini
(Windows veya Samba), filtre adına sertifika verebilen bir iç CA.

Hızlı başlangıcın kendi ön koşulu: makine Docker çalıştırabilmeli ve imaj
çekebilmeli (sır betiği geliştirme sertifikasını Go imajıyla üretir).

**AD olmadan deneme** (heartbeat ve web girişi yok; tek kimlik
`secrets/admin_token` dosyasındaki yönetici token'ı, heartbeat ucu 503 döner):

```sh
./scripts/init-secrets.sh                 # DB/ClickHouse parolaları, yönetici token'ı, geliştirme sertifikası
ADFILTER_KEYTAB_FILE= docker compose up -d postgres clickhouse adfilter-api
# düğüm token'ı oluşturup secrets/node_token dosyasına yazın (KURULUM.md "Kurulum (docker compose)")
docker compose up -d adfilter-dns adfilter-backup
```

**Tam kurulum.** `adfilter-api`'yi açmadan önce `.env` dosyasına gerçek
değerleri yazın (`AD_DOMAIN`, `AD_DNS_1`, `AD_REALM`, `AD_LDAP_URL`,
`AD_SERVICE_ACCOUNT`, `ADFILTER_FQDN`; compose varsayılanları yer tutucudur),
filtre sertifikasını ve CA kökünü `secrets/tls/` altına, AES keytab'ı
`secrets/adfilter.keytab` olarak kopyalayın. Boş keytab ile API açılmaz.
[KURULUM.md](KURULUM.md) "Üretim kurulumu" bölümünün 2–4. adımlarını izleyin,
sonra düğüm token'ını yukarıdaki gibi oluşturun.

Tüm süreç (iç CA, servis hesabı ve keytab, GPO'lar, DHCP/DC geçişi, pilot
kontrol listesi ve geri dönüş planı) [KURULUM.md](KURULUM.md) dosyasındadır.

## Geliştirme

Go, Docker içinde çalışır (`golang` imajı Makefile'da sabitlenir); testler
kendi PostgreSQL, Samba AD DC ve ClickHouse konteynerlerini başlatır.

```sh
make test       # test-go (-race) + test-web + govulncheck + npm audit
make vet
make generate   # protoc + sqlc
make image      # adfilter-dns:dev ve adfilter-api:dev
make ui         # web/ -> web/dist
```

## Lisans

Telif hakkı (C) 2026 a1is3n

GNU Affero Genel Kamu Lisansı v3.0 (AGPL-3.0-only); bkz. [LICENSE](LICENSE).
adfilter'ı kullanabilir, değiştirebilir ve yeniden dağıtabilirsiniz.
Dağıtırsanız veya değiştirilmiş bir sürümünü başkalarının ağ üzerinden
kullandığı bir hizmet olarak çalıştırırsanız, kendi sürümünüzün tam kaynak
kodunu aynı lisansla sunmanız gerekir. Hiçbir garanti verilmez.
