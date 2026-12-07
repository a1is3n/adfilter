# adfilter — tasarım ve mimari notları

Bu belge sistemin tasarım kararlarını ve mimarisini özetler. Kurulum ve işletim
ayrıntıları `KURULUM.md`'dedir; burada "neden böyle" sorusuna cevap verilir.

## Amaç

Kurumsal ağda çalışan, Active Directory kullanıcı/grup ve IP/subnet bazlı
politika uygulayan, açık kaynak bir DNS filtresi. İstemciye ajan kurulmaz;
kimlik, Kerberos ile doğrulanan bir heartbeat çağrısından gelir. Arayüz dili
Türkçe.

## Mimari

İki servis, iki veritabanı:

1. **adfilter-dns**: `adfilter` plugin'i ile derlenmiş CoreDNS. Politika
   durumunu (kurallar, politikalar, oturumlar, kategori listeleri) bellekte
   tutar; her sorguda istemci IP → etkin politika → domain eşleşmesi →
   izin/engel. Sorgu loglarını bellekte biriktirip ClickHouse'a toplu yazar;
   log yazımı DNS cevabını geciktirmez, kuyruk dolarsa disk tamponuna, o da
   dolarsa düşürülür ve metrikle sayılır. Birden çok düğüm çalıştırılabilir.
2. **adfilter-api**: Go kontrol düzlemi. Heartbeat (SPNEGO), LDAP grup
   çözümleme ve cache, kural çözümleyici, yönetim REST API'si, `embed` ile
   sunulan web arayüzü, engelleme sayfası, uyarılar, raporlar, yedekleme.

- **PostgreSQL**: kurallar, politikalar, kategoriler, kaynaklar, ayarlar,
  oturumlar, audit log, RADIUS kişileri.
- **ClickHouse**: DNS sorgu logları ve saatlik özetler (yalnızca TLS'li HTTP,
  9443). Düğümler yalnızca `dns_log`'a INSERT yetkili ayrı kullanıcıyla
  doğrudan yazar.

### Durum akışı ve dayanıklılık
- Düğümler durumu gRPC akışıyla alır (8443, düğüm başına token + TLS):
  snapshot + sürüm numaralı deltalar, kaldığı yerden devam. Kategori listeleri
  akışta yalnızca ID + SHA256 olarak gider; düğüm HTTP ile indirir.
- API kapalıyken düğüm diskteki (checksum'lı) son snapshot ile çalışır.
  Snapshot da yoksa **acil durum modu**: gömülü statik YAML ile açılış
  (`fail_open`, varsayılan) veya hiç açılmama (`fail_closed`).
- API/veritabanı kesintisinde düğüm oturumları en fazla `session_hold`
  (8 saat) korur; sonra IP kuralları ve varsayılan politika kalır.
- İç domain, ters bölgeler, filtre adı ve engelleme sayfası filtreden
  muaftır. Corefile'daki `AD_DOMAIN` ve `in-addr.arpa` blokları panelden
  bağımsız güvenlik ağıdır. Koşullu yönlendirme ve dış DNS sunucuları
  panelden yönetilir. DoT upstream yok.
- İkinci düğüm ayrı compose dosyasıyla kurulur; imaj `docker save`/`load`
  ile taşınır, düğümde kaynak kod ve internet gerekmez.

## Kimlik ve oturum
- İstemciler GPO zamanlanmış göreviyle oturum açılışında ve her 5 dakikada
  `curl.exe -s --negotiate -u : --ssl-revoke-best-effort --max-time 15
  https://<filtre>/api/heartbeat` çağırır. İç CA'da iptal listesi olmadığı
  için `--ssl-revoke-best-effort`; soğuk önbellekte ilk çağrı birkaç saniye
  sürebildiği için 15 sn.
- Sunucu SPNEGO/Kerberos ile kimliği doğrular (`gokrb5`, keytab, SPN
  `HTTP/<filtre FQDN>`); yalnızca AES anahtarları kabul edilir, makine
  hesapları reddedilir. **Kullanıcı adı asla istek parametresinden alınmaz.**
  İstemci IP'si bağlantının kaynak adresidir; yalnızca "trusted proxy"
  listesindeki adreslerden gelen `X-Forwarded-For` okunur.
- Oturum: `ip, username, user_sid, groups[], source, last_seen, expires_at`;
  varsayılan TTL 15 dk, aynı IP'den yeni heartbeat eskiyi ezer. Logoff ucu
  (`/api/logoff`) oturumu düşürür.
- Gruplar SID ile tutulur (`tokenGroups`, yalnızca güvenlik grupları); ad
  gösterim içindir. LDAP keytab ile GSSAPI + TLS kanal bağlama; kullanıcı
  bazında 10 dk cache; LDAP kesintisinde son bilinen gruplar 24 saate kadar.
- Kimlik doğrulandıktan sonraki işler istemci bağlantıyı kesse de tamamlanır.
- **RADIUS (hotspot) oturumları**: RADIUS sunucusu `POST /api/v1/sessions`
  ile "IP → kullanıcı + `radius:<ad>` sanal grupları" bildirir (ayrı token,
  izinli çağıran ve subnet). Gruplar SID'siz, adla eşleşir. Süresi dolmamış
  heartbeat oturumu RADIUS'tan önce gelir. Hotspot kullanıcı adları AD ad
  alanından ayrı olduğu için bu oturumlarda kullanıcı kuralı eşlenmez
  (`source=radius`); yalnızca `radius:*` grup kuralları ve ağ kuralları.
  RADIUS kişileri panelde ve raporlarda maskeli ("Ad Soyad (*******1234)");
  tam hâl `logs` yetkisiyle audit'li açılır.
- Paylaşılan IP'ler (`shared_hosts`, ör. terminal sunucu): oturuma bakılmaz,
  yalnızca IP kuralları.

## Politika çözümleme

Kural: `id, selectors[] (user|group|ip|subnet), policy_id, priority, locked,
enabled, schedules[], comment`. Küçük sayı yüksek öncelik; eşitlikte küçük ID.
Bir kuralda türleri karışık birden çok seçici olabilir; her seçici kendi
adımında aynı kuralın ayrı bir girdisi gibi değerlendirilir, eşleşen seçici
`dns_log.selector`'a yazılır. Birden çok zaman aralığından herhangi biri
tutarsa kural etkindir; gece yarısını geçen aralık başladığı güne göre sayılır.

Bir IP'den sorgu geldiğinde sırayla:
1. IP'yi kapsayan `locked` ip/subnet kuralı varsa onu uygula (en spesifik
   prefix); kullanıcıya bakılmaz. `locked` yalnızca kuralın IP/subnet
   seçicilerine uygulanır.
2. IP paylaşılan değilse ve aktif oturum varsa:
   a. kullanıcıya özel kural (RADIUS oturumlarında atlanır),
   b. yoksa kullanıcının grupları arasında önceliği en yüksek grup kuralı.
3. ip/subnet kuralı (en spesifik prefix).
4. Varsayılan politika.

Zamanlaması o an etkin olmayan kural yok sayılır, bir sonraki adaya geçilir.
Çözümleyici saf fonksiyondur: `Resolve(ip, session, rules, now) → Decision`
(politika, kural, seçici, neden). Aynı fonksiyon DNS plugin'inde,
heartbeat cevabında, engelleme sayfasında ve arayüzdeki simülasyonda
kullanılır; kapsamlı birim testleri vardır.

## Politikalar ve filtreleme
- Politika: engellenen kategoriler, SafeSearch zorlama (Google, Bing,
  YouTube, DuckDuckGo; CNAME yönlendirmesi), engelleme cevabı (NXDOMAIN,
  0.0.0.0/:: veya engelleme sayfası IP'si; kategori bazında da ayarlanabilir),
  isteğe bağlı **yalnızca beyaz liste modu** (`allowlist_only`).
- **Merkezi beyaz/kara liste**: girdiler politikadan ayrı, kapsamlıdır (tüm
  politikalar; yalnızca-beyaz-liste politikaları hariç tümü; seçilen
  politikalar) ve süreli olabilir. Aynı ada hem beyaz hem kara girdi uyarsa
  **daha belirli ad kazanır; ad aynıysa daha dar kapsam; ad ve kapsam da
  aynıysa kara**.
- Domain eşleştirme suffix tabanlıdır (alt domainler dahil). Kategori
  indeksi domainleri dizge olarak değil 64 bit özet + kategori kombinasyonu
  olarak sıralı dizilerde tutar (domain başına ~10 bayt).
- CNAME gizleme denetimi: engel, upstream cevabındaki CNAME'den de gelebilir.
- Kategori kaynakları: UT1 (Toulouse) kategorileri, Hagezi Pro ve Hagezi
  Threat Intelligence Feeds; panelden kaynak eklenip çıkarılır. Hatalı
  güncelleme eski listeyi korur; boş, bozuk veya %50'den fazla küçülen liste
  onay bekler. Güncelleyici yalnızca https ve internet adreslerine gider
  (SSRF koruması; iç ayna için `allow_insecure`).
- Bypass önleme: `use-application-dns.net` için NXDOMAIN (Firefox DoH
  canary); hazır `doh-bypass` kategorisi; router tarafında 853 ve bilinen
  DoH IP'leri (MikroTik betiği).
- Engelleme sayfası API ile aynı IP'de sunulur: panel adı dışındaki Host/SNI
  engelleme sayfasını görür (DNS rebinding'e karşı da koruma). Kimlik
  doğrulamasız olduğu için IP başına hız sınırlıdır.

## Loglama
- `dns_log` sütunları: `ts, node, client_ip (IPv6; IPv4 eşlenmiş), username,
  grp, qname, qtype, action, category, categories, rule_id, policy_id,
  selector, reason, match_kind, matched, cname, upstream, list_entry,
  src_port, proto, rcode, latency_ms`. Günlük bölümleme, ayarlanabilir
  saklama süresi (ham log ve özetler ayrı; özetler varsayılan 365 gün).
- Kişisel veri (KVKK): ham sorgu logları, kullanıcı adı içeren her çıktı ve
  kullanıcı belirterek simülasyon ayrı `logs` (veya `manage`) yetkisi ister;
  her log araması audit'e yazılır. Yalnızca `view` yetkisi kullanıcı
  seçicilerini ve IP'deki kişiyi görmez.

## Web arayüzü
- React + Vite + TypeScript, Tailwind; Türkçe; açık/koyu tema.
- Giriş: Kerberos SSO, olmazsa form (LDAPS). Roller AD gruplarından:
  `DNSFilter-Admins` (yönetim), `DNSFilter-Viewers` (salt okunur, ham log
  yok), `DNSFilter-LogViewers` (loglar). Admins log yetkisini otomatik almaz.
  Yönetici token'ları acil erişim yoludur (her kullanım audit'te).
- Güvenli session cookie, CSRF koruması, giriş ve heartbeat hız sınırları,
  AD hesabını kilitlememek için kilitleme eşiğinin altında deneme sınırı.
- Sayfalar: Dashboard, Sorgu logu (canlı akış), Aktif oturumlar, Kurallar
  (sürükle-bırak öncelik, simülasyon kutusu), Politikalar, Kategoriler ve
  kaynaklar, Listeler, Raporlar (CSV), Sistem durumu, Ayarlar, Audit log.

## Operasyon
- `docker compose`: adfilter-dns, adfilter-api, postgres, clickhouse,
  adfilter-backup. Sırlar dosyadan okunur, repoya girmez. Konteynerler root
  olmayan kullanıcıyla, mümkün olanlar salt okunur kök dosya sisteminde,
  bellek sınırlı.
- Gözlemlenebilirlik: Prometheus metrikleri (token + IP listesi), uygulama
  logları ve audit GELF ile Graylog'a (ham sorgu logu gitmez), e-posta
  uyarıları ve zamanlanmış rapor (SMTP parolası ayrı anahtarla şifreli).
- Günlük yedek: `pg_dump` + ClickHouse özetleri (14 gün); yedekler
  şifresizdir ve kişisel veri içerir.
- Kalite: çözümleyici, domain eşleştirme, SPNEGO ve API için birim ve
  entegrasyon testleri (Samba AD DC, PostgreSQL ve ClickHouse konteynerleri);
  `govulncheck` ve `npm audit` test zincirinde. Performans hedefi: tek
  düğümde 5.000 sorgu/sn'de cache'li cevaplarda p99 < 5 ms ek gecikme
  (`make load`).

## Dışarıda bırakılanlar
- DC güvenlik olayı 4768 (Kerberos TGT) ile ikinci oturum kaynağı.
- DoT upstream.
