# adfilter — kurulum ve işletim rehberi

Active Directory kullanıcı/grup ve IP/subnet bazlı politika uygulayan DNS
filtresi. Genel tanıtım `README.md`'de, tasarım ve mimari notları `SPEC.md`'de.
Üretim kurulumu sırasıyla aşağıdaki ilk bölümdedir; her adımın ayrıntısı
ilgili bölüme bağlanır.

## Üretim kurulumu (sırasıyla)

Bu bölümdeki DC, CA, MikroTik, GPO ve sunucu komutlarını siz uygularsınız.
Sıra önemlidir: istemciler en son, pilot grupla başlayarak filtreye yönlendirilir.

### 1. Sunucu gereksinimleri

| Rol | İçerik | CPU | Bellek | Disk |
|---|---|---|---|---|
| Filtre sunucusu (`filtre.example.internal`) | `adfilter-api`, PostgreSQL, ClickHouse, `adfilter-dns` (dns1), yedekleme | 4–8 vCPU | 8–16 GB | 100 GB+ SSD (log saklama süresine göre) |
| İkinci DNS düğümü (`dns2`) | `adfilter-dns` (`deploy/dns2/docker-compose.yml`) | 1–2 vCPU | 2 GB | 20 GB |

- Konteyner bellek sınırları (`docker-compose.yml`): DNS düğümü 1 GB,
  ClickHouse 2 GB, API 1,5 GB, PostgreSQL 1 GB, yedekleme 512 MB. Toplam
  6 GB; kalan bellek işletim sistemi ve dosya önbelleği içindir. Gerçek
  listelerle (7,1 milyon kayıt) düğümün belleği ~230–330 MB'tır (bkz.
  "Performans").
- Linux, Docker Engine 24+ ve compose v2. Saat NTP ile DC'ye yakın olmalıdır
  (Kerberos en fazla 5 dk fark kabul eder).
- **Transparent huge pages (THP) filtre sunucusunda `madvise` (veya `never`)
  olmalıdır.** Debian 13'ün varsayılanı `always`'tir. Bu ayarla khugepaged,
  ClickHouse'un (jemalloc) serbest bıraktığı bellek bölgelerini yeniden 2 MB'lık
  sayfalara toplar ve konteynerin belleği sorgu yükü olmadan da büyür
  (saatler içinde birkaç yüz MB'tan 1 GiB'in üstüne çıkabilir ve bellek
  sınırına takılabilir). ClickHouse açılışta
  `Linux transparent hugepages are set to "always"` uyarısını loglar. Bunu
  konteyner içinden kapatan bir ClickHouse ayarı bulunamadı. Test ortamında
  `MALLOC_CONF=thp:never` okunuyor, ancak büyük bölgeler yine de huge page
  alıyor. Bu yüzden ayar host'ta yapılır:

  ```sh
  cat /sys/kernel/mm/transparent_hugepage/enabled   # [madvise] görünmeli
  echo madvise > /sys/kernel/mm/transparent_hugepage/enabled
  # Yeniden başlatmada kalıcı olsun:
  echo 'w /sys/kernel/mm/transparent_hugepage/enabled - - - - madvise' \
    > /etc/tmpfiles.d/adfilter-thp.conf
  docker compose restart clickhouse   # mevcut bellek bölgeleri için
  ```

  ClickHouse'un belleğini `smaps_rollup` ile izleyebilirsiniz:
  `grep AnonHugePages /proc/$(docker inspect -f '{{.State.Pid}}' $(docker compose ps -q clickhouse))/smaps_rollup`.
  Ayardan sonra değer 0'a yakın olmalıdır. dns2'de ClickHouse yoktur;
  ayar orada gerekli değildir.
- **90 günlük log için disk tahmini:** ClickHouse'ta bir sorgu kaydı
  sıkıştırılmış olarak yaklaşık **25 bayt** tutar (gerçekçi sentetik veriyle
  ölçüldü: 3 milyon kayıt 72 MB). Windows istemcileri günde 5.000–20.000 DNS
  sorgusu yapar:

  | Günlük sorgu (ör. 500 PC) | 90 gün ham log | Özetler (365 gün) |
  |---|---|---|
  | 500 × 5.000 = 2,5 milyon | ~5,6 GB | < 1 GB |
  | 500 × 10.000 = 5 milyon | ~11,3 GB | < 1,5 GB |
  | 500 × 20.000 = 10 milyon | ~22,5 GB | < 2,5 GB |

  Buna her düğümde en fazla 1 GB disk tamponu, PostgreSQL (< 1 GB), kategori
  listeleri (~200 MB), 14 günlük yedekler (birkaç GB) ve imajlar (~2 GB)
  eklenir. Pilotta Dashboard'daki günlük toplamla tahmini düzeltin.

### 2. İç CA ve sertifikalar

1. İç CA'yı ("Example Internal CA"; isim kısıtlamalı, yalnızca serverAuth) kurun
   ve filtre ile DC sertifikalarını imzalayın: "İç CA (openssl)". `ca.key`
   parolalıdır ve imzadan sonra çevrim dışına alınır.
2. DC'nin LDAPS sertifikasını yerleştirin: "AD kurulumu" 5. adım.
3. Kök sertifikayı GPO ile istemcilere dağıtın: "Kök sertifikanın GPO ile
   dağıtımı".
4. Sertifika bitiş tarihleri panelde (Sistem durumu) görünür; 21 gün kala
   e-posta uyarısı gider. Filtre sertifikası yenilenince API yeniden başlatma
   olmadan yeni dosyayı kullanır; ClickHouse için `docker compose restart
   clickhouse` gerekir.

### 3. AD: servis hesabı, SPN ve keytab

"AD kurulumu" bölümündeki 1–4. adımlar: `svc_adfilter` (yalnızca AES),
`HTTP/filtre.example.internal` SPN'i, iki principal'lı keytab. Rol grupları
`DNSFilter-Admins`, `DNSFilter-Viewers`, `DNSFilter-LogViewers` güvenlik grubu
olarak oluşturulur. Keytab'ın KVNO'su AD ile uyuşmazsa (parola değişti) panelde
ve e-postayla uyarı gelir.

### 4. Filtre sunucusu (docker compose)

```sh
# proje dizinini sunucuya kopyalayın (ör. /opt/adfilter) ve içinde:
./scripts/init-secrets.sh             # parolalar, token'lar, geçici sertifika
# İç CA dosyalarını ve keytab'ı yerleştirin:
#   secrets/tls/cert.pem, key.pem  ← filtre.example.internal sertifikası
#   secrets/tls/ca.pem             ← iç CA kökü
#   secrets/adfilter.keytab        ← AES keytab
# Konteynerler root değildir (65532, ClickHouse 101): yerleştirilen dosyalar
# okunabilir olmalı. umask 077 ile üretilen anahtar 0600 kalır ve servisler
# "permission denied" ile açılmaz. Dizin 700 olduğu için 644 dışarıya açmaz.
chmod 644 secrets/tls/*.pem secrets/adfilter.keytab
# secrets/secret_key (SMTP parolasını şifreleyen anahtar) init-secrets.sh ile
# üretilir; veritabanı yedeklerine girmez, ayrıca yedekleyin (bkz. "Yedekleme").
mkdir -p backups && chown 65532:65532 backups
docker compose build
docker compose up -d postgres clickhouse adfilter-api adfilter-backup
```

Ortama özgü değerleri `.env` dosyasına yazın (ör. `AD_DNS_1`, `AD_LDAP_URL`,
`ADFILTER_METRICS_ALLOW`, `ADFILTER_BACKUP_DIR`); tümü "Kurulum (docker
compose)" bölümünde. Ardından:

1. `https://filtre.example.internal/` adresine `DNSFilter-Admins` üyesi bir kullanıcıyla
   girin.
2. **Ayarlar:** Engelleme sayfası IPv4 = filtre sunucusunun IP'si; erişim talebi
   e-postası; Graylog adresi; SMTP, uyarı ve rapor alıcıları ("Test e-postası
   gönder" ile deneyin).
3. **Kategoriler ve kaynaklar:** İlk indirmenin bittiğini görün (20 kategori).
4. **Politikalar ve kurallar:** Varsayılan politika hiçbir şeyi engellemez;
   engellenecek kategorileri seçin. Önerilen başlangıç: tüm politikalarda
   `malware`, `phishing`, `cryptojacking`, `hagezi-tif`, `doh-bypass`.
5. DNS düğümü token'ı oluşturup dns1'i başlatın ("Kurulum (docker compose)").
   İkinci düğüm (dns2) için "Uzak DNS düğümü (dns2)"; ClickHouse portunu
   yalnızca düğümlere açın.
6. **Sistem durumu** sayfasında düğümlerin bağlı, snapshot sürümlerinin güncel
   ve uyarı olmadığını doğrulayın.

### 5. GPO'lar

1. Kök sertifika (Bilgisayar GPO'su): "Kök sertifikanın GPO ile dağıtımı".
2. Heartbeat zamanlanmış görevi ve logoff betiği (Kullanıcı GPO'su): "GPO:
   heartbeat ve logoff". Önce yalnızca pilot OU'ya bağlayın.
3. Panel için Yerel İntranet bölgesi (SSO): "GPO: arayüz için Yerel İntranet
   bölgesi".
4. İsteğe bağlı: Firefox için DoH'u kapatan ilke (`DNSOverHTTPS` → Enabled:
   false, Locked). Filtre zaten `use-application-dns.net` için NXDOMAIN döner.

### 6. DC ve DHCP (pilottan sonra, geçişte)

Pilot süresince mevcut filtre çalışmaya devam ettiği için DC yönlendiricileri ve
DHCP varsayılanı **değiştirilmez**; pilot PC'ler tek tek yönlendirilir (bkz.
"Pilot kontrol listesi"). Geçişte:

1. DC'nin dış sorgularını filtre düğümlerine yönlendirin ve DC'nin IP'si için
   kural tanımlayın: "DC üzerinden bypass".
2. DHCP'de (MikroTik `/ip dhcp-server network`) istemci ağlarının DNS
   sunucularını dns1 ve dns2 yapın; VLAN VLAN ilerleyin.

### 7. MikroTik (geçişte)

`deploy/mikrotik/adfilter.rsc`: 53 yönlendirme, 853 ve DoH engeli. Uygulama,
kontrol ve geri alma: "MikroTik". Betik VLAN bazlıdır; mevcut filtre kullanıcılarıyla
karışık bir VLAN'a pilot sırasında uygulamayın (o VLAN'daki herkesin dış DNS
sorguları filtre düğümlerine gider). Eski filtre için mevcut bir 53 yönlendirme
kuralı varsa önce onu kaldırın; iki kural çakışır.

### 8. Graylog

GELF TCP input'unu açın, adresi Ayarlar → Graylog'a yazın ve önerilen event
tanımlarını ekleyin: "Graylog (GELF)".

### 9. Pilot kontrol listesi

Pilot süresince mevcut filtre herkes için çalışmaya devam eder; yalnızca pilot
PC'lerin DNS'i filtre düğümlerine çevrilir. Pilot dışındaki kullanıcılar
etkilenmez ve pilot herhangi bir anda PC bazında geri alınabilir. `<...>`
değerleri ortamınıza göre doldurun.

**Hazırlık**

- [ ] Pilot kullanıcıları (5–15 kişi; farklı bölümlerden, en az bir Teams
  ağırlıklı ve bir saha/üretim kullanıcısı) ve PC'lerini (ad, IP, MAC) bir
  listede toplayın.
- [ ] AD'de pilot için ayrı bir güvenlik grubu oluşturun ve kullanıcıları
  ekleyin (DC'de):

  ```sh
  samba-tool group add DNSFilter-Pilot --description="adfilter pilot kullanıcıları"
  samba-tool group addmembers DNSFilter-Pilot <kullanici1>,<kullanici2>
  samba-tool group listmembers DNSFilter-Pilot
  ```

- [ ] Heartbeat görevi ve logoff betiği için **ayrı bir kullanıcı GPO'su**
  (ör. `adfilter-pilot-heartbeat`) oluşturun ("GPO: heartbeat ve logoff") ve
  pilot kullanıcıların bulunduğu OU'lara bağlayın. GPO'yu yalnızca pilot grubuna
  hedefleyin: Grup İlkesi Yönetimi → GPO → Scope → Security Filtering'den
  "Authenticated Users"ı kaldırıp `DNSFilter-Pilot`'u ekleyin; Delegation
  sekmesinde "Domain Computers"a (veya "Authenticated Users"a) yalnızca
  **Read** izni verin (MS16-072 sonrası bilgisayarın GPO'yu okuyabilmesi
  gerekir; "Apply group policy" verilmez). Kök sertifika GPO'su bütün
  bilgisayarlara uygulanabilir (zararsızdır).
- [ ] Panelde bir "Pilot" politikası oluşturun (ilk gün yalnızca güvenlik
  kategorileri: `malware`, `phishing`, `cryptojacking`, `hagezi-tif`,
  `doh-bypass`) ve `group` türünde `DNSFilter-Pilot` → "Pilot" kuralı
  ekleyin. Oturumu olmayan pilot PC'ler varsayılan politikaya düşer.
- [ ] Sistem durumu: iki düğüm bağlı, uyarı yok, liste güncellemeleri "Güncel".
  Ayarlar → E-posta'da test e-postası geliyor.
- [ ] Erişim talebi adresi (Ayarlar → Engelleme sayfası) pilot süresince
  talepleri izleyecek kişiye gidiyor.

**Pilot PC'lerin DNS'ini düğümlere çevirme** (birini seçin)

- [ ] **Elle:** PC'de yönetici PowerShell:
  `Set-DnsClientServerAddress -InterfaceAlias "<Ethernet>" -ServerAddresses <dns1 IP>,<dns2 IP>`;
  geri almak için `-ResetServerAddresses`. Wi-Fi'ı olan dizüstülerde her iki
  arayüz için yapın.
- [ ] **DHCP rezervasyonu (MikroTik):** Pilot PC'lerin kiralarını statik yapıp
  yalnızca onlara farklı DNS verin (RouterOS v7; seçenek değeri biçimini
  sürümünüzün belgesiyle doğrulayın):

  ```
  /ip dhcp-server option add name=adfilter-dns code=6 value="'<dns1 IP>''<dns2 IP>'"
  /ip dhcp-server option sets add name=adfilter-pilot options=adfilter-dns
  /ip dhcp-server lease make-static [find where mac-address=<PC MAC>]
  /ip dhcp-server lease set [find where mac-address=<PC MAC>] dhcp-option-set=adfilter-pilot
  ```

  PC'de `ipconfig /renew`, sonra `ipconfig /all` ile DNS sunucularının dns1 ve
  dns2 olduğunu doğrulayın.
- [ ] Her iki yöntemde de PC'de `ipconfig /flushdns` ve
  `nslookup example.com` → "Server" satırında dns1 görünmeli.
- [ ] Pilot sırasında MikroTik betiğini (53 yönlendirme) karışık VLAN'lara
  uygulamayın; pilot PC'ler zaten düğümleri kullanır. Mevcut filtrenin kuralları
  olduğu gibi kalır.

**İlk gün kontrol edilecekler**

- [ ] **Heartbeat oranı:** Dashboard'daki aktif oturum sayısı ≈ oturum açmış
  pilot kullanıcı sayısı olmalı (hedef ≥ %95). Log yetkisiyle Aktif oturumlar
  sayfasında her pilot PC'nin IP'si doğru kullanıcıyla ve "Pilot" politikasıyla
  görünmeli; Sorgu logunda pilot IP'lerinin sorguları kullanıcı adıyla
  gelmeli (boş kullanıcı adı = oturum yok). Eksik PC'de:
  `curl.exe -s --negotiate -u : --ssl-revoke-best-effort --max-time 15 https://filtre.example.internal/api/heartbeat` (cevap
  `ok <kullanıcı> <ip> Pilot`), `klist get HTTP/filtre.example.internal`,
  `gpresult /r` (GPO uygulanmış mı), Görev Zamanlayıcı'da görevin son sonucu.
  Graylog: `event:(kerberos_failed OR heartbeat_rejected OR heartbeat_slow)`
  (`heartbeat_slow` aşama sürelerini gösterir, bkz. "Yavaş heartbeat").
- [ ] **Engelleme doğruluğu:**
  - Her engelli kategoriden bir domaini Simülasyon kutusunda ve pilot PC'den
    deneyin (tarayıcıda engelleme sayfası veya hızlı hata; `nslookup` →
    NXDOMAIN/0.0.0.0).
  - `nslookup use-application-dns.net` → NXDOMAIN (Firefox DoH kapalı).
  - Dashboard'da "En çok engellenen domainler" ve Sorgu logunda
    `action=block` + pilot IP'leri: iş için gereken bir site engelleniyor mu
    (yanlış pozitif)? Gerekirse Listeler menüsünden beyaz listeye ekleyin
    (kapsam: ilgili politika veya tüm politikalar; gerekirse süreli).
  - Aynı domainlerin mevcut filtrede de engellendiğini karşılaştırın; farkları not
    edin (kategori kaynakları farklıdır).
- [ ] **Microsoft hizmetleri** (her pilot kullanıcıyla):
  - Teams: sohbet, toplantıya katılma (ses, görüntü, ekran paylaşımı), dosya
    paylaşma.
  - Outlook (Exchange Online), OneDrive/SharePoint eşitleme, Office lisans
    durumu (Dosya → Hesap).
  - Windows Update: Ayarlar → "Güncelleştirmeleri denetle" hatasız; Defender
    tanım güncellemesi.
  - Sorgu logunda `action=block` ve domain olarak `microsoft.com`,
    `office.com`, `office.net`, `microsoftonline.com`, `live.com`,
    `skype.com`, `teams.microsoft.com`, `sharepoint.com`, `windowsupdate.com`,
    `msedge.net`, `azureedge.net` arayın. Hagezi Pro telemetri adlarını
    (ör. `*.events.data.microsoft.com`) engeller; bu beklenir ve genelde
    işlevi bozmaz. Bir işlev bozulursa ilgili adı Listeler menüsünden beyaz
    girdi olarak ekleyin.
- [ ] **AD işlevleri:** oturum açma, `gpupdate /force`,
  `nltest /dsgetdc:example.internal`, ağ paylaşımları ve iç uygulamalar ad ile
  (`*.example.internal`) çalışıyor; yazıcılar ekleniyor.
- [ ] **Gecikme:** Dashboard'da ortalama gecikme ve kullanıcı geri bildirimi;
  PC'de `Measure-Command { Resolve-DnsName www.example.org -DnsOnly }`.
- [ ] **Sistem durumu:** uyarı yok, düğümler bağlı, disk tamponu boş.

**Pilot süresince (ilk hafta)**

- [ ] Her gün erişim taleplerini ve Graylog olaylarını gözden geçirin; beyaz
  liste değişiklikleri Denetim kaydında görünür.
- [ ] İkinci gün kategorileri genişletin (ör. `adult`, `gambling`,
  `hagezi-pro`) ve aynı kontrolleri tekrarlayın.
- [ ] Bir düğümü durdurup (`docker compose stop adfilter-dns`) PC'lerin ikinci
  düğümle çalışmaya devam ettiğini ve e-posta uyarısının geldiğini doğrulayın.
- [ ] **API kesinti testi** (mesai dışı, 20–25 dk): filtre sunucusunda
  `docker compose stop adfilter-api`. Düğüm loglarında (`docker compose logs
  adfilter-dns`; dns2'de `docker compose -f /opt/adfilter-dns2/docker-compose.yml logs adfilter-dns`)
  "kontrol düzlemi yokken N oturum en fazla 8h0m0s korunuyor" görünmeli
  (N ≈ aktif oturum sayısı). 20 dk sonra (oturum TTL'i 15 dk) pilot PC'den
  Sorgu logunda görünecek bir ad sorgulayın ve engellemenin hâlâ "Pilot"
  politikasına göre olduğunu doğrulayın (ör. Pilot'ta engelli, varsayılanda
  serbest bir domain; `nslookup`). Sonra `docker compose start adfilter-api`;
  düğümler 30 sn içinde bağlanır, 10 dk içinde heartbeat'ler oturumları
  yeniler (Aktif oturumlar sayfası). Graylog'da `control_plane_down` ve
  ardından `control_plane_connected` olayları görünmeli.
- [ ] Hafta sonunda haftalık raporu inceleyin; geçiş kararını verin (adım 6–7).

**Pilot geri dönüşü**

- [ ] **Tek PC:** Elle verildiyse `Set-DnsClientServerAddress -InterfaceAlias
  "<Ethernet>" -ResetServerAddresses`; rezervasyonla verildiyse
  `/ip dhcp-server lease set [find where mac-address=<PC MAC>] dhcp-option-set=""`
  ve PC'de `ipconfig /renew`. Ardından `ipconfig /flushdns`. PC mevcut filtreye
  döner.
- [ ] **Tüm pilot:** Tüm pilot kiralarından `dhcp-option-set`'i kaldırın
  (`/ip dhcp-server lease set [find where dhcp-option-set=adfilter-pilot] dhcp-option-set=""`)
  ve elle verilen PC'leri geri alın; `adfilter-pilot-heartbeat` GPO
  bağlantısını devre dışı bırakın. Mevcut filtrede ve DC'de hiçbir şey
  değişmediği için başka işlem gerekmez.
- [ ] Filtre sunucusu açık kalabilir; veriler ve kurallar sonraki deneme için
  korunur.

### 10. Geri dönüş planı (geçişten sonra)

Filtre devre dışı kalırsa veya ciddi bir sorun çıkarsa sırasıyla (her adım tek
başına geri alınabilir):

1. **DHCP:** İstemci ağlarının DNS sunucusunu eski değerine (mevcut filtre veya DC)
   döndürün.
   Kira süresi boyunca istemciler filtreyi kullanmaya devam eder; acil
   durumda `ipconfig /renew`.
2. **MikroTik:** `adfilter-remove.rsc`'yi içe aktarın ("MikroTik" bölümündeki "Geri alma" paragrafı);
   53 yönlendirmesi ve DoT/DoH engelleri kalkar.
3. **DC:** BIND yönlendiricilerini eski hâline (ör. mevcut filtre) döndürün ("DC
   üzerinden bypass").
4. **GPO:** Heartbeat ve logoff GPO bağlantılarını devre dışı bırakın.
5. **Sunucu:** `docker compose stop`. Veriler (volume'lar ve yedekler) kalır;
   yeniden `docker compose up -d` ile dönülür.

Filtre sunucusu kapalıyken DNS düğümleri son snapshot ile çalışmaya devam
eder; yalnızca düğüm sunucusu da kapanırsa DHCP/MikroTik geri alınmalıdır.

## Mimari

```
 PC (GPO görevi, curl --negotiate) ──HTTPS 443 /api/heartbeat──┐
 yönetici (tarayıcı: SSO veya form) ─ HTTPS 443 /, /api/v1 ────▶ adfilter-api ──▶ PostgreSQL
                                                    LDAPS 636 │   │   ▲   │ (kurallar, oturumlar, audit,
                              Samba AD DC ◀───────────────────┘   │   │   │  son bilinen gruplar)
                              (GSSAPI, keytab)         gRPC 8443  │   │   │ HTTPS 9443 (adfilter_api:
                                                   (token + TLS)  ▼   │   ▼  şema, TTL, log araması)
                                         adfilter-dns (CoreDNS + adfilter)  ×2 ──HTTPS 9443──▶ ClickHouse
                                         bellekte snapshot + diskte son durum   (adfilter_node:  (dns_log +
                                         sorgu logu kuyruğu + disk tamponu       yalnızca INSERT) saatlik özetler)
                                         durum raporu (POST /v1/status, 8443)

 adfilter-api, adfilter-dns ──GELF TCP (TLS isteğe bağlı)──▶ Graylog   (servis logları + audit; ham sorgu logu yok)
 adfilter-api ──SMTP (STARTTLS/TLS)──▶ e-posta: uyarılar, zamanlanmış rapor
 adfilter-backup ──pg_dump + ClickHouse özetleri──▶ ADFILTER_BACKUP_DIR (14 gün)
```

- **Durum akışı:** Her yazma işlemi transaction içinde `bump_state()` ile durum
  sürümünü artırır ve `state_changes` tablosuna yazar. `NOTIFY` ile API haberdar
  olur. Düğüm `Watch(have_version)` çağırır; önce eksiğini alır (delta, gerekirse
  tam snapshot), sonra canlı değişiklikleri. 30 sn'de bir keepalive gelir.
- **Kategori listeleri:** Akışta yalnızca ID ve SHA256 özeti gider. Düğüm
  listeyi `GET /v1/categories/{id}/{sha256}` ile (gzip) indirir, özetini doğrular
  ve diskte cache'ler.
- **Oturumlar:** Kullanıcı veya grup değişince delta gider. `last_seen` toplu
  "touch" olarak gider. Sona erme zamanını düğüm `last_seen + TTL` ile hesaplar.
- **Dayanıklılık:** Düğüm son durumu `state_dir/state.json`'a (checksum'lı)
  yazar. API düşerse son snapshot ile devam eder. API kapalıyken yeniden
  başlarsa diskten açılır. Snapshot `max_age`'den eskiyse uyarı loglar.
- **Acil durum modu:** API'ye `startup_timeout` içinde ulaşılamıyor ve diskte
  geçerli snapshot yoksa, `on_unavailable fail_open` (varsayılan) düğümü
  `emergency_config`'teki statik YAML ile açar (`deploy/emergency.yaml`, imaja
  gömülü). Bu yapılandırma yerleşik `doh-bypass`'ı ve, düğümün diskinde
  kontrol düzleminden son alınmış listeleri varsa, `malware`, `phishing`,
  `cryptojacking` ve `hagezi-tif`'i engeller (`cached: true` kategoriler;
  bkz. "Acil durum yapılandırması"). Durum açılışta ve dakikada bir ERROR
  logu, Graylog olayı (`emergency_mode`) ve `coredns_adfilter_emergency_mode`
  metriği (1) olarak görünür. API'ye bağlanınca kendiliğinden normal moda
  dönülür; düğüm bu dönemi API'ye bildirir ve e-posta uyarısı gider.
  `fail_closed` düğümü açmaz. Acil durum yapılandırması her açılışta
  doğrulanır. Diğer metrikler: `coredns_adfilter_control_plane_connected`,
  `coredns_adfilter_snapshot_version`.
- **Durum raporu:** Düğüm bağlıyken 30 sn'de bir API'ye snapshot sürümünü, acil
  durum dönemlerini, eksik listeleri, sorgu logu kuyruğunu ve disk tamponunu
  bildirir. Sistem durumu sayfası ve e-posta uyarıları bu raporları kullanır.
- **Kimlik:** Düğümler için TLS üzerinden düğüm başına token kullanılır. Token
  veritabanında SHA-256 olarak saklanır, karşılaştırma sabit zamanlıdır ve iptal
  edilen token'ın açık akışı hemen kapanır. Web arayüzü AD kullanıcılarıyla
  (Kerberos SSO veya form) çalışır; yetkiler rol gruplarından gelir. Yapılandırmadaki
  yönetici token'ları acil erişim yoludur (bkz. "Web arayüzü").

| Paket | Görev |
|---|---|
| `internal/policy` | Saf kural çözümleyici `Resolve(ip, session, rules, now)`, zamanlama |
| `internal/domain`, `internal/filter` | Suffix eşleştirme, kategori indeksi, politika değerlendirme |
| `internal/engine` | Snapshot ve `Decide`; DNS ve API simülasyonu aynı kodu kullanır |
| `internal/state` | Ham durum modeli, delta uygulama, Snapshot derleyici (YAML/API ortak) |
| `internal/config` | Statik YAML modu |
| `internal/db` | goose migration'ları (gömülü) ve sqlc sorguları (`dbq`) |
| `internal/store` | Transaction'lar, doğrulama, audit, sürüm/delta, düğüm token'ları |
| `internal/api` | Yönetim REST API'si, yetki denetimi (token veya web oturumu, CSRF) |
| `internal/authz` | Yetkiler (`view`, `manage`, `logs`) ve rol grubu eşlemesi |
| `internal/webauth` | Web girişi: Kerberos SSO, LDAPS form girişi, kilitleme koruması, oturumlar |
| `internal/webui`, `web/` | React arayüzü (Vite + TypeScript + Tailwind); binary'ye gömülür |
| `internal/updater` | Blocklist güncelleyicisi (UT1, Hagezi, URL): zamanlama, doğrulama, onay bekleyen liste |
| `internal/blockpage` | Engelleme sayfası (Host/SNI panel adı değilse) |
| `internal/krb` | Keytab (yalnızca AES), Kerberos yapılandırması, SPNEGO doğrulama |
| `internal/addir` | LDAP: TLS kanal bağlamalı GSSAPI bind, `tokenGroups`, SID→ad |
| `internal/identity` | Kullanıcı→SID+gruplar; cache, LDAP kesintisinde son bilinen gruplar |
| `internal/heartbeat` | `/api/heartbeat`, `/api/logoff`, istek sınırları, toplu `last_seen` yayını |
| `internal/stream` | gRPC `StateService`, LISTEN/NOTIFY hub'ı, liste indirme ucu |
| `internal/nodeclient` | Düğüm tarafı: akış, liste indirme, diske kayıt |
| `internal/blob` | İçerik özetiyle adreslenen liste deposu |
| `internal/clickhouse` | ClickHouse HTTPS istemcisi (gzip insert, parametreli sorgu) |
| `internal/querylog` | Düğüm tarafı sorgu logu: kuyruk, toplu gönderim, disk tamponu |
| `internal/logdb` | API tarafı: ClickHouse şeması (migration'lar), saklama süresi, log araması, dashboard ve rapor sorguları |
| `internal/report` | Kategori, grup, domain ve kullanıcı raporları (CSV), e-posta özeti |
| `internal/alerts` | Uyarı denetimleri: tekrar göndermeme, "düzeldi" bildirimi, tek seferlik olaylar |
| `internal/mail` | SMTP (STARTTLS/TLS, AUTH PLAIN), CSV ekleri |
| `internal/gelf` | Graylog GELF TCP göndericisi ve slog köprüsü (düşürme + metrik) |
| `internal/nodestatus` | Düğüm durum raporu (sürüm, acil durum dönemleri, log kuyruğu, disk tamponu) |
| `internal/backup`, `cmd/adfilter-backup` | PostgreSQL ve ClickHouse yedekleme/geri yükleme |
| `plugin/adfilter`, `cmd/adfilter-dns` | CoreDNS plugin'i (`config` veya `api` modu) |
| `cmd/adfilter-api` | Kontrol düzlemi |

## Geliştirme

Go, Docker içinde (`golang:1.27.4`; derleme ve kod üretimi aynı imaj; `go.mod`'daki `go 1.26.0` en düşük dil sürümüdür) host kullanıcısıyla çalışır. Modül cache'i
`adfilter-gocache` volume'unda tutulur. Testler geçici bir PostgreSQL konteyneri
(`adfilter-test-pg`, tmpfs), bir Samba AD DC konteyneri (`adfilter-test-ad`) ve
bir ClickHouse konteyneri (`adfilter-test-ch`, tmpfs) kullanır.

```sh
make test       # test zinciri: test-go + test-web + vuln + ui-audit
make test-web   # arayüzün saf mantık testleri (node --test, ek paket yok)
make test-go    # go test -race ./...  (PostgreSQL'i, Samba DC'yi ve ClickHouse'u kendisi başlatır)
make vuln       # govulncheck (v1.8.0): kodun çağırdığı bilinen açık varsa başarısız
make ui-audit   # npm audit --audit-level=moderate
make vet
make load       # 5.000 sorgu/sn uçtan uca yük testi (p99 ek gecikme < 5 ms)
make load LOAD_LISTS=/yol/listeler   # aynısı gerçek listelerle (<kategori>.txt dosyaları)
make generate   # protoc + sqlc (adfilter-tools imajı)
make image      # adfilter-dns:dev ve adfilter-api:dev (arayüz Node aşamasında derlenip gömülür)
make ui         # web/ -> web/dist (npm ci + tsc + vite build, Node imajında)
make ui-lock    # web/package-lock.json'u yeniden üretir (bkz. aşağı)
make testdb-stop testad-stop testch-stop
```

`make vuln` ve `make ui-audit` ağ erişimi ister (Go açık veritabanı ve npm
kayıt sunucusu). govulncheck de en az iki hafta önce yayımlanmış sürüme
sabitlenir (`GOVULNCHECK_VERSION`). Son denetimde: kodu etkileyen açık
yok; `golang.org/x/crypto/openpgp` bakımsız olarak raporlanır (düzeltmesi yok,
kod bu paketi içe aktarmaz). CoreDNS üzerinden gelen etcd istemcisi açığı
(GO-2026-6107) için etcd modülleri v3.6.14'e yükseltildi. `npm audit`: 0 açık.

Arayüz `node:24.21.0` imajında derlenir. Paketler tam sürüme sabitlenmiştir ve
`npm ci` kilit dosyasına birebir uyar. Kilit dosyası `make ui-lock` ile
`npm install --before=$(NPM_BEFORE)` kullanılarak üretilir. Böylece dolaylı
bağımlılıklar da en az iki hafta önce yayımlanmış sürümlerle sınırlanır.
Paket eklerken veya güncellerken `Makefile`'daki `NPM_BEFORE` tarihini
ilerletin. Yerel geliştirmede API'yi `web.dir: web/dist` (veya
`ADFILTER_WEB_DIR`) ile başlatırsanız arayüz diskten sunulur. Gömülü
derlemede arayüz yoksa bir bilgi sayfası gösterilir.

Test ClickHouse'u (`test/clickhouse`) üretimdeki `deploy/clickhouse`
yapılandırmasını aynen kullanır. Açılışta geçici bir CA ve sertifika ile sabit
test parolaları üretir; testler bunları `adfilter-test-ch` volume'undan okur.
`ADFILTER_TEST_CH_DIR` tanımlı değilse ClickHouse testleri atlanır.

Test DC'si (`test/samba`) üretimle aynı olsun diye Debian'ın `samba` paketini
kullanır ve Samba varsayılanlarıyla (`ldap server require strong auth = yes`)
çalışır. Her açılışta `EXAMPLE.INTERNAL` realm'i sıfırdan kurulur:

- `svc_adfilter`: yalnızca AES, `HTTP/filtre.example.internal` SPN'i.
- `ahmet` → Muhasebe; ayrıca Duyurular dağıtım grubunda.
- `veli` → Yazilim → Teknik (iç içe).
- `PC01$` makine hesabı.
- Web rolleri: `yonetici` (BT-Yonetim üzerinden iç içe DNSFilter-Admins, ayrıca
  DNSFilter-LogViewers), `izleyici` (DNSFilter-Viewers), `denetci`
  (DNSFilter-LogViewers), `gecici` (doğrudan DNSFilter-Admins; grup değişikliği testi).
- `kilit`: hesap kilitleme eşiği 3 olan ince ayarlı parola ilkesi (PSO). Domain
  varsayılanı (eşik 0, kilitleme yok) değiştirilmez.

LDAPS sertifikası, aşağıdaki openssl adımlarıyla kurulan bir iç CA'dan gelir.
Provision sysvol ACL'leri için `security.*` xattr'ları yazdığından konteyner
`CAP_SYS_ADMIN` ile çalışır. Testler keytab, CA ve SID'leri `adfilter-test-ad`
volume'undan okur. `ADFILTER_TEST_AD_DIR` tanımlı değilse AD testleri atlanır.

## Kurulum (docker compose)

```sh
./scripts/init-secrets.sh        # ./secrets: DB ve ClickHouse parolaları, yönetici ve metrik token'ı, geliştirme sertifikası
mkdir -p backups && chown 65532:65532 backups   # yedek dizini (ADFILTER_BACKUP_DIR)
# AD_DOMAIN=example.internal, AD_DNS_1=10.0.0.10 ve AD_LDAP_URL=ldaps://dc1.example.internal varsayılandır;
# AD_DNS_2 opsiyonel yedektir (AD_DNS_POLICY, aşağıda). Heartbeat için secrets/adfilter.keytab (aşağıda) gerekir.
# AD olmadan denemek için ADFILTER_KEYTAB_FILE= (boş) verin; heartbeat 503 döner,
# web girişi kapanır ve yalnızca yönetici token'ı kullanılabilir.
docker compose up -d postgres clickhouse adfilter-api
# Arayüz: https://filtre.example.internal/ (AD'de DNSFilter-* gruplarına üye kullanıcılar)

# Düğüm token'ı (yalnızca bir kez gösterilir)
T=$(cat secrets/admin_token)
curl --cacert secrets/tls/ca.pem --resolve filtre.example.internal:443:127.0.0.1 \
     -H "Authorization: Bearer $T" \
     -X POST https://filtre.example.internal/api/v1/nodes -d '{"name":"dns1"}'
# dönen "token" değerini secrets/node_token dosyasına yazın

docker compose up -d adfilter-dns adfilter-backup
```

Compose'un diğer ortam değişkenleri (`.env` dosyasına yazılabilir):

| Değişken (varsayılan) | Anlam |
|---|---|
| `ADFILTER_METRICS_ALLOW` (boş: yalnızca konteyner) | `/metrics` (8443) izin listesi, virgülle ayrılmış IP/CIDR; token `secrets/metrics_token` |
| `ADFILTER_GELF_ADDRESS` (`off`), `ADFILTER_GELF_TLS` (`false`) | Düğümün acil durum modundaki Graylog adresi; normalde paneldeki ayar kullanılır |
| `ADFILTER_GELF_CA_FILE` (boş: `tls_ca`) | Graylog TLS sertifikasını imzalayan CA (API) |
| `ADFILTER_RADIUS_CALLERS`, `ADFILTER_RADIUS_SUBNETS` (boş: kapalı) | RADIUS oturum API'si: izinli çağıran (RADIUS sunucusu) ve oturum yazılabilecek subnet'ler, virgülle ayrılmış IP/CIDR; token `secrets/radius_token` (bkz. "RADIUS oturumları (hotspot)") |
| `ADFILTER_BACKUP_DIR` (`./backups`), `ADFILTER_BACKUP_TIME` (`02:30`), `ADFILTER_BACKUP_KEEP_DAYS` (`14`) | Yedekleme |
| `ADFILTER_DNS_MEMORY` (`1g`), `ADFILTER_DNS_GOMEMLIMIT` (`800MiB`) | DNS düğümü bellek sınırı |
| `ADFILTER_API_HOSTNAME` (`adfilter`) | API konteynerinin adı: Graylog'daki `source`/`node` ve SMTP EHLO |
| `ADFILTER_API_MEMORY` (`1536m`), `ADFILTER_API_GOMEMLIMIT` (`1200MiB`) | API bellek sınırı |
| `ADFILTER_CLICKHOUSE_MEMORY` (`2g`), `ADFILTER_PG_MEMORY` (`1g`) | ClickHouse ve PostgreSQL bellek sınırı |

Üretimde `secrets/tls/cert.pem` ve `key.pem` iç CA'nın imzaladığı filtre
sertifikasıyla, `secrets/tls/ca.pem` ise iç CA'nın kök sertifikasıyla
değiştirilmelidir (bkz. "İç CA"). Aynı `ca.pem` her yerde kullanılır: DNS
düğümleri API'yi ve ClickHouse'u, API de ClickHouse'u ve DC'nin LDAPS
sertifikasını onunla doğrular. ClickHouse, API ile aynı sertifikayı kullanır.
Portlar `ADFILTER_HTTPS_PORT`, `ADFILTER_HTTP_PORT` (80; HTTPS yönlendirmesi
ve engelleme sayfası), `ADFILTER_NODE_PORT`, `ADFILTER_DNS_PORT` ve
`ADFILTER_CLICKHOUSE_PORT` (9443) ile değiştirilebilir; `<ip>:<port>` biçimi
tek adrese bağlar. DNS düğümünün adı `ADFILTER_NODE_NAME` ile verilir
(varsayılan `dns1`); loglarda bu ad görünür. Statik YAML modu için
`deploy/Corefile.static` ve `configs/adfilter.example.yaml` kullanılabilir.

> **Sunucuyu yalnızca iç ağlara açın.** Compose tüm portları (53, 80, 443,
> 8443, 9443) bütün arayüzlerde yayınlar; Corefile'da erişim listesi veya hız
> sınırı yoktur, varsayılan politika hiçbir şeyi engellemez. İnternetten
> erişilebilir bir adreste (DMZ, NAT'sız VM, bulut) açık özyinelemeli
> çözümleyici DNS yansıtma saldırılarında araç olur, 8443/9443 ise düğüm
> token'larını ve tüm sorgu loglarını taşır. Önüne güvenlik duvarı koyun;
> uzak düğüm yoksa 8443 ve 9443'ü yerele bağlayın
> (`ADFILTER_NODE_PORT=127.0.0.1:8443`, `ADFILTER_CLICKHOUSE_PORT=127.0.0.1:9443`),
> varsa yalnızca düğüm adresine açın (bkz. "Sorgu logları", DOCKER-USER kuralı).

API'nin AD ile ilgili ortam değişkenleri (compose varsayılanı parantez içinde):

| Değişken | Anlam |
|---|---|
| `ADFILTER_KEYTAB_FILE` (`/run/secrets/keytab`) | Boşsa heartbeat kapalı |
| `AD_REALM` → `ADFILTER_KRB5_REALM` (`EXAMPLE.INTERNAL`) | Kerberos realm'i |
| `ADFILTER_FQDN` → `ADFILTER_SPN` (`HTTP/filtre.example.internal`) | Heartbeat SPN'i |
| `AD_SERVICE_ACCOUNT` → `ADFILTER_SERVICE_ACCOUNT` (`svc_adfilter`) | LDAP'a bağlanan hesap |
| `AD_LDAP_URL` → `ADFILTER_LDAP_URL` (`ldaps://dc1.example.internal`) | DC'nin tam adı; IP olmaz (sertifika ve `ldap/<fqdn>` SPN'i) |
| `ADFILTER_LDAP_CA_FILE` (`/run/secrets/tls_ca`) | DC sertifikasını imzalayan iç CA |
| `ADFILTER_LDAP_BASE_DN` (realm'den: `DC=example,DC=internal`) | Arama tabanı |

API konteyneri DC'nin adını `AD_DNS_1`'den çözer (compose'daki `dns:` ayarı).
Kerberos için API sunucusunun saati DC ile en fazla 5 dk farklı olabilir; NTP
kullanın.

## Uzak DNS düğümü (dns2)

İkinci DNS düğümü ayrı bir sunucuda (dns2) yalnızca `adfilter-dns`'i
çalıştırır. Compose dosyası `deploy/dns2/docker-compose.yml`'dir (proje adı
`adfilter-dns2`); sertleştirme ana compose'daki düğümle aynıdır (65532
kullanıcısı, salt okunur kök, `cap_drop: [ALL]`, `no-new-privileges`, 1 GB
bellek, `GOMEMLIMIT=800MiB`, healthcheck, `restart: unless-stopped`). Düğüm
API'ye `filtre.example.internal:8443` (gRPC, düğüm token'ı), ClickHouse'a
`https://filtre.example.internal:9443` (`adfilter_node`, yalnızca INSERT) üzerinden
bağlanır; ikisini de iç CA kökü (`ca.pem`) ile doğrular. Aşağıda `<dns2 IP>`
dns2'nin adresidir.

**İmaj:** dns2'de derlenmez. Filtre sunucusunda derlenen `adfilter-dns:dev`
`docker save` ile dışa aktarılıp dns2'de `docker load` ile yüklenir; böylece
iki düğüm aynı imajla çalışır, dns2'ye kaynak kodu, Go derleyicisi ve internet
erişimi gerekmez. Compose dosyasında `build` yoktur ve `pull_policy: never`
olduğundan imaj bir kayıt deposundan çekilmeye çalışılmaz.

**Ön koşullar**

- dns2: Linux, Docker Engine 24+ ve compose v2; 2 vCPU, 2 GB bellek, 20 GB
  disk ("Sunucu gereksinimleri"). Saat NTP ile senkron olmalıdır.
- Ağ erişimi:

  | Kaynak → hedef | Port | Amaç |
  |---|---|---|
  | dns2 → filtre sunucusu | TCP 8443 | Kontrol düzlemi (gRPC) ve durum raporu |
  | dns2 → filtre sunucusu | TCP 9443 | Sorgu logları (ClickHouse) |
  | dns2 → AD DNS (`AD_DNS_1`, `AD_DNS_2`) | UDP/TCP 53 | İç domain ve `filtre.example.internal` çözümü |
  | dns2 → dış çözümleyiciler (`UPSTREAM_1/2`) | UDP/TCP 53 | Dış sorgular |
  | İstemciler → dns2 | UDP/TCP 53 | DNS |

  Filtre sunucusundaki 9443 kuralı `<dns2 IP>`'yi kabul etmelidir (bkz.
  "Sorgu logları": `DOCKER-USER` kuralları).
- `filtre.example.internal` AD DNS'te `<filtre sunucusunun IP'si>`'ne çözülmelidir
  ("AD kurulumu"ndaki A kaydı). Konteyner adı `AD_DNS_1` üzerinden çözer
  (compose'daki `dns:`); dns2'nin `/etc/resolv.conf`'u kullanılmaz. AD DNS'e
  ulaşılamazken de API'ye bağlanabilmek için compose dosyasındaki yorumlu
  `extra_hosts` satırını açabilirsiniz.
- dns2'de 53 boş olmalıdır: `ss -lunp 'sport = :53'; ss -ltnp 'sport = :53'`.
  `systemd-resolved` 127.0.0.53:53'ü tutuyorsa düğümü yalnızca sunucunun
  adresine bağlayın: `.env`'de `ADFILTER_DNS_PORT=<dns2 IP>:53`.

**dns2'deki dizin yapısı**

```
/opt/adfilter-dns2/                      (root, 755)
├── docker-compose.yml                    ← deploy/dns2/docker-compose.yml (644)
├── .env                                  isteğe bağlı (600), aşağıdaki tablo
└── secrets/                              (root, 700)
    ├── node_token                        dns2'nin düğüm token'ı (644)
    ├── clickhouse_node_password          ← filtre sunucusu secrets/clickhouse_node_password (644)
    └── tls/                              (700)
        └── ca.pem                        ← filtre sunucusu secrets/tls/ca.pem (644)
```

Yalnızca bu üç sır kopyalanır. Yönetici ve metrik token'ı, filtre
sertifikası ve anahtarı, veritabanı ve `adfilter_api` parolaları, keytab ve
`secret_key` dns2'ye **kopyalanmaz**. Sır dosyaları 644'tür (konteyner 65532
kullanıcısıyla okur; compose sırları bind mount eder), dizinler 700 kalır. Repo
içinde `deploy/dns2/secrets/` `.gitignore`'dadır.

**Kurulum**

1. Filtre sunucusunda dns2 için düğüm token'ı oluşturun (yalnızca bir kez
   gösterilir; panelde düğüm bu adla görünür):

   ```sh
   cd /opt/adfilter
   T=$(cat secrets/admin_token)
   curl --cacert secrets/tls/ca.pem --resolve filtre.example.internal:443:127.0.0.1 \
        -H "Authorization: Bearer $T" \
        -X POST https://filtre.example.internal/api/v1/nodes -d '{"name":"dns2"}'
   # dönen "token" değerini 3. adımda dns2'de secrets/node_token dosyasına yazın
   ```

2. Filtre sunucusunda imajı derleyip dışa aktarın ve dosyaları dns2'ye
   kopyalayın (önce dns2'de dizinleri oluşturun: 3. adımın ilk satırı):

   ```sh
   cd /opt/adfilter
   docker compose build adfilter-dns
   docker save adfilter-dns:dev | gzip > /root/adfilter-dns.tar.gz
   scp /root/adfilter-dns.tar.gz root@<dns2 IP>:/root/
   scp deploy/dns2/docker-compose.yml root@<dns2 IP>:/opt/adfilter-dns2/
   scp secrets/clickhouse_node_password root@<dns2 IP>:/opt/adfilter-dns2/secrets/
   scp secrets/tls/ca.pem root@<dns2 IP>:/opt/adfilter-dns2/secrets/tls/
   ```

3. dns2'de:

   ```sh
   install -d -m 755 /opt/adfilter-dns2 && install -d -m 700 /opt/adfilter-dns2/secrets /opt/adfilter-dns2/secrets/tls
   # (2. adımdaki scp'ler burada)
   cd /opt/adfilter-dns2
   # token: komutu çalıştırıp token'ı yapıştırın, Enter ve Ctrl-D (kabuk geçmişine girmez)
   cat > secrets/node_token
   chmod 644 docker-compose.yml secrets/node_token secrets/clickhouse_node_password secrets/tls/ca.pem
   gunzip -c /root/adfilter-dns.tar.gz | docker load
   docker compose -f /opt/adfilter-dns2/docker-compose.yml config --quiet
   docker compose -f /opt/adfilter-dns2/docker-compose.yml up -d
   ```

İsteğe bağlı `.env` değerleri (`/opt/adfilter-dns2/.env`; varsayılan parantez
içinde):

| Değişken (varsayılan) | Anlam |
|---|---|
| `ADFILTER_API` (`filtre.example.internal:8443`) | Kontrol düzlemi; ad, filtre sertifikasının SAN'ında olmalı |
| `ADFILTER_LOG_URL` (`https://filtre.example.internal:9443`) | ClickHouse; `off` loglamayı kapatır |
| `ADFILTER_NODE_NAME` (`dns2`) | Konteyner adı; sorgu loglarındaki `node` |
| `ADFILTER_DNS_PORT` (`53`) | Yayınlanan port; tek adres için `<dns2 IP>:53` |
| `ADFILTER_DNS_IMAGE` (`adfilter-dns:dev`) | Çalışacak imaj (geri alma için `adfilter-dns:prev`) |
| `AD_DOMAIN` (`example.internal`), `AD_DNS_1` (`10.0.0.10`), `AD_DNS_2` (boş) | AD domaini ve DNS sunucuları |
| `AD_DNS_POLICY` (`sequential`) | AD DNS seçimi: `sequential` AD_DNS_2'yi yalnızca AD_DNS_1 cevap vermezse kullanır; `random` / `round_robin` ikisine dağıtır (aşağıda "AD DNS yedeği") |
| `UPSTREAM_1` (`1.1.1.1`), `UPSTREAM_2` (`9.9.9.9`) | Dış çözümleyiciler |
| `ADFILTER_ON_UNAVAILABLE` (`fail_open`) | API'ye ulaşılamıyor ve snapshot yoksa davranış |
| `ADFILTER_LOG_SPOOL_MAX` (`1GB`) | Disk tamponu üst sınırı |
| `ADFILTER_GELF_ADDRESS` (`off`), `ADFILTER_GELF_TLS` (`false`) | Acil durum modundaki Graylog adresi |
| `ADFILTER_DNS_MEMORY` (`1g`), `ADFILTER_DNS_GOMEMLIMIT` (`800MiB`) | Bellek sınırı |

Düğümün durumu (`state_dir`: son snapshot, kategori listeleri ve sorgu logu
disk tamponu `logspool`) `adfilter-dns2_dnsstate` volume'undadır. API'ye
ulaşılamazsa düğüm bu snapshot'la, hiç yoksa acil durum yapılandırmasıyla
açılır; ClickHouse'a ulaşılamazsa loglar en fazla 1 GB tamponda bekler.

**Doğrulama**

```sh
# dns2'de
docker compose -f /opt/adfilter-dns2/docker-compose.yml ps          # STATUS: (healthy); en geç ~90 sn
docker compose -f /opt/adfilter-dns2/docker-compose.yml logs --tail 50 adfilter-dns
#   beklenen: "kontrol düzleminden tam snapshot alındı (sürüm N)" ve
#   "sorgu logları https://filtre.example.internal:9443 adresine yazılıyor (düğüm dns2, ...)";
#   "acil durum", "x509" veya "Unauthenticated" görünmemeli

# istemci ağındaki bir makineden
dig @<dns2 IP> example.com +short                # çözülür
dig @<dns2 IP> example.com +tcp +short           # TCP de çalışır
dig @<dns2 IP> dc1.example.internal +short              # iç domain AD DNS'ten
dig @<dns2 IP> use-application-dns.net           # status: NXDOMAIN (yerleşik doh-bypass)

# filtre sunucusunda: düğüm bağlı mı
cd /opt/adfilter && T=$(cat secrets/admin_token)
curl -s --cacert secrets/tls/ca.pem --resolve filtre.example.internal:443:127.0.0.1 \
     -H "Authorization: Bearer $T" https://filtre.example.internal/api/v1/status \
     | jq '.nodes[] | {name, connected, last_addr, last_version}'
```

Panelde **Sistem durumu → DNS düğümleri**: dns2 "bağlı", adresi
`<dns2 IP>`, snapshot sürümü güncel sürüme eşit, ClickHouse'a yazıyor, disk
tamponu boş. Sorgu logunda (`logs` yetkisi) `node=dns2` ile yukarıdaki test
sorguları birkaç saniye içinde görünür.

**Güncelleme** (dns1 ve dns2'yi sırayla güncelleyin; biri her zaman cevap
verir):

```sh
# filtre sunucusunda: dns1 ile aynı imaj
cd /opt/adfilter
docker compose build adfilter-dns && docker compose up -d adfilter-dns
docker save adfilter-dns:dev | gzip > /root/adfilter-dns.tar.gz
scp /root/adfilter-dns.tar.gz root@<dns2 IP>:/root/
# compose dosyası değiştiyse:
scp deploy/dns2/docker-compose.yml root@<dns2 IP>:/opt/adfilter-dns2/

# dns2'de
docker tag adfilter-dns:dev adfilter-dns:prev     # geri alma için önceki imaj
gunzip -c /root/adfilter-dns.tar.gz | docker load
docker compose -f /opt/adfilter-dns2/docker-compose.yml up -d
docker compose -f /opt/adfilter-dns2/docker-compose.yml ps     # (healthy)
```

Volume korunur; düğüm diskteki snapshot'la hemen açılır, tampondaki loglar
gönderilmeye devam eder.

**Geri alma ve durdurma** (dns2'de)

```sh
# önceki imaja dönüş (kalıcı olması için .env'e yazılır)
echo 'ADFILTER_DNS_IMAGE=adfilter-dns:prev' >> /opt/adfilter-dns2/.env
docker compose -f /opt/adfilter-dns2/docker-compose.yml up -d
# sorun giderilince satırı .env'den silip yeniden "up -d"

# durdurma: konteyner kaldırılır, volume (snapshot, listeler, gönderilmemiş loglar) kalır
docker compose -f /opt/adfilter-dns2/docker-compose.yml down
# yeniden başlatma
docker compose -f /opt/adfilter-dns2/docker-compose.yml up -d
```

- `down -v` kullanmayın: volume silinir, tamponda bekleyen sorgu logları
  kaybolur ve düğüm bir sonraki açılışta API'ye ulaşamazsa listesiz acil durum
  yapılandırmasıyla açılır.
- dns2'yi uzun süre kapatmadan önce istemcilerin (DHCP, elle verilen DNS)
  yalnızca dns1'i kullandığından emin olun. dns2 kapalıyken panelde "DNS
  düğümü bağlı değil" uyarısı gelir.
- Düğümü kalıcı olarak kaldırmak için ayrıca token'ını iptal edin: panelde veya
  `DELETE /api/v1/nodes/{id}` (id: `GET /api/v1/nodes`).

## Kimlik ve oturumlar

İstemciler GPO zamanlanmış göreviyle, oturum açılışında ve 5 dakikada bir
`/api/heartbeat` çağırır:

1. curl ilk isteği başlıksız gönderir. API `401` ve `WWW-Authenticate: Negotiate`
   döner; curl Kerberos biletiyle tekrar dener.
2. Bilet, keytab'daki `HTTP/filtre.example.internal` AES anahtarıyla çözülür. Kullanıcı
   adı yalnızca biletten alınır, istek parametrelerine bakılmaz. Realm `EXAMPLE.INTERNAL`
   değilse veya hesap makine hesabıysa (`...$`) istek reddedilir.
3. İstemci IP'si TCP bağlantısının kaynak adresidir. Güvenilir proxy listesi
   (`heartbeat.trusted_proxies`) boş olduğu için `X-Forwarded-For` kullanılmaz.
4. Kullanıcının SID'i ve iç içe güvenlik grupları LDAPS üzerinden `tokenGroups`
   ile okunur; dağıtım grupları gelmez. Kullanıcı bilgisi 10 dk, SID→grup adı
   1 saat cache'lenir. Son başarılı sonuç PostgreSQL'e de yazılır.
5. Oturum (IP, kullanıcı, SID, gruplar, `last_seen`) kaydedilir; aynı IP'deki
   eski oturum ezilir. Kullanıcı veya gruplar değiştiyse DNS düğümlerine hemen
   delta gider. Yalnızca `last_seen` değiştiyse 15 sn'de bir toplu "touch" gider.
   Oturum `last_seen + TTL` (varsayılan 15 dk) dolunca düşer.
6. Cevap düz metindir: `ok <kullanıcı> <ip> <etkin politika>`.

| Durum | Cevap |
|---|---|
| Başarılı | `200 ok ahmet 10.1.2.3 Personel` |
| Çok kullanıcılı IP | `200 ok ahmet 10.1.2.3 Sunucular (çok kullanıcılı IP: oturum kaydedilmedi)` |
| `Authorization` başlığı yok | `401` + `WWW-Authenticate: Negotiate` |
| Geçersiz bilet: yanlış anahtar, süresi dolmuş, tekrar, saat farkı, başka realm, NTLM | `401`; WARN logu ve `adfilter_heartbeat_auth_failures_total{reason}` |
| IP başına dakikada 30 istek aşıldı | `429` + `Retry-After` |
| Aynı IP'den 10 dk içinde 5 başarısız Kerberos denemesi | `429`; bu sürede bilete bakılmaz |
| Makine hesabı, dizinde olmayan veya devre dışı kullanıcı | `403` |
| Tarayıcı isteği (`Origin` veya çapraz site `Sec-Fetch-Site`) | `403` |

**İstemciden bağımsız tamamlama:** Kerberos bileti doğrulandıktan sonraki
işler (dizin sorgusu, politika, oturum kaydı) istemci bağlantısına bağlı
değildir; `curl --max-time` dolup istemci ayrılsa da kendi zaman aşımıyla
(`heartbeat.work_timeout`, varsayılan 30 sn) tamamlanır ve oturum kaydedilir.

**Yavaş heartbeat:** `heartbeat.slow_log` süresini (varsayılan 2 sn) aşan veya
istemcisi cevabı beklemeden ayrılan istekler `event=heartbeat_slow` WARN
loguyla aşama süreleriyle yazılır, ör.
`stages="auth=0.2ms ldap_wait=0s ldap_user=0.8ms ldap_tokengroups=4.7ms ldap_sid_names=1.8ms db_directory_user=2.2ms lookup=9.6ms policy_snapshot=8.4ms policy=9.1ms save=3.2ms" client_gone=false`:

| Aşama | Anlamı |
|---|---|
| `auth` | Kerberos bileti doğrulama (yerel, keytab ile) |
| `ldap_wait` | Tek LDAP bağlantısını bekleme (eşzamanlı heartbeat'ler sırayla sorgulanır) |
| `ldap_dial` | LDAP bağlantısı kurma: KDC'den bilet, TLS, GSSAPI bind |
| `ldap_user` | Kullanıcı araması (sAMAccountName) |
| `ldap_tokengroups` | tokenGroups: iç içe tüm güvenlik grupları tek sorguda |
| `ldap_sid_names` | Grup SID'lerinin adları: 50 SID'e kadar tek OR sorgusu (1 saat cache) |
| `db_directory_user` | Son bilinen kimliğin PostgreSQL'e yazılması |
| `lookup` | Kimlik çözümlemenin toplamı (cache'teyse ~0) |
| `policy_snapshot` | Durum sürümü değiştiyse kurallar ve politikaların yeniden derlenmesi (kategori listeleri okunmaz; ms düzeyi) |
| `policy`, `save` | Etkin politika ve oturum kaydı (PostgreSQL) toplamları |

Ölçüm (test DC'si, aynı makinede, 32 iç içe grup, soğuk cache): tam soğuk
heartbeat ~22 ms, sıcak ~2 ms; 38 eşzamanlı soğuk heartbeat'te en yavaşı
~215 ms ve sürenin neredeyse tamamı `ldap_wait`. Üretimde süre DC'ye gidiş
dönüş ve Samba'nın tokenGroups süresiyle ölçeklenir; 5 sn'yi aşan bir
heartbeat'te hangi aşamanın uzadığı bu logdan okunur. Süre dağılımı
`adfilter_heartbeat_duration_seconds{endpoint,stage}` metriğindedir.

**Logoff:** `POST /api/logoff` aynı doğrulamayı yapar. İsteğin IP'sindeki oturumu
yalnızca oturumun sahibi olan kullanıcı (SID ile karşılaştırılır) silebilir.
Başkasının oturumu için `403`, oturum yoksa `404` döner. Logoff gelmezse TTL
yedek olarak oturumu düşürür.

**DNS ve oturum ayarları** (Ayarlar → DNS ve oturum, yalnızca `manage`):
varsayılan politika, saat dilimi, oturum süresi (`session_ttl_seconds`, 0 →
900 sn, en fazla 86400), engelleme cevabı TTL'i (`block_ttl`, boş → 60 sn),
muaf domainler, muaf sorguların loglanması (`log_exempt`) ve paylaşılan
makineler. Değişiklikler düğümlere durum akışıyla birkaç saniyede ulaşır,
denetim kaydına yazılır. Muaf domainlere `in-addr.arpa`, `ip6.arpa`, filtre
adı ve engelleme sayfası adı her zaman eklenir; liste boş bırakılsa da ters
DNS filtrelenmez. Simülasyonun iç domain için doğru sonuç vermesi için AD
domaini (`example.internal`) de listeye yazılmalıdır (gerçek sorgular Corefile'daki
ayrı blokla zaten DC'ye gider).

**Çok kullanıcılı makineler:** Ayarlardaki `shared_hosts` listesine (ör.
`"shared_hosts": ["10.0.5.20", "10.0.6.0/28"]`; statik YAML'da da
`shared_hosts`) eklenen adreslerde heartbeat oturum açmaz. Çözümleyici de bu
adreslerde oturuma bakmaz; yalnızca ip/subnet kuralları ve varsayılan politika
uygulanır.

**LDAP'a ulaşılamazsa:** Heartbeat'ler son bilinen gruplarla
sürer. Önce bellekteki kayıt, API yeniden başladıysa PostgreSQL'deki kayıt
kullanılır. Bu kayıt en fazla 24 saat eski olabilir (`ldap.stale_max`). Daha
eskiyse veya hiç yoksa oturum grupsuz açılır; o zaman kullanıcı adı kuralları
ve ağ kuralları uygulanır. Bağlantı kurulamazsa 30 sn boyunca yeniden denenmez,
böylece heartbeat'ler zaman aşımı beklemez. Durum şu şekilde görünür:

- `LDAP dizinine ulaşılamıyor; oturumlar son bilinen gruplarla sürdürülecek`
  (ERROR)
- Kullanıcı başına bir WARN logu; oturum grupsuz açılırsa ERROR
- Toparlanınca `LDAP dizinine erişim var`
- `adfilter_directory_up` (0/1) ve `adfilter_directory_stale_users` metrikleri

**Metrikler:** `https://<api>:8443/metrics` adresinde; token ve IP izin listesi
ister (bkz. "Metrikler"). Dizin ve heartbeat metrikleri:

- `adfilter_directory_up`
- `adfilter_directory_stale_users`
- `adfilter_directory_lookups_total{result}`
- `adfilter_heartbeat_requests_total{endpoint,result}`
- `adfilter_heartbeat_auth_failures_total{reason}`
- `adfilter_heartbeat_duration_seconds{endpoint,stage}` (stage: auth, lookup,
  policy, save, total)

Oturumlar `source` alanıyla kaydedilir. DC güvenlik olayı 4768 gibi ikinci bir
kaynak aynı `UpsertSession` yolunu kullanabilir.

## AD kurulumu (Samba AD DC)

Komutlar DC'de root olarak çalıştırılır.

**1. DNS kaydı ve servis hesabı**

```sh
samba-tool dns add localhost example.internal filtre A <filtre sunucusunun IP'si> -U administrator
samba-tool user create svc_adfilter --random-password --description="adfilter SPNEGO ve LDAP okuma"
samba-tool user setexpiry svc_adfilter --noexpiry
```

Hesap yalnızca okuma yapar. Parolasını kimse bilmez; keytab ile kullanılır.

Hesabı "Windows Authorization Access Group" grubuna da ekleyin. Bu grup,
kullanıcıların `tokenGroups` özniteliğini okuma iznini verir. Samba
varsayılanlarında bu izin zaten tüm kimliği doğrulanmış kullanıcılara açıktır
(test DC'sinde üyelik olmadan çalışır). Ancak dizin okuma izinleri
sıkılaştırılırsa grup üyeliği gerekir; eklemek zararsızdır.

```sh
samba-tool group addmembers "Windows Authorization Access Group" svc_adfilter
samba-tool group listmembers "Windows Authorization Access Group"
```

**2. Hesapta yalnızca AES**

Hesabın desteklediği şifreleme türlerini AES128 + AES256 (`0x18` = 24) yapın.
Böylece KDC bu hesabın servisleri için RC4 bileti vermez:

```sh
DN=$(samba-tool user show svc_adfilter --attributes=dn | sed -n 's/^dn: //p')
printf 'dn: %s\nchangetype: modify\nreplace: msDS-SupportedEncryptionTypes\nmsDS-SupportedEncryptionTypes: 24\n' "$DN" \
    | ldbmodify -H /var/lib/samba/private/sam.ldb
samba-tool user show svc_adfilter --attributes=msDS-SupportedEncryptionTypes
```

Samba, parola atandığında AES anahtarlarını üretir (domain işlev düzeyi 2008 ve
üstü). Hesap daha eski bir düzeyde oluşturulduysa anahtarları yeniden üretmek
için şu komutu çalıştırın:

```sh
samba-tool user setpassword svc_adfilter --random-password
```

**3. SPN**

```sh
samba-tool spn add HTTP/filtre.example.internal svc_adfilter
samba-tool spn list svc_adfilter
```

**4. Keytab**

Keytab'da iki principal olmalıdır: heartbeat'leri doğrulamak için
`HTTP/filtre.example.internal`, LDAP'a GSSAPI ile bağlanmak için `svc_adfilter`.

```sh
samba-tool domain exportkeytab /root/adfilter.keytab --principal=HTTP/filtre.example.internal
samba-tool domain exportkeytab /root/adfilter.keytab --principal=svc_adfilter
klist -ke /root/adfilter.keytab     # aes256 ve aes128 girdileri görünmeli
```

Samba hesabın NT özetini her zaman tuttuğu için `exportkeytab`,
`svc_adfilter` (ve SPN) için bir RC4 (`arcfour-hmac`) girdisi de yazar. API
yalnızca AES anahtarlarını yükler, diğerlerini açılışta WARN loguyla bildirip
yok sayar. Yani RC4 girdilerini silmek zorunlu değildir; dosyayı temiz tutmak
için `ktutil` ile silebilirsiniz:

```
ktutil
ktutil:  rkt /root/adfilter.keytab
ktutil:  list -e
ktutil:  delent <arcfour-hmac satırının slot numarası>
ktutil:  list -e
ktutil:  wkt /root/adfilter-aes.keytab
ktutil:  quit
```

- Her iki principal'ın da RC4 satırı vardır. Her `delent`'ten sonra slot
  numaraları kayar; bir sonrakini silmeden önce `list -e` ile tekrar bakın.
- `ktutil` satır sonundaki `#` açıklamalarını yorum saymaz; komutları yorumsuz
  yazın.
- `wkt` hedef dosya varsa üzerine yazmaz, sonuna ekler. Hedefin olmadığından emin
  olun.

Sonuç `klist -ke` ile iki principal ve her biri için aes256 ve aes128 satırı
olarak görünmelidir (KVNO'lar aynı). DC'de anahtarların geçerli olduğunu şöyle
doğrulayın:

```sh
klist -ke /root/adfilter-aes.keytab
kinit -k -t /root/adfilter-aes.keytab svc_adfilter@EXAMPLE.INTERNAL
kvno HTTP/filtre.example.internal      # keytab'daki KVNO ile aynı olmalı
klist -e                       # bilet aes256-cts-hmac-sha1-96 olmalı
kdestroy
```

Son dosyayı API sunucusuna `secrets/adfilter.keytab` olarak kopyalayın.
`secrets/` dizini 700, dosya 644 olmalıdır; konteyner kullanıcısı (65532)
dosyayı okuyabilmelidir. Keytab parola yerine geçer: DC'deki ara dosyaları
(`/root/adfilter*.keytab`) silin. Hesabın parolası değişirse (KVNO artar)
keytab yeniden üretilmelidir.

**5. DC'nin LDAPS sertifikası**

Samba'nın kendi ürettiği sertifika yerine iç CA'nın imzaladığı sertifikayı
kullanın (bkz. "İç CA"). Dosyaları yerleştirin:

```sh
install -m 600 dc.key /var/lib/samba/private/tls/dc.key
install -m 644 dc.pem ca.pem /var/lib/samba/private/tls/
```

`smb.conf`'un `[global]` bölümüne şunları ekleyin:

```ini
tls enabled  = yes
tls keyfile  = /var/lib/samba/private/tls/dc.key
tls certfile = /var/lib/samba/private/tls/dc.pem
tls cafile   = /var/lib/samba/private/tls/ca.pem
```

Samba'yı yeniden başlatıp sertifikayı doğrulayın:

```sh
systemctl restart samba-ad-dc
openssl s_client -connect "$(hostname -f):636" -CAfile ca.pem -verify_return_error </dev/null | grep 'Verify return'
```

`ldap server require strong auth` varsayılan değerinde (`yes`) kalabilir. API
düz LDAP'ta imzasız bind yapmaz. LDAPS (veya `ldap://` + StartTLS) üzerinden,
TLS kanal bağlamalı (channel binding) GSSAPI kullanır. Samba 4.22
varsayılanlarıyla test edildi; bağlama olmadan Samba bind'ı `80090346` hatasıyla
reddeder.

## İç CA (openssl)

Domain'de AD CS olmadığından filtre ve DC sertifikaları küçük bir iç CA ile
imzalanır. Kök, istemcilere güvenilen kök olarak dağıtıldığı için yetkisi
sertifika içinde daraltılır:

- **İsim kısıtlaması (critical):** Yalnızca `example.internal` ve alt adları ile
  compose içi `adfilter-api` ve `clickhouse` adları için sertifika
  imzalayabilir. IP adresi içeren sertifikalar (IPv4 ve IPv6) reddedilir.
  Anahtar ele geçirilse bile başka sitelerin sertifikası üretilemez.
- **EKU yalnızca serverAuth:** Windows EKU'yu zincir boyunca uygular; bu kökten
  çıkan sertifikalar kod imzalama veya e-posta için kullanılamaz.
- **pathlen:0:** Ara CA imzalanamaz.
- **`ca.key` parolalıdır** ve sertifikalar imzalandıktan sonra `ca.key` ile
  `ca.srl` DC'den kaldırılıp çevrim dışı, yedekli saklanır. Yenileme için
  geçici olarak geri getirilir.

```sh
mkdir -p /root/ic-ca && cd /root/ic-ca && umask 077

# Kök CA (10 yıl). Anahtar parolası sorulur; imzalarken yeniden sorulur.
openssl req -x509 -newkey rsa:4096 -sha256 -days 3650 -subj "/CN=Example Internal CA" \
    -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -addext "extendedKeyUsage=serverAuth" \
    -addext "nameConstraints=critical,permitted;DNS:example.internal,permitted;DNS:adfilter-api,permitted;DNS:clickhouse,excluded;IP:0.0.0.0/0.0.0.0,excluded;IP:::/::" \
    -keyout ca.key -out ca.pem

# imza <ad> <subjectAltName>: ad.key, ad.pem üretir (825 gün)
imza() {
  openssl req -newkey rsa:2048 -nodes -subj "/CN=$1" -keyout "$1.key" -out "$1.csr"
  printf 'subjectAltName=%s\nextendedKeyUsage=serverAuth\nkeyUsage=critical,digitalSignature,keyEncipherment\n' "$2" > "$1.ext"
  openssl x509 -req -sha256 -days 825 -in "$1.csr" -CA ca.pem -CAkey ca.key -CAcreateserial \
      -extfile "$1.ext" -out "$1.pem"
}

# Filtre: istemciler ve uzak DNS düğümleri filtre.example.internal'ye; compose içindeki
# DNS düğümü ve API ise adfilter-api ve clickhouse adlarına bağlanır. ClickHouse
# aynı sertifikayı kullanır.
imza filtre.example.internal DNS:filtre.example.internal,DNS:adfilter-api,DNS:clickhouse

# DC
DC_FQDN=dc1.example.internal
imza "$DC_FQDN" "DNS:$DC_FQDN"

# Denetim: ikisi de "OK" vermeli
openssl verify -CAfile ca.pem -purpose sslserver filtre.example.internal.pem "$DC_FQDN.pem"
```

İş bitince CA anahtarını çevrim dışına alın: `ca.key` ve `ca.srl` dosyalarını
şifreli, yedekli bir ortama (ör. iki ayrı USB bellek) kopyalayın, kopyanın
okunabildiğini doğrulayın (`openssl rsa -check -noout -in <kopya>/ca.key`
parolayı sorup "RSA key ok" demeli); ancak ondan sonra sunucudaki kopyayı
silin. Anahtar kaybolursa sertifikalar yenilenemez, CA yeniden kurulur ve kök
GPO ile yeniden dağıtılır.

```sh
shred -u ca.key ca.srl
```

- **Filtre sunucusu:**
  - `filtre.example.internal.pem` → `secrets/tls/cert.pem`
  - `filtre.example.internal.key` → `secrets/tls/key.pem`
  - `ca.pem` → `secrets/tls/ca.pem`
  - Kopyaladıktan sonra `chmod 644 secrets/tls/*.pem`: anahtar `umask 077` ile
    0600 üretildi, root olmayan konteynerler (65532, ClickHouse 101) okuyamaz.
- **DC:** `$DC_FQDN.pem` → `dc.pem`, `$DC_FQDN.key` → `dc.key`, ayrıca `ca.pem`
  (önceki bölümdeki 5. adım).
- **Yenileme:** Sertifikalar 825 gün geçerlidir; süreleri dolmadan çevrim
  dışındaki `ca.key` ve `ca.srl`'yi geçici olarak geri getirip aynı `imza`
  komutuyla yenileyin, sonra yeniden kaldırın. Bitişe 21 gün kala panelde (Sistem durumu) ve
  e-postayla uyarı gelir (filtre sertifikası, iç CA kökü, DC'nin LDAPS
  sertifikası). Filtre sertifikası dosyası değişince API yeni sertifikayı en
  geç 30 sn içinde kendiliğinden kullanır; `clickhouse` konteynerini yeniden
  başlatın (`docker compose restart clickhouse`).

**Kök sertifikanın GPO ile dağıtımı:** Windows'taki `curl.exe` sunucu
sertifikasını Windows sertifika deposuyla (Schannel) doğrular. Bu yüzden iç CA
istemcilere güvenilen kök olarak dağıtılmalıdır. Samba AD'de GPO'lar RSAT'ın
Grup İlkesi Yönetimi konsoluyla düzenlenir.

1. `ca.pem`'i `example-internal-ca.cer` adıyla kopyalayın.
2. Bilgisayarlara bağlı bir GPO'da şu yolu açın: Computer Configuration →
   Policies → Windows Settings → Security Settings → Public Key Policies →
   Trusted Root Certification Authorities.
3. Import ile `example-internal-ca.cer`'i ekleyin.
4. İstemcide `gpupdate /force` çalıştırın. Ardından `certlm.msc` → Güvenilen
   Kök Sertifika Yetkilileri altında "Example Internal CA" görünmelidir. Daha önce
   başka bir iç kök dağıtıldıysa GPO'dan kaldırın.

## RADIUS oturumları (hotspot)

Hotspot istemcileri (ör. bir misafir ağı 10.99.0.0/24) NAT'sız, kendi IP'leriyle
adfilter'a sorgu atar. RADIUS sunucusu accounting kayıtlarına göre adfilter'a
"IP → kullanıcı + sanal grup" bildirir; bu, domain heartbeat'inin RADIUS
karşılığıdır. Grup kuralları sanal gruplara bağlanır (ör. personel, misafir,
yüklenici). DNS düğümü ve sorgu yolu değişmez: RADIUS oturumu düğüme
heartbeat oturumuyla aynı yapıda gider.

**Açma:** Özellik varsayılan olarak kapalıdır. `.env`'de ikisi birlikte
verilince açılır; yalnızca biri verilirse API başlamaz:

```
ADFILTER_RADIUS_CALLERS=10.0.0.30
ADFILTER_RADIUS_SUBNETS=10.99.0.0/24
```

Token `secrets/radius_token` dosyasındadır. `scripts/init-secrets.sh` dosya
yoksa üretir, varsa dokunmaz. Mevcut bir kuruluma bu sürümle geçerken compose
`secrets/radius_token` dosyasını aradığı için `scripts/init-secrets.sh` bir kez
çalıştırılmalıdır (özellik kapalı olsa da). Token RADIUS sunucusuna kopyalanır.
Token yalnızca aşağıdaki iki uçta geçerlidir; başka bir uçta 403
`insufficient_scope` döner. Birden çok gönderici YAML'da tanımlanabilir:

```yaml
radius_tokens:
  - {name: hotspot, token_file: /run/secrets/radius_token, callers: [10.0.0.30], subnets: [10.99.0.0/24]}
```

**`POST /api/v1/sessions`** (`Authorization: Bearer <radius token>`):

- Tek oturum: `{"ip": "10.99.0.5", "username": "<RADIUS kullanıcı adı>",
  "display_name": "Ad Soyad", "groups": ["radius:personel"]}`. Cevap 200
  `{"ip": "10.99.0.5", "status": "ok"}`; hata varsa aşağıdaki HTTP kodu ve
  `{"error": "<kod>", "message": "..."}`.
- Liste: `{"sessions": [...]}`, en fazla 1.000 oturum. Kısmi başarıyla 200
  `{"results": [{"ip": "...", "status": "ok|unchanged|error", "error": "<kod>",
  "message": "..."}]}`.
- `status`: `ok` yeni oturum, kullanıcı veya grup değişimi (düğümlere hemen
  gider, audit'e yazılır); `unchanged` yalnızca tazeleme (`last_seen`;
  düğümlere toplu touch, audit'e yazılmaz).
- Aynı IP'deki RADIUS kaydı ezilir. Süresi dolmamış heartbeat (Kerberos)
  oturumu olan IP'ye yazılamaz (`session_owned_by_kerberos`); süresi dolmuş
  heartbeat kaydının üzerine yazılır. Heartbeat ise RADIUS kaydının üzerine
  yazar.
- `display_name` isteğe bağlıdır; boş gelirse bilinen ad korunur.
- `groups`: `radius:<ad>` biçiminde (`^radius:[a-z0-9][a-z0-9_-]{0,62}$`), en
  fazla 20. AD grup adlarında `:` olamadığı için AD gruplarıyla çakışmaz.
- Oturum süresi heartbeat'le aynıdır (`session_ttl_seconds`, varsayılan 900
  sn). Örnek bir gönderici değişenleri kısa aralıkla, hepsini birkaç dakikada
  bir yollayarak oturumları taze tutar.

**`DELETE /api/v1/sessions/{ip}`** (RADIUS token'ı): yalnızca `source=radius`
oturumu siler; cevap 200 `{"ip": "...", "status": "deleted"}`. Aynı uç web
oturumu veya yönetici token'ıyla (`manage`) her oturumu siler.

| HTTP | `error` | Anlam |
|---|---|---|
| 400 | `invalid` | Bozuk JSON, IP, kullanıcı adı (boş, 256 karakterden uzun, kontrol karakteri, `\` veya `@` içeren) veya `radius:` önekli olmayan grup; 1.000'den fazla oturum. Geçersiz kayıt saklanmaz |
| 401 | `unauthorized` | Token yok veya geçersiz |
| 403 | `caller_not_allowed` | İstek izinli çağıran adresinden gelmiyor |
| 403 | `ip_out_of_scope` | IP izinli subnet'lerin dışında |
| 403 | `insufficient_scope` | Uç RADIUS token'ı ister (yönetici token'ı veya web oturumu ile POST) ya da RADIUS token'ı başka bir uçta |
| 404 | `not_found` | Silinecek oturum yok; özellik kapalıyken POST |
| 409 | `session_owned_by_kerberos` | IP'de süresi dolmamış heartbeat oturumu var (silmede: oturum RADIUS'a ait değil) |

Örnek (RADIUS sunucusunda):

```
curl --cacert ca.pem -H "Authorization: Bearer $(cat radius_token)" -H 'Content-Type: application/json' \
  -d '{"sessions":[{"ip":"10.99.0.5","username":"12345678901","display_name":"Ayşe Yılmaz","groups":["radius:personel"]}]}' \
  https://filtre.example.internal/api/v1/sessions
curl --cacert ca.pem -H "Authorization: Bearer $(cat radius_token)" -X DELETE https://filtre.example.internal/api/v1/sessions/10.99.0.5
```

**Kurallar:** Kural formunda grup seçicisine `radius:personel` gibi ad
yazılır (öneri listesinde varsayılan gruplar ve kurallarda geçen `radius:` grupları
çıkar); "Dizinde ara" bu gruplar için gösterilmez. Simülasyon IP'deki RADIUS
oturumunu da hesaba katar.

**KVKK ve görünüm:**

- Kullanıcı adı RADIUS sunucusunun gönderdiği biçimdedir (ör. kimlik numarası
  ya da `y12345` gibi bir misafir kodu). Tam hâli `sessions`, `dns_log` ve
  `radius_people` tablolarında durur (5651 sayılı kanun).
- Panelde (oturumlar, sorgu logu, dashboard, raporlar, simülasyon) RADIUS
  kişileri herkese "Ad Soyad (*******1234)" olarak görünür. `logs` yetkisi
  olanlar oturumlar sayfasında ve sorgu ayrıntısında "Göster" ile tam kullanıcı
  adını açar; her açma audit'e yazılır.
- Engelleme sayfası da RADIUS kullanıcı adını maskeli gösterir
  (`*******1234`); erişim talebi e-postasının gövdesine de maskeli hâli girer.
- Sorgu logunda kullanıcı filtresi RADIUS kişilerini de bulur: ad soyadın bir
  parçası (Türkçe büyük/küçük harf duyarsız; I, İ ve ı aynı sayılır; parçaların
  sırası önemsiz, en çok 5 kelime), son 4 karakter (`4471`; büyük/küçük harf
  duyarsız), maskeli hâl (`*******4471`) veya
  panelin gösterdiği metin (`MEHMET DEMİR (*******4471)`: ad ve son 4 birlikte).
  Eşleşen kişilerin (en son görülen en çok 50) sorguları gelir; panel "N kişi
  eşleşti" gösterir, 50 aşılırsa aramayı daraltmayı önerir. Satırdaki kişi
  adına tıklamak o kişiye göre filtreler (`person=<kişi no>`; tam T.C.
  istemciye çıkmaz). Kimse eşleşmezse eskisi gibi: tam T.C. veya AD adı
  (`EXAMPLE\ahmet`, `ahmet@example.internal`, `ahmet`). Düz bir ad (`ahmet`) kişilerle
  eşleşirse AD kullanıcısı `ahmet` de sonuçlara dahildir. Audit'e yazılan metin
  veya kişi numarası girer, çözülen T.C.'ler girmez.
- Kullanıcı raporunun CSV indirmesi (`logs`) tam kullanıcı adını ve ayrı "Ad
  Soyad" sütununu içerir. E-posta raporlarında kişiler maskelidir.
- Audit kayıtlarına tam kullanıcı adı yazılmaz (maskeli ad ve kişi numarası).
- Graylog: `session_open`, `session_change`, `session_close` olayları
  `session_source=radius`, maskeli `user`, `display_name`, `radius_groups`
  (virgülle ayrılmış metin) ve `token` taşır; tam kimlik numarası gitmez.
  Heartbeat olaylarında `groups` sayı olduğundan RADIUS grupları ayrı
  `radius_groups` alanında gider (alan türü çakışmasın). Graylog araması: `event:session_open AND session_source:radius`.
- `radius_people` kaydı oturum bitince kalır (raporlarda ad için); log saklama
  süresinden (ham log ve özetlerin uzun olanı) sonra silinir.

**Audit ve metrikler:** Audit'e yalnızca değişiklikler (yeni oturum,
kullanıcı/grup değişimi, silme) ve retler girer. Aynı ret (token, kod, IP)
10 dakikada bir kez yazılır. Tazelemeler `/metrics`'te:
`adfilter_radius_requests_total{endpoint,code}` ve
`adfilter_radius_sessions_total{result}` (`ok`, `unchanged`, `deleted` veya
hata kodu).

## GPO: heartbeat ve logoff

**Zamanlanmış görev:** Görev kullanıcı bağlamında ve yalnızca kullanıcı oturum
açmışken çalışmalıdır. SYSTEM veya makine hesabıyla gelen heartbeat'ler
(ör. `PC01$`) reddedilir. Görevi kullanıcılara bağlı bir GPO'da şu yolla
tanımlayın: User Configuration → Preferences → Control Panel Settings →
Scheduled Tasks → New → Scheduled Task (At least Windows 7).

- **General:**
  - Görevi `%LogonDomain%\%LogonUser%` hesabıyla çalıştırın (varsayılan).
  - "Run only when user is logged on" seçili olmalıdır. Parola saklanmaz; görev
    kullanıcının mevcut Kerberos biletini kullanır.
- **Triggers:**
  - At log on, geçerli kullanıcı için. Repeat task every: 5 minutes, for a
    duration of: Indefinitely.
  - İsterseniz "On workstation unlock" da ekleyin.
- **Actions:** Start a program.
  - Program: `C:\Windows\System32\curl.exe`
  - Arguments: `-s --negotiate -u : --ssl-revoke-best-effort --max-time 15 https://filtre.example.internal/api/heartbeat`
- **Settings:** Stop the task if it runs longer than: 1 minute.

Her çalışmada kısa süre konsol penceresi açılır. Bunu istemiyorsanız (Windows 10
22H2 / 11) Program olarak `C:\Windows\System32\conhost.exe` yazın, Arguments
başına da `--headless C:\Windows\System32\curl.exe` ekleyin.

URL'de IP değil `filtre.example.internal` kullanılmalıdır: Windows, SPN'i
(`HTTP/filtre.example.internal`) URL'deki addan türetir.

`--ssl-revoke-best-effort` gereklidir: iç CA iptal listesi (CRL/OCSP)
yayımlamaz ve Windows `curl.exe` (Schannel) iptal durumunu denetleyemeyince
bağlantıyı `CRYPT_E_NO_REVOCATION_CHECK` hatasıyla reddeder. Bu seçenek
yalnızca iptal denetiminin yapılamamasını hata saymaz; zincir ve ad
doğrulaması aynen yapılır. `--max-time 15`: soğuk önbellekte ilk heartbeat
(Kerberos + dizin sorguları) birkaç saniye sürebilir.

**Logoff betiği:** User Configuration → Policies → Windows Settings → Scripts
(Logon/Logoff) → Logoff:

- Script: `C:\Windows\System32\curl.exe`
- Parameters: `-s --negotiate -u : --ssl-revoke-best-effort --max-time 15 -X POST https://filtre.example.internal/api/logoff`

Elle denemek için kullanıcı oturumunda `cmd` açın:

```bat
curl.exe -s --negotiate -u : --ssl-revoke-best-effort --max-time 15 https://filtre.example.internal/api/heartbeat
klist get HTTP/filtre.example.internal
```

## Sorgu logları

**Akış:** DNS düğümü her sorgunun kaydını cevabı yazdıktan sonra bellekteki
kuyruğa (100.000 kayıt) ekler. Ekleme bloklamaz; kuyruk doluysa kayıt düşer ve
sayılır. Kayıtlar 1 sn'de bir veya 10.000 kayıtta bir gzip'li JSONEachRow
olarak ClickHouse'a yazılır. Muaf domainler yalnızca `log_exempt` açıksa
loglanır.

**ClickHouse'a ulaşılamazsa:** Gövdeler düğümün `state_dir/logspool`
dizinindeki disk tamponuna yazılır (varsayılan en fazla 1 GB,
`ADFILTER_LOG_SPOOL_MAX`). Bağlantı gelince en eskiden başlayarak sırayla
gönderilir. Bu sırada yeni kayıtlar da sırayı bozmamak için tampona yazılır.
Yeniden deneme aralığı 1 sn'den başlar ve 30 sn'ye kadar artar. Tampon dolarsa
en eski gövdeler silinir ve sayılır. Her gövdenin bir tekilleştirme token'ı
vardır (`insert_deduplication_token`). Cevabı kaybolup yeniden gönderilen gövde
ClickHouse'ta (özetler dahil) iki kez yazılmaz. Gönderilemeyen tampon düğüm
yeniden başladığında da gönderilir. Veri hatası (ClickHouse'un reddettiği
gövde) yeniden denenmez.

**Şema** (`internal/logdb/migrations`, API açılışta uygular):

| Tablo | İçerik |
|---|---|
| `dns_log` | Ham kayıtlar. `PARTITION BY toYYYYMMDD(ts)`, `ORDER BY (ts, client_ip)`. `client_ip` IPv6 (IPv4: `::ffff:a.b.c.d`) |
| `dns_hourly` | Saat × düğüm × eylem × neden × kategori × politika: sorgu sayısı ve gecikme toplamı |
| `dns_clients_hourly` | Saat × kullanıcı × IP × grup × eylem × kategori: sorgu sayısı |
| `dns_blocked_hourly` | Saat × domain × kategori × kullanıcı × IP: engellenen sorgular |

`dns_log`'un temel şemaya ek sütunları:

- `reason`: kararın adımı (`locked_network`, `user`, `group`, `network`,
  `default`; muaf domain için `exempt`).
- `match_kind`: eşleşmenin kaynağı (`category`, `blacklist`, `whitelist`,
  `safesearch`, `not_allowlisted`, `canary`, `exempt`, `forwarded`).
- `matched`: eşleşen liste girdisi.
- `selector`: kuralın eşleşen seçicisi, `tür:değer` (ör. `group:Destek_Bilgi`,
  `subnet:10.0.5.0/24`); varsayılan politikada ve seçicileri bilmeyen eski
  düğümlerin satırlarında boş.
- `list_entry`: kararı veren merkezi beyaz/kara liste girdisinin numarası
  (`match_kind` `whitelist`/`blacklist` iken; 0 => yok). Panel girdinin
  bugünkü kapsamını gösterir.
- `src_port`, `proto`: istemcinin kaynak portu ve taşıma protokolü (`udp`,
  `tcp`). NAT arkasındaki istemci (ör. hotspot srcnat), adfilter'ın gördüğü
  NAT sonrası IP:port router'ın NAT kaydıyla (IPFIX) eşleştirilerek bulunur.
  Eski düğümlerin satırlarında 0 ve boş.
- `category` engelleyen kategoridir (yalnızca engelde dolu). `categories`
  adın veya üst domainlerinin bulunduğu tüm kategorilerdir; izinli
  sorgularda da, politikada hiç kategori engeli olmasa da yazılır (kişi
  bazlı kategori raporu için). Yalnızca kategori listelerindeki kategoriler
  girer; `custom-blacklist` gibi özel değerler `category`'de kalır.
  Örnek: `SELECT username, arrayJoin(categories) AS c, count() FROM dns_log
  WHERE ts > now() - INTERVAL 1 DAY GROUP BY username, c`.
- `cname`: engel upstream cevabındaki bir CNAME'den geldiyse o ad (CNAME
  gizleme).
- `upstream`: koşullu yönlendirmede sorgunun sorulduğu sunucular
  (`match_kind = forwarded`; bkz. "Koşullu yönlendirme ve dış DNS").

Özetler materialized view'larla doldurulur ve `SQL SECURITY DEFINER` ile API
kullanıcısının yetkisiyle çalışır. Düğüm kullanıcısının yalnızca `dns_log`'a
INSERT yetkisi vardır.

**Saklama süresi:** Ayarlarda `log_retention_days` (ham, varsayılan 90, en
fazla 1095) ve `log_summary_retention_days` (özetler, varsayılan 365, en fazla
3650) alanları var. API bunları dakikada bir tablolarla karşılaştırır ve
farklıysa `ALTER TABLE ... MODIFY TTL` uygular; değişiklik loglanır. Ham
loglar günlük bölümlere ayrıldığı için süresi dolan gün bütün olarak silinir.
Süre kısaltılınca eski bölümler arka planda silinir.

**KVKK:** Kullanıcı adları loglarda açık tutulur. Ham loglar ayrı bir yetki
ister:

- Yönetici token'larının yetkileri `manage` (yönetim) ve `logs` (ham sorgu
  logları). Varsayılan yalnızca `manage`; `logs` ayrıca verilmelidir.
  - Compose'daki token için: `ADFILTER_ADMIN_TOKEN_PERMISSIONS=manage,logs`.
  - Ek token için: `api.yaml`'da `admin_tokens: [{name, token_file,
    permissions: [logs]}]`.
- Her log araması, sonuç dönmeden önce audit log'a yazılır: kim, ne zaman,
  hangi IP'den, hangi filtreyle (`action: search`, `entity: query_log`).
  Audit kaydı yazılamazsa arama yapılmaz.
- Yetkisiz deneme `403` döner ve `action: denied` olarak kaydedilir.
- `logs` yetkisi tek başına yönetim uçlarını açmaz.
- Web arayüzünde bu yetkiler AD rol gruplarından gelir (bkz. "Web arayüzü").

```sh
T=$(cat secrets/admin_token)
curl --cacert secrets/tls/ca.pem -H "Authorization: Bearer $T" \
  'https://filtre.example.internal/api/v1/logs?user=ahmet&action=block&from=2026-10-16T08:00:00%2B03:00&limit=50'
```

Parametreler: `from`, `to` (RFC 3339; varsayılan son 1 saat), `user`, `ip` (IP
veya subnet), `domain` (alt domainler dahil), `action` (`allow`/`block`),
`category`, `group`, `node`, `policy` (politika ID'si), `rule` (kural ID'si),
`person` (RADIUS kişi numarası; `user` ile birlikte verilmez), `limit` (1–1000,
varsayılan 100). `user` RADIUS kişisi araması da olabilir (bkz. "RADIUS
oturumları (hotspot)"); o zaman yanıtta `matched_people` ve 50 kişi aşıldıysa
`people_truncated: true` bulunur. Sonuç yeniden
eskiye sıralıdır. `truncated: true` ise sonraki sayfa için `to` olarak son
satırın `ts` değerini verin.

**ClickHouse güvenliği:**

- Yalnızca TLS'li HTTP arayüzü (9443) açıktır. Düz HTTP (8123), native (9000)
  ve diğer protokoller kapalıdır.
- Varsayılan (parolasız) kullanıcı kaldırılmıştır.
- Kullanıcılar `deploy/clickhouse/users.d/adfilter.xml`'de tanımlıdır.
  Parolalar `secrets/clickhouse_api_password` ve
  `secrets/clickhouse_node_password` dosyalarından okunur.
  - `adfilter_api`: `adfilter` veritabanının sahibi; izleme için yalnızca
    `system.asynchronous_metrics`, `metrics`, `parts`, `merges`, `query_log`
    ve `server_settings` tablolarını okuyabilir (bellek uyarısı, teşhis).
  - `adfilter_node`: yalnızca `adfilter.dns_log`'a INSERT.
- `deploy/clickhouse` altındaki dosyalar bind mount'tur. Değiştiklerinde
  `docker compose up -d clickhouse` konteyneri yeniden yaratmaz;
  `docker compose restart clickhouse` gerekir.

9443 portu yalnızca DNS düğümlerine ve API'ye açık olmalıdır. Compose içindeki
DNS düğümü ve API, ClickHouse'a Docker ağı üzerinden bağlanır; yayınlanan port
yalnızca uzak düğümler içindir. Uzak düğüm yoksa portu yerele bağlayın:
`ADFILTER_CLICKHOUSE_PORT=127.0.0.1:9443` (düğüm düzlemi için aynı şekilde
`ADFILTER_NODE_PORT=127.0.0.1:8443`). Uzak düğüm varsa Docker yayınlanan
portlarda host'un INPUT kurallarını atladığı için kuralı `DOCKER-USER`
zincirine yazın. Kural **dış arayüzle sınırlı olmalıdır** (`-i`): Docker, aynı
köprü ağındaki konteynerler arası trafiği de bu zincirden geçirir; arayüzsüz
bir DROP compose içindeki `clickhouse:9443` bağlantısını da keser (sorgu logu
yazılmaz, log araması çalışmaz). `--ctdir ORIGINAL` yalnızca gelen bağlantıyı
denetler, `--ctorigdstport` Docker'ın DNAT'ından önceki hedef portu kullanır.
`<dış arayüz>` sunucunun LAN arayüzü (ör. `ens18`), `<dns2 IP>` ikinci düğümün
adresi:

```sh
iptables -I DOCKER-USER -i <dış arayüz> -p tcp -m conntrack --ctorigdstport 9443 --ctdir ORIGINAL ! -s <dns2 IP> -j DROP
```

Kalıcılık için `iptables-persistent` kullanmayın: Docker'ın kendi zincirlerini
de kaydeder ve açılışta Docker'dan önce geri yükleyerek çakışır. Docker'dan
sonra çalışan bir systemd `oneshot` birimi yazın:

```sh
# /usr/local/sbin/adfilter-fw.sh
#!/bin/sh
set -eu
IF=<dış arayüz>; DNS2=<dns2 IP>
RULE="-i $IF -p tcp -m conntrack --ctorigdstport 9443 --ctdir ORIGINAL ! -s $DNS2 -j DROP"
iptables -C DOCKER-USER $RULE 2>/dev/null || iptables -I DOCKER-USER $RULE
```

```ini
# /etc/systemd/system/adfilter-fw.service
[Unit]
Description=adfilter: 9443 yalnızca DNS düğümlerine
After=docker.service
Requires=docker.service

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/adfilter-fw.sh
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
```

`chmod 700 /usr/local/sbin/adfilter-fw.sh && systemctl enable --now
adfilter-fw.service`. Denetim: dns2'den `openssl s_client -connect <filtre
IP>:9443` bağlanmalı, başka bir makineden zaman aşımına düşmeli; filtrede
`docker compose logs adfilter-dns | grep -i clickhouse` hata vermemeli.

**Uzak DNS düğümü:** `deploy/dns2/docker-compose.yml` varsayılan olarak
`ADFILTER_API=filtre.example.internal:8443` ve
`ADFILTER_LOG_URL=https://filtre.example.internal:9443` kullanır;
`ADFILTER_LOG_URL=off` loglamayı kapatır. Kopyalanacak sırlar ve adımlar:
"Uzak DNS düğümü (dns2)".

**Metrikler:**

- DNS düğümü (`127.0.0.1:9153/metrics`, yalnızca konteyner içinden; bkz.
  "Metrikler"):
  - `coredns_adfilter_log_sent_total`
  - `coredns_adfilter_log_dropped_total{reason}`: `queue_full`, `spool_full`,
    `spool_error`, `unavailable` (tampon kapalıyken), `rejected`.
  - `coredns_adfilter_log_insert_errors_total`
  - `coredns_adfilter_log_clickhouse_up`
  - `coredns_adfilter_log_queue_length`
  - `coredns_adfilter_log_spool_segments`, `coredns_adfilter_log_spool_bytes`
- API: `adfilter_clickhouse_up`.

ClickHouse'a ulaşılamazsa düğüm bir kez WARN loglar; bağlantı gelince INFO
loglar. API, ClickHouse olmadan da açılır. Şema kurulumu 30 sn'de bir yeniden
denenir; bu sürede log araması `502` döner.

## Web arayüzü

Arayüz `https://filtre.example.internal/` adresindedir ve API ile aynı porttan (443)
sunulur. Türkçedir ve açık, koyu ve sistem teması vardır. Dar ekranda
(telefon) menü, üst çubuğun solundaki düğmeyle açılan çekmecededir. Sayfalar:

- **Dashboard**: Toplamlar, zaman serisi, kategori dağılımı, en çok
  engellenen domainler; log yetkisiyle en aktif kullanıcılar ve son oturumlar.
- **Raporlar**: Kategori, grup, domain ve (log yetkisiyle) kullanıcı
  raporları; CSV.
- **Sistem durumu**: Düğümler, acil durum dönemleri, dizin, liste
  güncellemeleri, ClickHouse, disk tamponu, sertifikalar, uyarılar.
- **Kurallar:** Ekleme, düzenleme ve silme. Öncelik sürükle-bırak ile (fare veya
  klavye: tutamakta Boşluk, oklar, Boşluk) değiştirilir. Kilitli ve etkin/pasif
  bayrakları ile zamanlama da buradadır. Bir kural birden çok seçici taşıyabilir
  (ör. "Destek" = grup Destek + grup Destek_Bilgi + subnet 10.0.5.0/24; en fazla 100);
  formda "Seçici ekle" ve çöp kutusuyla eklenip çıkarılır, listede etiket olarak
  görünür. Kullanıcı ve grup seçicilerinde "Dizinde ara" düğmesi SID'i doldurur.
  Aynı seçici kuralda iki kez olamaz; başka kurallarda da geçen seçici formda
  ve listede (⚠) uyarı olarak gösterilir, kaydetmeyi engellemez. Zamanlama
  birden çok aralık alabilir (ör. hafta içi 12:30–13:30 ve 17:30–19:00; en
  fazla 20, "Aralık ekle"); herhangi biri tutarsa kural etkindir. Bitiş
  başlangıçtan önceyse aralık gece yarısını geçer ve gün, aralığın başladığı
  güne göre sayılır (Cuma 22:00–02:00, Cumartesi 01:30'u kapsar). Yan paneldeki
  simülasyon kutusu IP, (isteğe bağlı) kullanıcı ve domain alır; uygulanacak
  kuralı tabloda vurgular, eşleşen seçiciyi (ör. "#7 · grup Destek_Bilgi"),
  kural birden çok aralık taşıyorsa o an tutan aralığı ve nedenini gösterir. Kullanıcı verilirse grupları dizinden okunur. "Sıra"
  sütunu önceliktir (sürükledikçe değişir); "ID" sütunu loglarda ve
  simülasyonda geçen kalıcı kural numarasıdır (`#17`). Liste üstündeki arama
  `#17`/`17` ile numarayı, metinle seçici, SID, IP/subnet, politika adı ve
  açıklamayı bulur; arama açıkken sürükleyerek sıralama kapalıdır. Sorgu
  logundaki, log ayrıntısındaki ve simülasyondaki kural numarası bu sayfada o
  kuralı vurgulayarak açar (`/kurallar?id=17`).
- **Aktif oturumlar** (yalnızca `logs`): IP, kullanıcı, gruplar, etkin
  politika ve nedeni, son heartbeat. Oturum elle düşürülebilir (`manage`).
- **Sorgu logu:** Kullanıcı, IP/subnet, domain, eylem, kategori, grup, düğüm,
  politika, kural ve zaman filtreleri; 2 sn'de bir yoklayan canlı akış.
  Görüntülenen satır sayısı seçilir (50 / 100 / 200, varsayılan 100; tarayıcı
  hatırlar); arama sayfası ve canlı akış bu sınırı kullanır.
  "Kategori" sütununda engellenen satırın engelleyen kategorisi koyu yazılır;
  adın diğer kategorileri (izinli satırlarda hepsi) soluk renkte gösterilir,
  çoksa ilk üçü ve "+N". Kategori filtresi hem engelleyen kategoriye hem de
  adın kategorilerine bakar; "Eylem: İzin verilen" ile birlikte bir
  kategorideki izinli sorgular listelenir.
  "Politika / Kural" sütunu kararı veren politikayı, altında kuralın eşleşen
  seçicisini (ör. `grup Destek_Bilgi #7`; kural yoksa "varsayılan") ve karar merkezi listeden
  geldiyse girdiyi (`beyaz #62`, `kara #5`) gösterir. Muaf ve koşullu
  yönlendirilen sorgularda "muaf" / "yönlendirme" yazar. Silinmiş politika
  veya kural numarasıyla görünür. Adlar `view` yetkisiyle okunur; yalnızca
  `logs` yetkisi olan kullanıcı numaraları görür ve politika/kural filtresini
  görmez. Satır ayrıntısında "neden engellendi": kural, politika, kategori,
  eşleşen liste girdisi ve CNAME.
- **Politikalar:** Engellenen kategoriler, SafeSearch, yalnızca beyaz liste
  modu ve engelleme cevabı. Beyaz/kara liste burada salt okunur
  özettir.
- **Listeler:** Merkezi beyaz/kara liste; kapsam, süre ve not ile (bkz.
  "Merkezi beyaz/kara liste").
- **Kategoriler ve kaynaklar:** Liste durumu, güncelleme, "yine de uygula",
  kategori bazında engelleme cevabı.
- **Denetim kaydı:** Değişiklikler, girişler, log aramaları, token kullanımları.
  Kayıtlar kişisel veri içerir (panel kullanıcılarının adı ve IP'si, log
  aramalarındaki kullanıcı/IP/domain filtreleri, elle düşürülen oturumun
  kullanıcısı ve grupları). Saklama süresi varsayılan **365 gündür**
  (`audit_retention_days` veya `ADFILTER_AUDIT_RETENTION_DAYS`; `-1` hiç
  silmez); süresi dolan kayıtlar bakım döngüsünde silinir. Engellenen giriş
  denemeleri (`login_blocked`) aynı IP veya hesap için 10 dakikada bir kez
  yazılır.
- **Ayarlar:** Rol grupları (salt okunur), engelleme sayfası, yönetici
  token'ları, log saklama süreleri, Graylog, e-posta (SMTP, uyarılar,
  zamanlanmış rapor).

**Roller** AD güvenlik gruplarından gelir. Eşleştirme SID ile yapılır, ad
yalnızca gösterim içindir. Bir kullanıcı birden fazla rol grubundaysa yetkileri
birleşir.

| Grup (varsayılan) | Yetki | Kapsam |
|---|---|---|
| `DNSFilter-Admins` | `manage` | Tüm yönetim; ham loglar dahil değil |
| `DNSFilter-Viewers` | `view` | Dashboard toplamları ve kategori dağılımı, aktif oturum sayısı, raporlar (kullanıcı raporu hariç), sistem durumu, kurallar (kullanıcı kuralları gizli), politikalar, simülasyon (salt okunur) |
| `DNSFilter-LogViewers` | `logs` | Ham sorgu logları, aktif oturumlar, en aktif kullanıcılar, kullanıcı raporu (KVKK); Admins'e otomatik verilmez |

Rol eşlemesi **yalnızca yapılandırmadan** değişir: `api.yaml`'daki
`web.roles` veya `ADFILTER_WEB_ADMINS`, `ADFILTER_WEB_VIEWERS`,
`ADFILTER_WEB_LOG_VIEWERS` (virgülle ayrılmış) ortam değişkenleri. Arayüzde ve
API'de (`GET /api/v1/web/roles`) salt okunur görünür. Ayarlar üzerinden
değiştirme denemesi reddedilir. Böylece bir yönetici kendine ham log yetkisi
veremez.

- Her girdi grup adı veya SID olabilir. Adlar açılışta dizinden SID'e
  çevrilir.
- Çözülemeyen adlar (DC'ye ulaşılamıyor, grup yok veya dağıtım grubu) yetki
  vermez. Bunlar arayüzde uyarı olarak görünür ve dakikada bir yeniden
  denenir.
- Gruplar iç içe olabilir (`tokenGroups`).
- Üç liste de boşsa varsayılanlar `DNSFilter-Admins`, `DNSFilter-Viewers` ve
  `DNSFilter-LogViewers`'dır.

**Giriş:**

1. **Kerberos SSO:** Arayüz açılışta `GET /api/auth/sso` dener. Tarayıcı siteyi
   Yerel İntranet bölgesinde görüyorsa Windows oturumunun biletini SPNEGO ile
   gönderir. Heartbeat ile aynı keytab ve `HTTP/filtre.example.internal` SPN'i
   kullanılır.
2. **Form:** SSO olmazsa (bölge ayarı yok, Windows dışı makine) giriş formu
   gösterilir. Parola LDAPS üzerinden simple bind ile doğrulanır. Samba'nın
   varsayılan `ldap server require strong auth = yes` ayarı TLS üzerinden simple
   bind'a izin verir; düz LDAP'ta reddeder. Test DC'sinde bu varsayılanlarla
   denendi. Kullanıcı adı `ahmet`, `EXAMPLE\ahmet` veya `ahmet@example.internal` biçiminde
   yazılabilir. Boş parola her zaman reddedilir.
3. Makine hesapları, rol grubunda olmayan, devre dışı veya dizinde olmayan
   kullanıcılar giremez. Var olmayan kullanıcı ile yanlış parola aynı cevabı alır.

**Kaba kuvvet ve AD hesap kilitleme:** Form denemeleri kullanıcıların AD
hesaplarını kilitlememelidir. API bind'dan önce kullanıcının `badPwdCount`,
`badPasswordTime` ve kilit durumunu, kilitleme eşiğini ve gözlem penceresini
okur:

- Eşik (T) domain ilkesinden (`lockoutThreshold`) gelir. Kullanıcıya bir ince
  ayarlı parola ilkesi (PSO) uygulanmışsa onun eşiği kullanılır. Servis hesabı
  PSO'yu varsayılan izinlerle okuyamaz; o durumda T = 3 varsayılır
  (`web.assumed_lockout_threshold`).
- T > 0 ve AD'deki sayaç pencere içinde T-1'e ulaştıysa bir sonraki yanlış
  parola hesabı kilitler. Bu durumda API bind denemesi yapmaz ve `429` döner
  (doğru parola için de). Kullanıcı pencere süresi kadar bekleyebilir veya
  Windows'ta doğru parolayla oturum açarak sayacı sıfırlayabilir.
- Ayrıca kullanıcı başına 15 dk'da 5 başarısız deneme sınırı vardır; T tanımlıysa
  sınır T-1'i geçmez. IP başına sınır 15 dk'da 20'dir. Aynı hesaba eşzamanlı
  denemeler sıraya girer.
- Samba'nın varsayılan eşiği 0'dır (kilitleme kapalı). Bu durumda AD sayaç
  tutmaz ve yalnızca kullanıcı/IP sınırları uygulanır.
- Denemeler, engellemeler ve girişler denetim kaydına yazılır.
  `adfilter_web_logins_total{method,result}` metriği de sayar.

**Oturum:**

- Çerez `__Host-adfilter_session`: `Secure`, `HttpOnly`, `SameSite=Strict`.
- PostgreSQL'de yalnızca kimliğin SHA-256 özeti saklanır.
- Süre: 8 saat mutlak, 30 dk hareketsizlik.
- Durum değiştiren isteklerde `X-CSRF-Token` başlığı (oturuma özel) ve aynı site
  kaynağı (`Sec-Fetch-Site`/`Origin`) aranır.
- Kullanıcının grupları grup cache süresinde (10 dk) bir dizinden yeniden okunur:
  - Rol grubundan çıkarılan, devre dışı bırakılan veya silinen kullanıcının
    oturumu düşer ve denetim kaydına sebebiyle yazılır.
  - Rol değişirse yetkiler güncellenir.
  - DC'ye ulaşılamazsa son bilinen gruplarla (en fazla 24 saat) devam edilir.

**Güvenlik başlıkları:** Arayüz katı bir CSP ile sunulur (`script-src 'self'`,
satır içi script yok, `frame-ancestors 'none'`). HSTS, `X-Frame-Options: DENY`
ve `Referrer-Policy: no-referrer` de gönderilir.

**Yönetici token'ları** acil erişim yoludur; örneğin DC'ye ulaşılamadığında
form girişi `503` döner. Ayarlardaki "Yönetici token'ları kullanılabilir"
(`admin_tokens_enabled`, varsayılan açık) ile kapatılabilir. Her kullanım
(`token_use`) ve kapalıyken her deneme (`token_rejected`) denetim kaydına
yazılır. Token'ların yetkileri yapılandırmadadır (`view`, `manage`, `logs`).

**Canlı log akışı:** Arayüz önceki yoklama bittikten 2 sn sonra yenisini
gönderir. Sekme arka plandayken veya tablo aşağı kaydırılmışken akış durur
(okunan satırlar kaymaz); dönünce kaçırılan satırlar da gelir. Kaydırınca
ekranın altında "Canlı akış duraklatıldı" şeridi ve "En üste dön ve devam et"
düğmesi çıkar. Her yoklama
görülen en yeni satırın 5 sn gerisinden başlar, çünkü iki düğüm loglarını ayrı
ayrı yazar ve diğer düğümün daha eski zamanlı satırları sonra gelebilir.
Örtüşen satırlar sayılarak ayıklanır; aynı ms'de aynı istemciden gelen iki
özdeş sorgu iki satır olarak kalır. Sunucu akışın başlangıcını ve
her filtre değişikliğini denetim kaydına yazar. Aynı filtreyle ileri doğru
kayan yoklamalar 10 dk boyunca tekrar yazılmaz; kesintisiz bir akış 10 dk'da
bir yeniden yazılır. Canlı bayrağıyla, yazılan başlangıçtan daha eskiye uzanan
bir istek her zaman yazılır. Bu karar sunucudadır; istemci denetim kaydını
atlatamaz.

### GPO: arayüz için Yerel İntranet bölgesi (SSO)

Edge ve Chrome, Kerberos'u yalnızca Yerel İntranet bölgesindeki sitelere
kendiliğinden gönderir. Bölge ataması kullanıcılara veya bilgisayarlara bağlı
bir GPO'da yapılır (Grup İlkesi Yönetimi, RSAT):

1. Computer (veya User) Configuration → Policies → Administrative Templates →
   Windows Components → Internet Explorer → Internet Control Panel → Security
   Page → **Site to Zone Assignment List**: Enabled.
2. Show… → Value name: `https://filtre.example.internal`, Value: `1` (Yerel İntranet).
3. Aynı yerde Intranet Zone → **Logon options**: "Automatic logon only in
   Intranet zone" (varsayılan; değiştirmeyin).
4. İstemcide `gpupdate /force`. Ardından tarayıcıda `https://filtre.example.internal/`
   açılınca form gösterilmeden giriş yapılmalıdır. Sorun olursa `cmd`'de
   `klist get HTTP/filtre.example.internal` ile biletin alınabildiğini doğrulayın.

Firefox Windows bölgelerini kullanmaz. Firefox ADMX şablonlarıyla
Authentication → SPNEGO listesine `filtre.example.internal` ekleyin (veya
`network.negotiate-auth.trusted-uris`). Adres IP değil `filtre.example.internal`
olmalıdır: SPN URL'deki addan türetilir.

## Kategoriler, kaynaklar, engelleme sayfası ve SafeSearch

**Kaynaklar:** İlk kurulumda 19 kaynak tanımlanır. Panelden ("Kategoriler")
yeni UT1 kategorisi (yalnızca adı, ör. `forums`) veya düz/hosts/adblock
biçiminde herhangi bir liste adresi eklenebilir.

| Kaynak | Kategori | Aralık |
|---|---|---|
| UT1 (`dsi.ut-capitole.fr/blacklists/download/<ad>.tar.gz`) | `adult`, `gambling`, `malware`, `phishing`, `cryptojacking`, `hacking`, `warez`, `drogue`, `dating`, `games`, `social_networks`, `audio-video`, `shopping`, `vpn`, `redirector`, `publicite`, `agressif` | 24 saat |
| Hagezi Pro (`wildcard/pro-onlydomains.txt`) | `hagezi-pro` (reklam ve izleme) | 24 saat |
| Hagezi Threat Intelligence Feeds (`wildcard/tif-onlydomains.txt`) | `hagezi-tif` (zararlı yazılım ve oltalama) | 6 saat |

Hagezi'nin "wildcard" listeleri alt domainleri içermeyen kök domainlerdir;
filtre alt domainleri zaten kapsar. Aralık kaynak başına panelden değiştirilir
(en az 15 dk).

**Güncelleyici** (`updater`, API içinde) kaynakları sırayla indirir:

- Değişmeyen listeyi ETag/Last-Modified ile yeniden indirmez.
- İsteğe bağlı HTTP proxy: `updater.proxy` veya `ADFILTER_UPDATER_PROXY`.
- Güncelleyici varsayılan olarak yalnızca `https://` adreslere ve internet
  IP'lerine gider: özel/yerel ağ adresine (RFC 1918, loopback, link-local)
  çözülen hedefler bağlanırken reddedilir, yönlendirme en fazla 3 ve https
  dışına çıkamaz. Böylece panelden kaynak adresi girebilen bir yönetici API
  konteynerinden iç servislere istek yaptıramaz. İç liste aynası
  kullanıyorsanız `updater.allow_insecure: true` veya
  `ADFILTER_UPDATER_ALLOW_INSECURE=true` verin. Denetim bağlantı başınadır:
  proxy'ye giden bağlantıda hedef denetimi proxy'ye kalır; proxy tanımlıyken
  doğrudan giden hedefler (loopback, `NO_PROXY` eşleşmeleri) yine denetlenir.
  Proxy ayarı boşsa `HTTPS_PROXY` ortam değişkeni, o da yoksa doğrudan
  bağlantı kullanılır.
- Kaynak adresi kullanıcı adı veya parola içeremez
  (`https://kullanıcı:parola@...` reddedilir): adres `view` yetkisine, denetim
  kaydına ve loglara düz yazılır.
- **Reddedilenler:** Boş, bozuk veya üst sınırı (1 GB açılmış) aşan liste
  uygulanmaz; eski liste kalır. Durum "Hata" olur, sebebi panelde, logda ve
  `adfilter_list_updates_total{result="rejected|error"}` metriğinde görünür.
  En geç 30 dk sonra yeniden denenir.
- **Domain sayısı yarıdan fazla düşerse:** Liste uygulanmaz, "Onay bekliyor"
  durumuna geçer (`adfilter_list_pending=1`). Panelde "Yine de uygula"
  denirse uygulanır; kimin onayladığı ve sayılar denetim kaydına
  (`approve_list`) yazılır. Sonraki normal bir güncelleme bekleyen durumu
  kaldırır.
- Diğer metrikler: `adfilter_list_domains{category}`,
  `adfilter_list_last_success_timestamp_seconds{category}`.
- Güncelleyici kapalıyken (`ADFILTER_UPDATER_ENABLED=false`, internetsiz
  ortam) listeler `PUT /api/v1/categories/{id}/list` ile elle yüklenir.

**Liste dosyası kaybolursa:** API'de kategori listesi dosyası (`data_dir/lists`)
açılamazsa heartbeat ve simülasyon hata vermez.

- O kategori eşleşmez, uyarı loglanır ve
  `adfilter_category_lists_missing` metriğinde görünür.
- Kaynağı olan kategori hemen yeniden indirilir.
- DNS düğümünde yeni bir liste indirilemezse diskte önceki liste varsa o
  kullanılır (yoksa kategori eşleşmez); diğer değişiklikler (oturumlar,
  kurallar) bekletilmez.
- Düğümdeki durum `coredns_adfilter_category_lists_missing` metriğinde
  görünür ve 10 sn'de bir yeniden denenir.

**Kategori indeksi ve bellek:** Domainler dizge olarak değil, 64 bit özet ve
kategori kombinasyon numarası olarak sıralı dizilerde tutulur (domain başına
yaklaşık 10 bayt). Ölçüm, bu 19 kaynağın o günkü listeleriyle yapıldı:
6,7 milyon farklı domain, aynı API'ye bağlı iki yeni düğüm ve eski (dizge
indeksli) imajla bir düğüm.

| | Canlı heap | RSS |
|---|---|---|
| Yeni düğüm (`dns1`, `dns2`) | 72 MB (indeks 64 MB) | ~325 MB |
| Eski yapı (dizge indeksi, aynı listeler) | 1019 MB | 1291 MB |

- İndeks 4,3 sn'de kurulur. Kurulum sırasında geçici olarak yaklaşık 115 MB
  ek bellek kullanılır; RSS'nin heap'ten yüksek olmasının sebebi budur.
- Arama, 6,7 milyon domainde sorgu başına ortalama 0,5 µs sürer.
- Düğüm başına en az 1 GB bellek önerilir.

**Kategori bazında engelleme cevabı:** Her kategoride "Politikaya göre"
(varsayılan), NXDOMAIN, 0.0.0.0 (AAAA için `::`) veya engelleme sayfası
seçilebilir; seçim o kategori için politikadaki tipi ezer. Varsayılan olarak
`publicite`, `hagezi-pro`, `hagezi-tif`, `malware`, `phishing` ve
`cryptojacking` 0.0.0.0 döner: reklam ve zararlı içerikte sayfa gösterilmez,
istek hemen başarısız olur.

**Engelleme sayfası:** Ayrı bir IP gerekmez. Ayarlardaki "Engelleme sayfası
IPv4" filtre sunucusunun IP'si olur; "engelleme sayfası" cevabında engellenen
ad bu IP'ye çözülür. API aynı 443 ve 80 portlarında isteği Host başlığına ve
TLS SNI'ye göre ayırır:

| İstek | Sonuç |
|---|---|
| 443, Host ve SNI panel adı (`filtre.example.internal`; `web.hosts` veya SPN'den) | Panel, API, heartbeat |
| 443, başka herhangi bir ad (veya panel Host'u ile farklı SNI) | Engelleme sayfası (`403`) |
| 80, panel adı | `301` → `https://filtre.example.internal/...` |
| 80, başka herhangi bir ad | Engelleme sayfası (`403`) |
| 443, `127.0.0.1`/`localhost` ile `/healthz`, `/readyz` | Konteyner sağlık denetimi |

- Panel yolları, API, giriş, SSO, heartbeat, token'lar ve çerezler başka bir
  adla hiç değerlendirilmez (testli). Bu ayrıca DNS rebinding'e karşı korur.
- HTTPS'te tarayıcı sertifika uyarısı gösterir; anlık sertifika üretilmez.
  HTTP'de uyarı olmadan gösterilir.
- Sayfa, istemcinin IP'si ve domain için kararı DNS düğümleriyle aynı
  çözümleyiciyle yeniden hesaplar. Gösterilenler: domain, kategori, kural
  (ör. "Grup kuralı: Muhasebe (#4)"), politika, kullanıcı adı, IP ve zaman.
- Çok kullanıcılı IP'lerde (`shared_hosts`) kullanıcı adı gösterilmez. Engel
  bir CNAME'den geldiyse veya kural değiştiyse sayfa bunu açıklar.
- "Erişim talebinde bulun" bağlantısı
  `mailto:<adres>?subject=Erişim talebi: <domain> (<kategori>)`
  biçimindedir; gövdede kullanıcı, IP ve zaman hazır gelir. Adres
  Ayarlar → Engelleme sayfası'ndan girilir; boşsa bağlantı gösterilmez.
- Sayfada script ve çerez yoktur. Stil satır içidir ve CSP'de özetiyle
  izinlidir.

MikroTik veya güvenlik duvarında filtre sunucusunun 80 ve 443 portları istemci
ağlarına açık olmalıdır.

**SafeSearch** politika bazında açılır (Politikalar → "SafeSearch zorla").
Açıkken arama adları sağlayıcıların belgelediği güvenli adlara CNAME ile
yönlendirilir; hedefin adresleri aynı cevaba eklenir:

| Ad | Hedef |
|---|---|
| `google.<tld>`, `www.google.<tld>` (187 Google alan adı) | `forcesafesearch.google.com` |
| `www.youtube.com`, `m.youtube.com`, `youtubei.googleapis.com`, `youtube.googleapis.com`, `www.youtube-nocookie.com` | `restrictmoderate.youtube.com` (orta düzey) |
| `bing.com`, `www.bing.com` | `strict.bing.com` |
| `duckduckgo.com`, `www.duckduckgo.com`, `start.duckduckgo.com` | `safe.duckduckgo.com` |

Engelli kategori SafeSearch'ten önce gelir (ör. YouTube engelliyse engellenir).
SafeSearch beyaz listedeki arama motorlarına da uygulanır. Sorgu logunda
`match_kind = safesearch` olarak görünür. Google alan adları listesi
`internal/filter/google_domains.txt` dosyasındadır
(<https://www.google.com/supported_domains>).

### Merkezi beyaz/kara liste (Listeler)

Beyaz ve kara liste politikaların içinde değil, paneldeki **Listeler**
menüsünde tutulur (tek kaynak). Her girdi şunları taşır: tip (beyaz/kara),
domain (alt alan adları dahil), kapsam, not, ekleyen, tarih ve isteğe bağlı
bitiş zamanı.

| Kapsam | Uygulandığı politikalar |
|---|---|
| Tüm politikalar (varsayılan) | Bugünkü ve **ileride açılacak** bütün politikalar |
| Tüm politikalar, yalnızca beyaz liste hariç | `allowlist_only` olmayan bütün politikalar (ileride açılacaklar dahil) |
| Seçilen politikalar | Seçilen politikalar. "Mevcut tümünü seç" yalnızca bugünkü politikaları seçer |

- **Sıra değişmedi:** DoH canary → beyaz liste → (yalnızca beyaz liste
  politikasında: engel) → kara liste → kategoriler → SafeSearch.
- **Çakışma kuralı:** Bir ada hem beyaz hem kara girdi uyuyorsa sırayla:
  1. **Daha belirli ad kazanır.** Her listeden ada en yakın (en uzun) eşleşme
     alınır; ikisi farklıysa uzun olan kazanır, kapsam bu adımda bakılmaz.
     Beyaz `kurum.example` ile kara `takip.kurum.example` → `takip.kurum.example`
     engellenir, `kurum.example`'nin kalanı açık. Kara `ornek.com` ile beyaz
     `destek.ornek.com` → `destek.ornek.com` açık, kalanı engelli.
  2. **Ad aynıysa daha dar kapsamlı olan kazanır.** Daha dar demek, girdinin
     daha az politikaya uygulanması demektir: seçilen politikalar, politika
     sayısına göre sıralanır; "hariç" kapsamı da "tüm politikalar"dan dardır.
     Örnek: "tüm politikalar" beyaz `site.example` ile yalnızca Pilot'a kara
     `site.example` varsa Pilot'ta site engellenir, diğerlerinde açılır.
  3. **Ad ve kapsam aynıysa kara kazanır.**
- **Yalnızca beyaz liste politikaları:** "Tüm politikalar" kapsamlı bir beyaz
  girdi bu politikaları da açar. Panel bunu girdi formunda uyarır;
  istenmiyorsa "yalnızca beyaz liste hariç" kapsamı seçilir.
- **Süreli girdi:** Bitiş zamanı geçince API girdiyi en geç 30 sn içinde
  snapshot'tan düşürür. Bu, denetim kaydına (`expire`) ve Graylog'a yazılır.
  Kayıt panelde "süresi doldu" olarak kalır; yeni bir bitiş tarihiyle
  kaydedilirse yeniden etkinleşir. API kapalıyken süre dolumu düğümlere
  ulaşmaz; API açılınca uygulanır.
- **Log ve simülasyon:** Kararı veren girdi görünür. Simülasyonda örnek:
  "merkezi kara liste #12 (Pilot, Kisitli)". Sorgu logunda bu `list_entry`
  sütunudur; satır ayrıntısı girdinin bugünkü kapsamını gösterir.
- **Muaf domainlerden farkı:** Muaf domainler (Ayarlar) politikadan önce
  uygulanır, filtrelenmez ve varsayılan olarak loglanmaz; yalnızca iç domain
  gibi altyapı adları içindir. Listeler politika içinde çalışır ve her sorgu
  loglanır.
- **Değişiklik olayı:** Ekleme, güncelleme, silme ve süre dolumu audit'ten
  ayrı olarak `event=list_entry_changed` ile loglanır. Alanlar: `action`
  (create/update/delete/expire), `actor`, `entry_id`, `kind`, `domain`,
  `scope`, `expires_at`; güncellemede `before_*`. Graylog'da alarm kurmak
  için: `service:adfilter-api AND event:list_entry_changed`.
- **Geçiş (migration 00007):** Politikalardaki mevcut beyaz/kara liste
  satırları, kapsamı o politika olan girdilere dönüştü (ekleyen `migration`,
  not "Politikanın listesinden taşındı"). Davranış aynı kalır. Politika
  formunda listeler artık salt okunur özettir; REST'te politikaya
  `whitelist`/`blacklist` göndermek 400 döner. Bir politika silinirse yalnızca
  ona uygulanan girdiler de silinir (audit'e yazılır).
- **Eski düğümler:** Liste girdileri politikayla birlikte gider. Girdileri
  tanımayan eski bir düğüm aynı domainleri düz liste olarak alır. Bu düğümde
  çakışma kuralı uygulanmaz (beyaz her zaman kazanır) ve logda `list_entry`
  boş olur. API ile düğümleri aynı bakımda güncelleyin.

### Yalnızca beyaz liste (varsayılan engel)

Politikada "Yalnızca beyaz liste" açılırsa (`allowlist_only`) beyaz listede
olmayan her ad politikanın engelleme cevabıyla engellenir. Sıra: DoH canary →
beyaz liste → engel. Bu politikada kategoriler uygulanmaz. Kara liste
yalnızca çakışma kuralıyla devreye girer: kara girdi beyaz girdiyi ezerse
(daha belirli ad, aynı adda daha dar kapsam) ad kara listeden engellenir.
SafeSearch beyaz listedeki
arama motorlarına uygulanır. Beyaz listesi boş bir politika her şeyi engeller.

- **Etkilenmeyenler:** İç domain (`AD_DOMAIN`) ve `10.in-addr.arpa`, DNS
  düğümünün Corefile'ında adfilter'den önceki ayrı bir blokla doğrudan AD
  DNS'e gider. Filtre adı (`filtre.example.internal`) da iç domainin altındadır.
  Böylece oturumu olmayan bir PC de DC'yi bulur, oturum açar ve heartbeat
  gönderir. Ayarlardaki muaf domainler (`in-addr.arpa` ve
  `ip6.arpa` her zaman dahil) ve engelleme sayfası adı da etkilenmez.
- **Loglar:** Sorgu logunda `match_kind = not_allowlisted`, kategori
  `not-allowlisted` olarak görünür. Simülasyon ve engelleme sayfası "beyaz
  listede yok" der. Dashboard'daki en çok engellenen domainler bu kategoriyi
  de gösterir.
- **CNAME:** Beyaz listedeki bir adın CNAME zinciri (CDN'ler) denetlenmez.
  Windows Update'in Akamai/Edgecast adlarını ayrıca eklemek gerekmez.
- **Acil durum:** Düğüm API'ye ulaşamıyor ve diskte snapshot yoksa acil durum
  yapılandırması (`deploy/emergency.yaml`) uygulanır. Bu dosyada bu mod yoktur;
  `fail_open`'da default-deny uygulanmaz.
- **API kesintisi:** Düğüm diskteki snapshot ile çalışırken heartbeat'ler
  düğüme ulaşmaz. Bağlantı koptuğunda geçerli olan oturumlar bu yüzden
  **en fazla 8 saat korunur** (Corefile `session_hold 8h`, `off` kapatır);
  kullanıcılar kesinti boyunca kendi politikalarıyla çalışır. Bağlantı
  gelince korunan oturumlar en fazla 10 dk daha (heartbeat'ler yeniden
  kaydedilene kadar) tutulur; IP'den yeni heartbeat gelirse o kazanır.
  Düğüm kesinti sırasında yeniden başlarsa diskteki kayıt anındaki oturumlar
  korunur. API ayakta ama PostgreSQL'e ulaşamıyorsa heartbeat'ler yine
  kaydedilemez; API bu durumda (`database_down_after`, 30 sn) düğüm akışlarını
  kapatır ve yenisini kabul etmez, böylece düğümler aynı korumayı uygular;
  veritabanı dönünce düğümler yeniden bağlanır ve koruma 10 dk'ya iner.
  Kesinti 8 saati geçerse oturumlar düşer ve kullanıcı/grup kuralı
  olanlar varsayılan politikaya geçer. Bilinen sınır: kesinti sırasında bir
  IP başka bir kullanıcıya geçerse (DHCP), o kişi eski kullanıcının
  politikasını alır; bağlantı geldikten sonraki 10 dk içinde yapılan logoff
  da bu süre boyunca uygulanmayabilir.

Pilotta yanlış engelleri bulmak için son 24 saatte en çok engellenen adlar
(filtre sunucusunda):

```bash
curl -s --cacert secrets/tls/ca.pem --resolve filtre.example.internal:9443:127.0.0.1 \
  -u "adfilter_api:$(cat secrets/clickhouse_api_password)" https://filtre.example.internal:9443/ \
  --data-binary "SELECT cutToFirstSignificantSubdomain(qname) AS alan, count() AS sorgu,
    uniq(client_ip) AS istemci, any(qname) AS ornek FROM adfilter.dns_log
    WHERE match_kind = 'not_allowlisted' AND ts > now() - INTERVAL 1 DAY
    GROUP BY alan ORDER BY sorgu DESC LIMIT 50 FORMAT PrettyCompact"
```

**Temel beyaz liste önerisi:** `deploy/allowlist/windows-temel.txt` bir
satıra bir domaindir. İçeriği Listeler → "Yeni girdi" kutusuna yapıştırılır
(her satır ayrı girdi olur). Tip olarak beyaz, kapsam olarak yalnızca beyaz
liste modundaki politika(lar) seçilir.
Beyaz liste girdileri **her zaman alt alan adlarını da kapsar**
(`windowsupdate.com` → `dl.delivery.mp.windowsupdate.com`); yalnızca tam ad
eşleşen bir girdi türü yoktur. Bu yüzden geniş girdiler (ör. `outlook.com`,
`skype.com`, `sharepoint.com`) o alanın bütün servislerini açar. Liste
Microsoft'un belgelediği uç noktalardan derlenmiştir, ağda denenmemiştir;
pilotta yukarıdaki sorguyla tamamlanmalıdır.

| Amaç | Girdiler (hepsi alt alan adlarıyla) | Not |
|---|---|---|
| Windows Update, Delivery Optimization | `windowsupdate.com`, `update.microsoft.com`, `windowsupdate.microsoft.com`, `mp.microsoft.com`, `download.microsoft.com`, `emdl.ws.microsoft.com`, `officecdn.microsoft.com` | `mp.microsoft.com`: `*.dl.delivery.mp`, `*.do.dsp.mp` (DO), `tlu.dl.delivery.mp` (Edge), lisans (`licensing.mp`) |
| Microsoft 365 / Entra oturum açma | `login.microsoftonline.com`, `login.microsoft.com`, `login.windows.net`, `login.live.com`, `microsoftonline-p.com`, `msauth.net`, `msftauth.net`, `msauthimages.net`, `graph.microsoft.com` | `login.live.com` yalnızca MSA girişleri içindir; `live.com`'un tamamı açılmaz |
| Office, Exchange Online, SharePoint/OneDrive | `office.com`, `office.net`, `office365.com`, `outlook.com`, `microsoft365.com`, `cloud.microsoft`, `sharepoint.com`, `svc.ms`, `sfx.ms` | `outlook.com` kişisel Outlook.com'u da açar (EXO için gerekli) |
| Teams | `teams.microsoft.com`, `skype.com`, `lync.com`, `wns.windows.com` | Medya trafiği IP aralıklarıyla gider (DNS değil); `cloud.microsoft` `teams.cloud.microsoft`'u kapsar |
| Office ve Windows etkinleştirme | `officeapps.live.com`, `sls.microsoft.com` | `activation-v2.sls`, `validation.sls`; lisans `mp.microsoft.com`'da |
| Defender | `wdcp.microsoft.com`, `wdcpalt.microsoft.com`, `wd.microsoft.com`, `smartscreen.microsoft.com`, `smartscreen-prod.microsoft.com`, `checkappexec.microsoft.com`, `urs.microsoft.com`, `definitionupdates.microsoft.com`, `go.microsoft.com`, `events.data.microsoft.com`, `settings-win.data.microsoft.com` | `wd.microsoft.com`: `*.cp.wd` (bulut koruması) |
| Saat | `time.windows.com` | Etki alanı üyeleri saati DC'den alır; bu girdi DC ve etki alanı dışı cihazlar içindir. NTP UDP 123'tür, DNS dışında MikroTik'te açık olmalıdır |
| OCSP/CRL | `digicert.com`, `globalsign.com`, `lencr.org`, `identrust.com`, `sectigo.com`, `usertrust.com`, `pki.goog`, `amazontrust.com`, `crl.microsoft.com`, `mscrl.microsoft.com`, `oneocsp.microsoft.com`, `msocsp.com`, `www.microsoft.com` | `lencr.org`: Let's Encrypt `r3.o`, `x1.c`, `*.i`; `www.microsoft.com`: `/pkiops` CRL'leri; kök sertifika güncellemesi `ctldl.windowsupdate.com` ile gelir |
| Bağlantı denetimi (NCSI) | `msftconnecttest.com`, `msftncsi.com` | Yoksa Windows "İnternet yok" gösterir |

Bilinçli olarak eklenmeyenler: `microsoft.com`, `windows.com`, `windows.net`
ve `live.com` alanlarının tamamı. Bunlar çok geniş; gerekirse pilot loglarına
göre alt adlar tek tek eklenir. Varsayılan politikayı bu moda almadan önce
sunucular, yazıcılar ve kullanıcısız cihazlar için IP kuralları
tamamlanmalıdır.

## Dashboard, raporlar ve e-posta

Dashboard ve raporlar ClickHouse'un saatlik özet tablolarından okunur (ham
loglara dokunmaz); bu yüzden özetlerin saklama süresi (varsayılan 365 gün)
kadar geriye gidilebilir. Aralık saat başına yuvarlanır.

**Dashboard** (varsayılan son 24 saat; 7, 30, 90 gün seçilebilir):

| Bölüm | Kim görür |
|---|---|
| Toplam sorgu, engellenen (oran), kullanıcı ve istemci sayısı, ortalama gecikme, düğüm durumu | `view` |
| Zaman serisi (24 saatte saatlik, daha uzun aralıkta günlük; izin verilen/engellenen) | `view` |
| Kategori dağılımı (engellenen), en çok engellenen domainler | `view` |
| En aktif kullanıcılar, son oturumlar | yalnızca `logs` |

Kullanıcı adı içeren bölümler `view` yetkisine API'den hiç dönmez (yalnızca
arayüzde gizlenmez). `logs` yetkisiyle en aktif kullanıcıların görüntülenmesi
denetim kaydına yazılır (`view_users`; aynı kişi için 10 dakikada bir).
İzleyiciler yalnızca aktif oturum **sayısını** görür (Sistem durumu,
`active_sessions`).

**Kullanıcı adı içeren veriler yalnızca `logs` yetkisine döner (KVKK).** API
veriyi saklar; yalnızca arayüzde gizlemekle kalmaz (`TestPrivacy`):

| Uç / ekran | `logs` yok |
|---|---|
| `GET /api/v1/sessions` (Aktif oturumlar), oturumlu son oturumlar | `403` (deneme audit'e `denied` olarak yazılır) |
| `GET /api/v1/dashboard` `top_users`, `GET /api/v1/reports/users`, `GET /api/v1/logs` | Dönmez / `403` |
| `POST /api/v1/simulate`: IP'deki aktif oturum | Kullanıcı `(gizli)`, gruplar dönmez (sorgulayanın kendi yazdığı kullanıcı adı ile simülasyon serbesttir) |
| `GET /api/v1/rules`: kullanıcı seçicileri | Yalnızca izleyici (`view`) için kullanıcı seçicilerinin adı ve SID'i, kullanıcı seçicisi olan kuralın açıklaması `(gizli)`; kuralları düzenleyen `manage` görür |
| `GET /api/v1/audit` (`manage`) | Başarısız giriş denemelerindeki kullanıcı adı, oturum kayıtlarının kullanıcı/SID/grupları, kullanıcı kurallarının seçicisi ve log aramalarındaki kullanıcı filtresi `(gizli)`; işlemi yapan panel kullanıcısı görünür |

Kullanıcı adı görmeyen diğer ekranlar: Sistem durumu, uyarılar, kategoriler,
politikalar, ayarlar. Engelleme sayfası kullanıcı adını yalnızca o IP'deki
kişiye gösterir (çok kullanıcılı IP'lerde hiç göstermez; RADIUS oturumlarında
maskeli).

**Raporlar** (Raporlar sayfası, `GET /api/v1/reports/{tür}`):

| Tür | Sütunlar | Yetki |
|---|---|---|
| `categories` | Kategori, engellenen sorgu, kullanıcı ve istemci sayısı | `view` |
| `groups` | Grup, toplam, engellenen, oran, kullanıcı sayısı, en çok engellenen kategori | `view` |
| `domains` | Domain, kategori, engellenen sorgu, kullanıcı ve istemci sayısı | `view` |
| `users` | Kullanıcı, grup, toplam, engellenen, oran, IP sayısı, en çok engellenen kategori | `logs`; her görüntüleme/indirme audit'e yazılır (`report`) |

Grup, sorgu anında politikayı belirleyen gruptur; boş grup oturumu olmayan
veya grup kuralına uymayan sorgulardır. CSV'ler Türkçe Excel'de doğrudan açılır:
UTF-8 BOM, `;` ayırıcı, ondalık virgül. `=`, `+`, `-`, `@` ile başlayan
hücreler formül olarak çalışmasın diye başına `'` eklenir.

**E-posta (Ayarlar → E-posta):**

- **SMTP:** sunucu, port, güvenlik (STARTTLS 587, TLS 465 veya şifresiz iç
  röle), kullanıcı/parola, gönderen. Sunucu sertifikası sistem kökleri ve iç
  CA ile doğrulanır.
- **Kimlik doğrulama isteğe bağlıdır:** IP bazlı relay için kullanıcı adı ve
  parolayı boş bırakın (sunucu filtre sunucusunun IP'sine relay izni
  vermelidir). Kullanıcı adı girilirse parola da gerekir. Kimlik doğrulama
  yalnızca TLS üzerinden yapılır; şifresiz kipte kullanıcı adı girilemez.
- **Parola:** PostgreSQL'de **AES-256-GCM ile şifreli** saklanır; anahtar
  `secrets/secret_key` dosyasındadır (`ADFILTER_SECRET_KEY_FILE`, 32 baytın
  base64'ü; `init-secrets.sh` üretir). Anahtar veritabanına ve yedeklere
  girmez: veritabanı veya yedek ele geçse de parola okunamaz. Parola
  arayüze/API'ye hiç dönmez (yalnızca "kayıtlı" bilgisi). Boş bırakılırsa
  korunur; "Kayıtlı parolayı sil" ile silinir. Denetim kaydına parola
  yazılmaz, yalnızca değişip değişmediği. Bildirim ayarları DNS düğümlerine
  gönderilmez.
- **Anahtar kaybolur veya değişirse** parola çözülemez: panelde "SMTP parolası
  çözülemedi" uyarısı görünür, e-posta gönderilmez; parolayı yeniden girin.
  Anahtar dosyası yoksa parola saklanamaz (relay yine kullanılabilir).
  **`secrets/secret_key`'i ayrıca, veritabanı yedeklerinden ayrı bir yerde
  yedekleyin.** Önceki sürümde düz metin kaydedilmiş bir parola açılışta
  kendiliğinden şifrelenir.
- **Test e-postası gönder:** Kayıtlı ayarlarla uyarı ve rapor alıcılarına
  gönderir (`test_mail` audit'e yazılır).
- **Zamanlanmış rapor:** Haftalık (varsayılan Pazartesi 08:00, önceki 7 gün)
  veya günlük. Varsayılan özet **kullanıcı adı içermez**: toplamlar, kategori,
  grup ve engellenen domain tabloları; ekte aynı CSV'ler. "Kullanıcı bazlı
  raporu ekle" ayrı bir seçenektir ve kullanıcı adı taşıdığı için **`logs`
  yetkisi** ister: seçeneği açmak ve açıkken alıcıları değiştirmek `manage`
  ile yapılamaz (403, denetim kaydına `denied`). Açılması ve kapanması denetim kaydına
  yazılır (`user_report_enabled` / `user_report_disabled`), her gönderim de
  (`report_sent`, `include_users`). Rapor açıldığında geçmiş dönem hemen
  gönderilmez; ilk gönderim bir sonraki zamandadır. "Şimdi gönder" son dönemi
  hemen gönderir. Başarısız gönderim 15 dk sonra yeniden denenir.

## Sistem durumu ve uyarılar

**Sistem durumu** sayfası (`GET /api/v1/status`, `view`) 15 sn'de bir
yenilenir:

- **DNS düğümleri:** bağlantı (bağlı/kopuk, son görülme, adres), uygulanan
  snapshot sürümü / güncel sürüm, eksik listeler, sorgu logu kuyruğu ve
  düşürülen kayıtlar, ClickHouse'a yazıp yazamadığı, disk tamponu doluluğu,
  son acil durum dönemi.
- **Dizin:** LDAP bağlantısı, son başarılı işlem, keytab'ın ve AD'nin KVNO'su,
  son 10 dakikada çözülemeyen Kerberos biletleri.
- **ClickHouse ve Graylog:** erişim, Graylog adresi ve düşürülen loglar.
- **Sertifikalar:** filtre sertifikası, iç CA kökü, DC'nin LDAPS sertifikası;
  kalan gün.
- **Liste güncellemeleri:** durum, art arda başarısız deneme sayısı, son
  başarılı güncelleme, onay bekleyenler.
- **Uyarılar:** süren ve son 7 günde düzelenler.

**E-posta uyarıları** (Ayarlar → E-posta → Uyarılar) 30 sn'de bir denetlenir:

| Uyarı | Koşul | Önem |
|---|---|---|
| DNS düğümü bağlı değil | Daha önce bağlanmış düğüm 2 dk'dan uzun süredir bağlı değil (API yeni başladıysa 2 dk beklenir) | Kritik |
| DNS düğümü güncel durumun gerisinde | Bağlı düğümün raporladığı (uyguladığı) snapshot sürümü, 5 dk'dan uzun süredir geçerli olan güncel sürümün gerisinde (`node_lagging`; düğüm yeni sürümü derleyememiş olabilir, düğüm loguna bakın) | Kritik |
| PostgreSQL erişilemedi | API 30 sn boyunca veritabanına ulaşamadı (`database_down`). Kesinti sırasında uyarı motoru çalışamaz; olay o anda doğrudan Graylog'a gider (aşağıdaki Graylog tablosu), e-posta veritabanı döndükten sonra tek seferlik gider. API bu durumda düğüm akışlarını kapatır; düğümler bağlantı kopmuş gibi oturumlarını korur ("API kesintisi") | Kritik |
| Durum derlenemedi | Güncel durum düğümlerin derleyicisiyle derlenemiyor (`build_failed`: yapısal hata, ör. varsayılan politika yok); hiçbir düğüm yeni sürümü uygulayamaz | Kritik |
| Geçersiz kural / oturum atlandı | Derleyici geçersiz bir kuralı veya oturumu atladı (`build_skipped`, kayıt başına); kalan kurallar ve oturumlar dağıtıldı, atlanan kayıt düğümlerde uygulanmıyor | Uyarı |
| Düğüm acil durum modunda çalıştı | Düğüm bağlanınca bildirdiği acil durum dönemi (başlangıç, bitiş, diskten yüklenen/bulunamayan listeler); tek seferlik | Kritik |
| Dizine (LDAP) ulaşılamıyor | 5 dk boyunca art arda başarısız | Kritik |
| Keytab sorunu | Keytab dosyası okunamıyor; keytab KVNO'su AD'dekiyle uyuşmuyor; son 10 dk'da ≥ 5 bilet çözülemedi | Kritik |
| Liste güncellenemiyor | Aynı kaynak art arda 3 kez başarısız | Uyarı |
| Liste onay bekliyor | Domain sayısı yarıdan fazla düştü | Uyarı |
| ClickHouse'a ulaşılamıyor | API 2 dk boyunca ulaşamıyor | Kritik |
| ClickHouse bellek sınırına yaklaştı | Kullanım sunucu sınırının (1,6 GB) %85'ini geçti (`alerts.clickhouse_memory_warn_ratio`) | Uyarı |
| Düğüm ClickHouse'a yazamıyor | Düğüm raporunda son yazma başarısız | Uyarı |
| Disk tamponu doluyor | Tampon %50'yi geçti | Kritik |
| Yönlendirme / dış DNS sunucusu yanıt vermiyor | Düğüm paneldeki bir sunucuya art arda ulaşamadı (`dns_upstream`) | Uyarı |
| Sertifika bitiyor | 21 günden az kaldı (3 gün veya daha az: kritik); dosya okunamıyor | Uyarı/Kritik |

- Her uyarının bir anahtarı vardır (ör. `node_down:dns1`). İlk görüldüğünde
  **bir kez** e-posta gider; sürdüğü sürece tekrar gönderilmez. Düzelince
  "DÜZELDİ" e-postası gider. Durum PostgreSQL'de (`alerts`) tutulur; API
  yeniden başlasa da aynı uyarı tekrar gönderilmez.
- Bir denetim çalışamazsa (ör. PostgreSQL'e ulaşılamadı) o denetimin uyarıları
  düzelmiş sayılmaz.
- PostgreSQL'e ulaşılamazken uyarı durumu da yazılamaz; bu yüzden
  `database_down` olayı veritabanından bağımsız olarak doğrudan loga/Graylog'a
  yazılır (`alert_firing`, dönüşte `alert_resolved`). Eşik `api.yaml`
  `database_down_after` (30s).
- SMTP çalışmıyorsa gönderim 5 dk sonra yeniden denenir. Bildirilmeden
  düzelen uyarının "düzeldi" e-postası gönderilmez.
- Eşikler `api.yaml`'da `alerts:` bölümündedir (`node_down_after`,
  `node_lag_after`, `ldap_down_after`, `list_failures`, `spool_warn_ratio`,
  `cert_warn_days`).
- Uyarılar ayrıca Graylog'a `event:alert_firing` / `alert_resolved` olarak
  gider.
- **API'nin kendisi** kapalıyken e-posta gönderilemez. Bunun için Graylog'daki
  "Kontrol düzlemi kaybı" olayını (`control_plane_down`) kullanın (aşağıda):
  DNS düğümleri Graylog'a doğrudan gönderir.

## Graylog (GELF)

API ve DNS düğümleri kendi servis loglarını ve tüm denetim kayıtlarını GELF
TCP ile Graylog'a da gönderir. **Ham DNS sorgu logları gönderilmez** (yalnızca
ClickHouse'a gider). Adres Ayarlar → Graylog'dan girilir (`host:port`,
isteğe bağlı TLS) ve durum akışıyla düğümlere de ulaşır. Düğüm acil durum
modunda ayarları alamayacağından compose'da `ADFILTER_GELF_ADDRESS` /
`ADFILTER_GELF_TLS` ile aynı adresi vermeniz önerilir.

- Graylog'a ulaşılamazsa servisler etkilenmez: mesajlar beklemeden düşürülür
  ve `adfilter_gelf_dropped_total{reason}` (API) /
  `coredns_adfilter_gelf_dropped_total{reason}` (düğüm) metriklerinde
  sayılır; düşürülen sayı Sistem durumu'nda da görünür. Bağlantı 1 sn'den 5
  dk'ya kadar artan aralıklarla yeniden denenir.
- Adres henüz bilinmezken (açılış) mesajlar 2.000 mesajlık kuyrukta bekler;
  adres gelince gönderilir.
- TLS'te sunucu sertifikası sistem kökleri ve iç CA ile doğrulanır
  (`ADFILTER_GELF_CA_FILE`, boşsa `tls_ca`).

**Alanlar** (Graylog'da baştaki `_` olmadan aranır):

| Alan | İçerik |
|---|---|
| `service` | `adfilter-api` veya `adfilter-dns` |
| `node` | Gönderen sunucu/düğüm adı (GELF `source` ile aynı) |
| `event` | Olay tipi (aşağıda); genel servis logları için `log` |
| `user` | Kullanıcı (web girişi, heartbeat, audit'te işlemi yapan) |
| `source_ip` | İsteğin kaynak IP'si |
| `component`, `dns_node`, `action`, `entity`, `entity_key`, `reason`, `err` ... | Mesaja özgü ek alanlar. IP, subnet ve benzeri değerler düz metin; liste ve yapılar JSON metni olarak gider |

Olay tipleri: `audit` (her denetim kaydı; `action`, `entity`, `entity_key`),
`login`, `login_failed`, `login_throttled`, `sso_failed`, `kerberos_failed`,
`kerberos_rate_limited`, `heartbeat_rejected`, `heartbeat_slow`, `session_open`, `session_close`,
`node_connected`, `node_disconnected`, `node_auth_failed`, `ldap_unavailable`,
`list_updated`, `list_update_failed`, `list_pending`, `list_approved`,
`alert_firing`, `alert_resolved`, `alert_mail_failed`, `report_sent`,
`report_failed`, `dns_forwarding_changed` (koşullu yönlendirme veya dış DNS
değişti; `forwarders`, `upstreams` ve önceki değerler), `list_entry_changed`
(merkezi beyaz/kara liste girdisi eklendi, değişti, silindi veya süresi
doldu; `action`, `entry_id`, `kind`, `domain`, `scope`); düğümde `emergency_mode`, `emergency_mode_end`,
`control_plane_connected`, `control_plane_lost`, `control_plane_down` (2 dk'dan
uzun kopukluk). Diğer servis logları `event:log` ile gider.

**GELF TCP input'u** (Graylog 5/6 web arayüzü):

1. System → Inputs → "Select input" listesinden **GELF TCP** → Launch new input.
2. Node: Global (veya Graylog sunucusu). Title: `adfilter`. Bind address:
   `0.0.0.0`. Port: `12201`.
3. TLS istiyorsanız: "Enable TLS" işaretleyin; "TLS cert file" ve "TLS private
   key file" alanlarına Graylog sunucusunun (iç CA'nın imzaladığı)
   sertifikasını verin. "TLS client authentication": disabled.
4. "Null frame delimiter" açık kalmalıdır (varsayılan); adfilter mesajları
   null baytla ayırır. Max message size varsayılan (2 MB) yeterlidir.
5. Kaydedin ve input'un "Running" olduğunu görün. Graylog sunucusunda 12201
   portunu yalnızca filtre sunucusuna ve DNS düğümlerine açın.
6. Panelde Ayarlar → Graylog: `graylog.example.internal:12201` (TLS ise kutuyu
   işaretleyin) → Kaydet. Birkaç saniye içinde Search'te
   `service:adfilter-api` mesajları görünmelidir.
7. İsteğe bağlı: Streams → Create stream `adfilter`, kural `service` "match
   regular expression" `^adfilter-`.

**Önerilen event tanımları** (Alerts → Event Definitions → Create; Condition
type: "Filter & Aggregation"; her birine bir Notification, ör. e-posta,
bağlayın):

| Ad | Search query | Arama aralığı / sıklık | Koşul |
|---|---|---|---|
| Başarısız giriş patlaması | `service:adfilter-api AND event:(login_failed OR login_throttled OR sso_failed OR kerberos_failed)` | 5 dk / 1 dk | Aggregation: Group by `source_ip`, `count() >= 10` |
| Hesap kilitleme koruması devrede | `service:adfilter-api AND event:login_throttled` | 5 dk / 1 dk | Filter has results |
| Acil durum modu | `service:adfilter-dns AND event:emergency_mode` | 5 dk / 1 dk | Filter has results (Grace period 30 dk) |
| Düğüm bağlantı kaybı (API ayakta) | `service:adfilter-api AND event:alert_firing AND kind:node_down` | 5 dk / 1 dk | Filter has results |
| Düğüm geride / durum derlenemedi | `service:adfilter-api AND event:alert_firing AND kind:(node_lagging OR build_failed OR build_skipped)` | 5 dk / 1 dk | Filter has results |
| PostgreSQL erişilemiyor (API ayakta) | `service:adfilter-api AND event:alert_firing AND kind:database_down` | 5 dk / 1 dk | Filter has results (uyarı motoru bu durumda çalışamadığı için olay doğrudan API'den gelir; düğümler 2 dk sonra ayrıca `control_plane_down` üretir) |
| Kontrol düzlemi kaybı (API düştü) | `service:adfilter-dns AND event:control_plane_down` | 5 dk / 1 dk | Filter has results (düğüm, bağlantı 2 dk'dan uzun koptuğunda bir kez gönderir; API'nin olağan yeniden başlatmaları olay üretmez) |
| adfilter uyarıları | `service:adfilter-api AND event:alert_firing` | 5 dk / 1 dk | Filter has results |
| Yönetici token'ı kullanıldı | `service:adfilter-api AND event:audit AND action:token_use` | 5 dk / 1 dk | Filter has results |

## Metrikler

Prometheus kullanılmıyor; uçlar yine de açık kalır ve korunur:

- **API** `https://filtre.example.internal:8443/metrics`: `Authorization: Bearer
  <secrets/metrics_token>` ve izin listesindeki bir kaynak adres
  (`ADFILTER_METRICS_ALLOW` veya `api.yaml` `metrics.allow`; boşsa yalnızca
  konteynerin kendisi) gerekir. Token tanımlı değilse uç kapalıdır (404).
  Token yanlışsa `401`, adres izinli değilse `403`.

  ```sh
  curl --cacert secrets/tls/ca.pem -H "Authorization: Bearer $(cat secrets/metrics_token)" \
       https://filtre.example.internal:8443/metrics
  ```

- **DNS düğümü** (CoreDNS, kimlik doğrulaması desteklemez) varsayılan olarak
  yalnızca konteyner içinde `127.0.0.1:9153` dinler (`ADFILTER_NODE_METRICS`).
  Düğümün özet durumu (sürüm, log kuyruğu, disk tamponu, acil durum)
  durum raporuyla API'ye ve panele gelir. Tam metrikler gerekiyorsa
  `ADFILTER_NODE_METRICS=0.0.0.0:9153` verip compose'da portu yayınlayın ve
  yalnızca izleme sunucusuna açın (bu uçta kimlik doğrulama yoktur).

Graylog ve işletim metrikleri: `adfilter_gelf_sent_total`, `adfilter_gelf_dropped_total{reason}`,
`adfilter_gelf_connected` (düğümde `coredns_adfilter_gelf_*`).

## Koşullu yönlendirme ve dış DNS

Ayarlar → "Koşullu yönlendirme ve dış DNS" (yalnızca `manage`):

- **Koşullu yönlendirme:** Domain → 1-4 DNS sunucusu (`ip` veya `ip:port`).
  Domain ve alt domainleri **filtreye girmeden** bu sunuculara sorulur; sorgu
  logunda `match_kind = forwarded`, `matched` = domain, `upstream` = sunucular
  olarak görünür (log_exempt'ten bağımsız, her zaman loglanır). Simülasyon
  "Koşullu yönlendirme: X → 10.x.x.x" der. En uzun eşleşen domain kazanır.
- **Reddedilenler:** Kök, tek etiketli adlar (`com`, `local`), genel sonekler
  (`com.tr`, `co.uk`), `in-addr.arpa`/`ip6.arpa`'nın kendisi, sunucu adı
  (hostname) ve sistem kayıtlarının kapsamındaki domainler.
- **Sistem kayıtları:** AD domaini (Kerberos realm'i) ve `10.in-addr.arpa`
  düğümün Corefile'ındaki ayrı blokla AD DNS'e gider (`AD_DNS_1/2`). API'ye
  ulaşılamasa da çalışır; panelde salt okunur görünür, silinemez.
- **AD DNS yedeği (`AD_DNS_2`, `AD_DNS_POLICY`):** iç blok CoreDNS
  `forward`'ını `policy sequential` (varsayılan), `max_fails 2` ve
  `health_check 5s` ile çalıştırır: sorgular önce `AD_DNS_1`'e gider,
  cevap vermezse aynı istekte `AD_DNS_2`'ye geçilir. Başarısız sunucu için 5
  sn'de bir sağlık yoklaması başlar; `AD_DNS_1` dönünce sorgular ona geri
  döner. `random` ve `round_robin` sorguları iki sunucuya dağıtır.
  Örnekler: iki yerel DC varsa `AD_DNS_1=10.0.0.10`, `AD_DNS_2=10.0.0.11`;
  çok lokasyonlu kurulumda `AD_DNS_2` başka lokasyonun DC'si olabilir (WAN
  üzerinden; `sequential` sayesinde iç sorgular yalnızca yerel DC düşükken
  WAN'a gider); tek DC varsa `AD_DNS_2` boş. Test: `TestADDNSFailover`
  (AD_DNS_1 kapalıyken iç ad ve PTR AD_DNS_2'den; AD_DNS_1 dönünce geri).
- **Dış DNS sunucuları:** 1-4 adres. Boşsa düğümün Corefile'ındaki
  `UPSTREAM_1/2` kullanılır. Acil durum modunda ve paneldeki sunucuların
  hepsine ulaşılamadığında da Corefile'daki kullanılır.
- **Uygulama:** Değişiklik durum akışıyla düğümlere birkaç saniyede ulaşır,
  yeniden başlatma gerekmez. Önbellekte (cache 300 sn) olan cevaplar süreleri
  dolana kadar eski sunucudan gelmiş haliyle döner.
- **Hata davranışı:** Bir yönlendirmenin bütün sunucularına ulaşılamazsa o
  domain SERVFAIL döner (iç adlar dış çözümleyiciye sızmaz). Düğüm sunucuları
  30 sn'de bir denetler; art arda başarısız olan sunucu düğüm raporunda
  görünür ve "yanıt vermiyor" uyarısı oluşur.
- **Denetim:** Her değişiklik denetim kaydına (`settings`) ve Graylog'a ayrıca
  `event=dns_forwarding_changed` olarak gider. Yönlendirme filtreyi atlattığı
  için bu olaya alarm kurulabilir:
  `service:adfilter-api AND event:dns_forwarding_changed`.

Düğüm zinciri: `adfilter → cache → adforward → forward (UPSTREAM)`.
Corefile'da `adforward` satırı yoksa paneldeki yönlendirmeler o düğümde
uygulanmaz (sorgu logunda yine `forwarded` görünür ama Corefile'daki forward'a
gider); `deploy/Corefile` bu satırı içerir.

## Acil durum yapılandırması

`deploy/emergency.yaml` (imaja gömülü) düğüm, kontrol düzlemine ulaşamadığında ve
diskte geçerli snapshot olmadığında kullanılır:

```yaml
categories:
  - {name: malware, cached: true, block_response: zero_ip}
  - {name: phishing, cached: true, block_response: zero_ip}
  - {name: cryptojacking, cached: true, block_response: zero_ip}
  - {name: hagezi-tif, cached: true, block_response: zero_ip}
policies:
  - {id: 1, name: Acil durum, blocked_categories: [doh-bypass, malware, phishing, cryptojacking, hagezi-tif]}
```

- `cached: true`: Düğüm, kontrol düzleminden aynı adla son aldığı listeyi
  diskten (`state_dir/lists`) kullanır. Ad → liste eşlemesi her başarılı
  kayıtta `state_dir/lists/index.json`'a yazılır; böylece `state.json`
  bozulsa da listeler bulunur.
- Liste diskte yoksa (ilk kurulum, silinmiş volume) kategori boş kalır ve
  yalnızca yerleşik `doh-bypass` engellenir. Bulunan ve bulunamayan listeler
  açılış logunda, Graylog `emergency_mode` olayında ve
  `coredns_adfilter_category_lists_missing` metriğinde görünür; düğüm
  bağlanınca API'ye bildirilir ve e-postada listelenir.
- Kendi yapılandırmanızı `/etc/adfilter/emergency.yaml` olarak bağlayabilirsiniz.

## MikroTik

`deploy/mikrotik/adfilter.rsc` (RouterOS v7.13 veya üstü) üç şey yapar:

1. **DNS yönlendirme:** İstemci VLAN'larından (`clientIfaces` →
   `adfilter-clients` arayüz listesi) **DNS düğümleri dışındaki** hedeflere
   giden 53/udp ve 53/tcp, `dst-nat` ile bir filtre düğümüne yönlendirilir
   (kapatılmaz; ör. elle 8.8.8.8 yazan istemci de filtreden geçer). DC ve
   düğümler (`adfilter-exempt`) bu kuraldan muaftır. Hedef düğüm
   `adfilter-dns-failover` betiğiyle 30 sn'de bir seçilir: düğümlere sırayla
   `probeName` (varsayılan `filtre.example.internal`) sorulur, ilk cevap veren hedef
   olur; değişiklik loglanır.
2. **DoT/DoQ:** 853/tcp (reject) ve 853/udp (drop) internete (`wanList`)
   kapatılır.
3. **DoH:** Hagezi'nin DoH IP listesi
   (`https://raw.githubusercontent.com/hagezi/dns-blocklists/main/ips/doh.txt`,
   yaklaşık 1.400 IPv4 adresi) `adfilter-doh` address-list'ine yüklenir;
   443/tcp (reject) ve 443/udp (HTTP/3, drop) bu listeye kapatılır. Liste her
   gün `dohTime`'da (04:10) ve açılışta güncellenir. Yeni liste önce
   `adfilter-doh-new`'a yazılır; en az `dohMin` (100) geçerli adres yoksa veya
   indirme başarısızsa mevcut liste korunur.

Tüm kurallar `forward`/`dstnat` zincirlerinin **başına** eklenir. Her nesnenin
yorumu `adfilter:` ile, betik ve zamanlayıcıların adı `adfilter-` ile başlar.

**Uygulama** (betik gerçek bir router'da denenmeden yayımlandı; RouterOS v7
sözdizimine göre yazıldı. Önce bir test cihazında veya bakım penceresinde
deneyin):

1. Yedek alın: `/export file=yedek-adfilter-oncesi` ve `/system backup save`.
2. `adfilter.rsc`'nin başındaki **DEĞİŞKENLER** bölümünü düzenleyin:
   `clientIfaces` (VLAN arayüz adları; pilotta yalnızca pilot VLAN),
   `dnsNodes` (dns1, dns2 IP'leri), `dcAddrs` (10.0.0.10), `wanList`.
3. GitHub sertifikasının doğrulanabilmesi için güvenilen kökler gerekir:
   RouterOS 7.19+ `/certificate/settings/set builtin-trust-anchors=trusted`;
   daha eski sürümde ilgili kök sertifikayı `/certificate import` ile ekleyin.
   Aksi hâlde DoH listesi indirilemez (log: `adfilter: DoH list download
   failed`), diğer kurallar çalışır.
4. Dosyayı Winbox (Files) veya SFTP ile yükleyin ve içe aktarın:
   `/import file-name=adfilter.rsc verbose=yes`.
5. Kontrol:
   - `/ip firewall nat print where comment~"adfilter"` (2 kural, hedef dns1)
   - `/ip firewall filter print where comment~"adfilter"` (4 kural, en üstte)
   - `/ip firewall address-list print count-only where list=adfilter-doh` (~1.400)
   - `/log print where message~"adfilter"`
   - Pilot PC'de `nslookup example.com 8.8.8.8` → cevap gelir ve panelin Sorgu
     logunda PC'nin IP'siyle görünür. `nslookup -vc example.com 1.1.1.1` (TCP)
     de aynı. `curl https://1.1.1.1/dns-query` bağlantısı reddedilir.
6. Betik yeniden içe aktarılabilir: önce eski `adfilter` kurallarını siler
   (`adfilter-doh` listesini korur).

Notlar:

- Düğümler istemcilerle aynı L2 ağdaysa yönlendirilen cevaplar router'ı
  atlayacağından çalışmaz; düğümleri ayrı bir (sunucu) VLAN'da tutun.
- IPv6 istemci yoktur; IPv6 açılırsa `/ipv6 firewall` için eşdeğer kurallar
  gerekir.
- Kurallar yeni bağlantılara uygulanır; açık DoH bağlantıları kapanana kadar
  sürer.

**Geri alma:** `deploy/mikrotik/adfilter-remove.rsc`'yi yükleyip
`/import file-name=adfilter-remove.rsc` çalıştırın. Yorumu `adfilter:` ile
başlayan NAT/filtre kurallarını, `adfilter-*` address-list'lerini, arayüz
listesini, betikleri ve zamanlayıcıları siler; başka kurala dokunmaz. Gerekirse
1. adımdaki yedekten dönülür.

## DC üzerinden bypass (Samba, BIND9_DLZ)

İstemciler DNS olarak DC'yi kullanırsa (elle veya eski DHCP kirası) DC'nin dış
sorguları filtreyi atlamamalıdır. DC dış sorguları filtre düğümlerine iletir;
filtre bu sorguları DC'nin IP'sinden gelmiş görür, bu yüzden DC'nin IP'si için
ayrı bir kural tanımlanır. Komutları DC'de siz uygularsınız.

1. `/etc/bind/named.conf.options` (Debian; BIND9_DLZ kullanan Samba'nın
   BIND'i) `options` bloğunda yönlendiricileri filtre düğümleri yapın:

   ```
   options {
       directory "/var/cache/bind";
       forwarders { <dns1 IP>; <dns2 IP>; };
       forward only;
       allow-recursion { 127.0.0.1; 10.0.0.0/8; };
       // mevcut dnssec-validation ve diğer ayarlarınızı koruyun
   };
   ```

   `forward only`, düğümlere ulaşılamazsa BIND'in kök sunuculara gidip
   filtreyi atlamasını engeller. Samba'nın iç DNS'i (`dns forwarder` ayarı)
   BIND9_DLZ'de kullanılmaz.
2. Doğrulayıp uygulayın: `named-checkconf` ve `systemctl restart named`
   (dağıtımda servis adı `bind9` olabilir). DC'de
   `dig @127.0.0.1 use-application-dns.net` → `NXDOMAIN` (filtreden geçiyor).
3. Panelde **Politikalar**'da DC için bir politika oluşturun (ör. "DC
   üzerinden": güvenlik kategorileri + `doh-bypass`). **Kurallar**'da `ip`
   türünde, seçici DC'nin IP'si (`10.0.0.10`), bu politika, **kilitli**
   bir kural ekleyin. Kilitli kural, DC'de oturum açan bir yöneticinin
   heartbeat'i olsa bile kullanıcı kurallarının önüne geçer.
4. Ayarlar'daki `shared_hosts` listesine DC'nin IP'sini ekleyin: DC'de oturum
   açılsa da oturum kaydedilmez ve tüm DC sorguları bu kurala düşer.
5. **Döngü riski:** Düğümler `example.internal` ve `10.in-addr.arpa`'yı DC'ye iletir.
   DC bu bölgelerden birine yetkili değilse (ör. kayıtsız bir 10.x ters
   bölgesi) sorgu DC → düğüm → DC arasında döner. DC'de kullanılan ters
   bölgeleri oluşturun veya düğümün `Corefile`'ındaki ters bölgeyi
   DC'nin yetkili olduğu bölgelerle sınırlayın.

Geri almak için `forwarders` ve `forward only` satırlarını eski hâline
döndürüp BIND'i yeniden başlatın.

## Yedekleme ve geri yükleme

> **Yedeklerde kişisel veri vardır ve yedekler şifresizdir.** PostgreSQL
> dump'ı aktif oturumları (IP → kullanıcı adı), RADIUS kişilerini (tam
> kimlik/hotspot kullanıcı adı, ad soyad), web oturum özetlerini ve denetim
> kaydını içerir. ClickHouse özet dosyaları (`clickhouse/dns_clients_hourly`,
> `dns_blocked_hourly`) saat × kullanıcı × IP × engellenen domain verisini
> özet saklama süresi (varsayılan 365 gün) kadar geriye taşır.
> Yedek dizinini okuyabilen herkes bu verileri okur. Dizini yalnızca yetkili
> kullanıcılara açın (0750, 65532), başka bir yere kopyalarken şifreleyin (ör.
> `age`, `gpg` veya şifreli NAS paylaşımı) ve saklama süresini kişisel veri
> politikanıza göre seçin (`ADFILTER_BACKUP_KEEP_DAYS`).

`adfilter-backup` servisi her gün `ADFILTER_BACKUP_TIME`'da (02:30,
Europe/Istanbul) yedek alır ve `ADFILTER_BACKUP_KEEP_DAYS` (14) günden eski
yedekleri siler (en yeni yedek her zaman kalır):

```
<ADFILTER_BACKUP_DIR>/
  20261016-023000/
    postgres.dump                 pg_dump -Fc (kurallar, politikalar, ayarlar, oturumlar, audit, uyarılar)
    clickhouse-schema.sql         ClickHouse şeması (SHOW CREATE; tablolar ve view'lar)
    clickhouse/dns_hourly.native.gz, dns_clients_hourly..., dns_blocked_hourly..., schema_migrations...
    manifest.json                 zaman, dosyaların SHA-256'sı, satır sayıları
  last-status                     "OK <zaman> <yedek>" veya "FAILED <zaman> <hata>"
```

- Ham sorgu logları (`dns_log`) yedeklenmez; yalnızca şeması. Özet tabloları
  dashboard ve raporlar için yeterlidir; kullanıcı adı ve IP içerirler.
- Kategori listeleri yedeklenmez; güncelleyici kaynaklardan yeniden indirir.
- Yedek önce `.tmp-` dizinine yazılır; yarım kalan yedek listelenmez ve
  sonra silinir. Başarısız yedek aynı gün toplam en fazla 3 kez (ilk deneme ve
  iki yeniden deneme), saatte bir denenir.
- Hedef dizin host'ta `ADFILTER_BACKUP_DIR` (varsayılan `./backups`); 65532
  kullanıcısı yazabilmelidir. Yedekleri ayrıca başka bir sunucuya kopyalayın
  (ör. gece rsync); sırları (`secrets/`) da ayrıca saklayın, yedeğe girmez.
- `secrets/` ve iç CA anahtarı olmadan geri yüklenen sistem açılmaz; onları
  ayrıca ve güvenle yedekleyin. Özellikle **`secrets/secret_key`** (SMTP
  parolasını şifreleyen anahtar) yedeklerden ayrı bir yerde saklanmalıdır:
  yedek tek başına parolayı açamaz; anahtar kaybolursa geri yüklemeden sonra
  SMTP parolasını panelden yeniden girmeniz gerekir.

```sh
docker compose run --rm adfilter-backup once        # hemen yedek al
docker compose run --rm adfilter-backup list        # yedekleri listele ve özetlerini doğrula
cat backups/last-status
```

**Geri yükleme** (sunucu kaybı veya veri bozulması; bu adımlar iki volume
silinerek denendi: politikalar, düğüm token'ı ve dashboard toplamları yedekten
aynen geri geldi):

```sh
# 1. Servisleri durdurun; veritabanlarını boş başlatın
docker compose stop adfilter-dns adfilter-api
docker compose rm -sf postgres clickhouse
docker volume rm adfilter_pgdata adfilter_chdata      # yalnızca yeniden kuruluyorsa
docker compose up -d --wait postgres clickhouse
# 2. Geri yükleyin (yedek adı: adfilter-backup list)
docker compose run --rm adfilter-backup restore-postgres 20261016-023000
docker compose run --rm adfilter-backup restore-clickhouse 20261016-023000
# 3. Başlatın
docker compose up -d
```

- `restore-postgres` önce yedeğin özetlerini doğrular, sonra `pg_restore
  --clean --if-exists --single-transaction` ile tüm veritabanını yedekteki
  hâline getirir. API durdurulmuş olmalıdır.
- `restore-clickhouse` eksik tabloları şemadan kurar ve özet tablolarını
  yükler. Tablo boş değilse (ör. düğümler geri yüklemeden önce log yazmaya
  başladıysa) yalnızca tablodaki en eski saatten önceki saatler eklenir; aynı
  saat iki kez sayılmaz.
- Düğüm token'ları PostgreSQL'de olduğu için düğümler aynı token'la yeniden
  bağlanır.

## Sertleştirme

- **Root olmayan kullanıcı:** API, DNS ve yedekleme 65532, PostgreSQL
  `postgres` (70), ClickHouse 101 kullanıcısıyla çalışır. 53/80/443 için root
  gerekmez (Docker konteynerlerinde `net.ipv4.ip_unprivileged_port_start=0`).
- **Salt okunur kök dosya sistemi** (`read_only: true`): yazılan yerler
  volume'lar ve tmpfs'tir (`/tmp`; PostgreSQL için `/var/run/postgresql`,
  ClickHouse için `/var/log/clickhouse-server`).
- **Yetkiler:** `cap_drop: [ALL]`, `no-new-privileges`.
- **Bellek:** DNS 1 GB (`GOMEMLIMIT=800MiB`), API 1,5 GB
  (`GOMEMLIMIT=1200MiB`), ClickHouse 2 GB, PostgreSQL 1 GB, yedekleme 512 MB.
  ClickHouse'ta `max_server_memory_usage` 1,6 GB, önbellekler küçük, API
  sorguları 1 GB'la sınırlı (büyük gruplamalar diske taşar), iç izleme
  tabloları (`trace_log`, `metric_log` ...) kapalı, `query_log` 7 gün.
- **Loglar:** konteyner logları 5 × 20 MB ile döner.
- **Sağlık denetimi:** API `/readyz` (`adfilter-api healthcheck`), DNS düğümü
  CoreDNS `ready` (`:8181`, `adfilter-dns healthcheck`; imajda tanımlı, ilk
  durum yüklenip DNS dinlenince sağlıklı; acil durum modu da sağlıklı sayılır).
- **Bağımlılık açıkları:** `make test` zinciri `govulncheck` ve `npm audit`
  çalıştırır (bkz. "Geliştirme").
- **Diğer:** `/metrics` token + IP izin listesi; DNS düğümü metrikleri yalnızca
  loopback; filtre sertifikası değişince API yeniden başlatmadan yükler.

Test: Bu compose dosyası `adfilter-h7` proje adıyla, salt okunur ve root
olmayan hâliyle sıfırdan kuruldu; servisler sağlıklı açıldı, düğüm bağlandı,
yedek alındı ve geri yüklendi. Ölçülen bellek (boşta, gerçek listelerle): DNS
226 MB, ClickHouse 296 MB, PostgreSQL 33 MB.

**Mevcut kurulumu güncelleme:** Önceki fazlarda oluşturulan volume'lar root
sahipliğindeyse PostgreSQL ve ClickHouse root olmayan kullanıcıyla
açılamayabilir. Henüz üretim verisi yoksa volume'ları silin; varsa önce yedek
alın, sonra sahipliği düzeltin (ör. `docker run --rm -v adfilter_pgdata:/d
alpine chown -R 70:70 /d`, ClickHouse için `101:101`).

## Performans (yük testi)

Tasarım hedefi: tek düğümde 5.000 sorgu/sn'de cache'li cevaplarda p99 < 5 ms ek
gecikme. `make load LOAD_LISTS=<dizin>` (gerçek listeler: 20
kategori, 7.141.489 satır; sorguların %10'u listelerden, hepsi engellendi):

| | Sorgu | p50 | p99 | p99,9 |
|---|---|---|---|---|
| Filtresiz CoreDNS | 50.000 | 62 µs | 230 µs | 505 µs |
| adfilter | 50.000 | 79 µs | 269 µs | 640 µs |
| **adfilter'ın eklediği p99** | | | **39 µs** | |

- Düğüm 7,1 milyon kayıtla 3,7 sn'de açıldı; test sürecinin canlı heap'i
  69 MB.
- Aynı yük compose'daki gerçek düğüm konteynerine (1 GB sınır, salt okunur,
  Docker köprüsü üzerinden) uygulandı: 5.000 sorgu/sn'de p50 157 µs, p99
  418 µs, p99,9 1,4 ms; 50.000 sorgudan 3'ü zaman aşımına uğradı (köprüde UDP
  kaybı). Düğüm belleği 226 MB'ta kaldı.
- Çalışan bir düğüme uygulamak için `ADFILTER_LOAD_ADDR=<host:53>`.

## REST API (özet)

`/api/v1` uçları web oturumu (çerez + `X-CSRF-Token`) veya
`Authorization: Bearer <yönetici token'ı>` ister. Okuma uçları (kurallar,
politikalar, listeler, kategoriler, simülasyon, durum, dashboard, raporlar,
sistem durumu, uyarılar) `view`; `/api/v1/logs`, oturum listesi ve kullanıcı raporu
`logs` (kullanıcı adı içeren alanlar: "Dashboard, raporlar ve e-posta"
bölümündeki KVKK tablosu);
diğerleri (ayarlar, bildirimler, düğümler, audit, dizin, tüm değişiklikler)
`manage` yetkisi ister. Hatalar `{"error": "..."}` biçiminde döner.

| Uç | Not |
|---|---|
| `POST /api/auth/login`, `GET /api/auth/sso`, `POST /api/auth/logout`, `GET /api/auth/me` | Web girişi (form, Kerberos SSO), çıkış, oturum bilgisi ve CSRF token'ı |
| `GET /api/v1/me` | İstek sahibinin adı, türü (`user`/`token`) ve yetkileri |
| `GET/PUT /api/v1/settings` | `ETag` / `If-Match` (sürüm); log saklama, engelleme sayfası, `admin_tokens_enabled`, `gelf_address`, `gelf_tls` (rol grupları burada değil) |
| `GET /api/v1/directory/groups?name=`, `/users?name=` | Güvenlik grubu / kullanıcı adından SID |
| `GET /api/v1/logs` | Ham sorgu logları; `logs` yetkisi, her arama audit'e yazılır |
| `GET/POST /api/v1/policies`, `GET/PUT/DELETE /api/v1/policies/{id}` | Kullanımdaki politika silinemez (409); `whitelist`/`blacklist` salt okunur özettir |
| `GET/POST /api/v1/lists`, `GET/PUT/DELETE /api/v1/lists/{id}` | Merkezi beyaz/kara liste. Gövde: `kind` (`allow`/`block`), `domain`, `scope` (`all`, `all_except_allowlist_only`, `policies`), `policy_ids`, `note`, `expires_at` (RFC 3339, isteğe bağlı). Aynı kapsamda tekrar 409 |
| `GET/POST /api/v1/rules`, `GET/PUT/DELETE /api/v1/rules/{id}` | Öncelik: küçük sayı önce gelir. Seçiciler `"selectors": [{"type","selector","sid"}]`; eski tek seçicili gövde (`type`, `selector`, `sid`) de kabul edilir, `selectors` verilirse bu üçü yok sayılır. Yanıttaki `type`/`selector`/`sid` temsilci seçicidir (ilk; kilitli kuralda ilk ip/subnet); her seçicinin `also_in`'i aynı seçicinin geçtiği diğer kurallardır. Zaman aralıkları `"schedules": [{"days","start","end"}]` (`[]` zamanlamayı kaldırır); eski tek nesne `"schedule"` da kabul edilir, `schedules` verilirse yok sayılır. Yanıttaki `schedule` ilk aralıktır |
| `PUT /api/v1/rules/order` | `{"ids":[...]}`; `If-Match` = `GET /rules` ETag'i (zorunlu, yoksa 428, çakışmada 409) |
| `GET/POST /api/v1/categories`, `PATCH/DELETE .../{id}` | `PATCH {"description"?, "block_response"?}` (`""` politikaya göre); yerleşik `doh-bypass` değiştirilemez |
| `GET/POST /api/v1/sources`, `PUT/DELETE /api/v1/sources/{id}` | Blocklist kaynakları (`{"kind":"ut1","category":"forums"}` veya `{"kind":"url",...}`); aralık, adres, etkinlik |
| `POST /api/v1/sources/{id}/refresh`, `.../approve` | Şimdi güncelle; onay bekleyen listeyi "yine de uygula" (audit'e yazılır) |
| `GET /api/v1/web/roles` | Web rol grupları (salt okunur; yapılandırmadan) |
| `PUT/GET /api/v1/categories/{id}/list` | Düz metin; düz/hosts/adblock biçimleri kabul edilir |
| `GET /api/v1/sessions` (`logs`), `DELETE /api/v1/sessions/{ip}` (`manage`) | Etkin politika ve nedeniyle; elle oturum düşürme. RADIUS kişilerinde `username` maskeli, `display_name` ve `person` ek alanlar |
| `POST /api/v1/sessions`, `DELETE /api/v1/sessions/{ip}` (RADIUS token'ı) | RADIUS (hotspot) oturumları; bkz. "RADIUS oturumları (hotspot)" |
| `GET /api/v1/people/{id}` (`logs`) | RADIUS kişisinin tam kullanıcı adı (T.C. kimlik no); her açma audit'e yazılır (`reveal`, `radius_person`) |
| `GET\|POST /api/heartbeat`, `POST /api/logoff` | Yönetici token'ı yerine SPNEGO (bkz. "Kimlik ve oturumlar") |
| `GET/POST /api/v1/nodes`, `DELETE /api/v1/nodes/{id}` | Düğüm token'ı oluşturma ve iptal |
| `GET /api/v1/audit?before=&limit=` | Kim, ne zaman, neyi değiştirdi (önce/sonra); log aramaları ve reddedilen log erişimleri |
| `POST /api/v1/simulate` | `{"ip","domain","username?","groups?"}` → kural, politika, neden; grup verilmezse kullanıcının grupları dizinden |
| `GET /api/v1/dashboard?range=24h\|7d\|30d\|90d` (veya `from`, `to`) | Toplamlar, seri, kategoriler, en çok engellenenler; `top_users` yalnızca `logs` |
| `GET /api/v1/reports/{categories\|groups\|domains\|users}?range=&format=csv\|json&limit=` | Raporlar; `users` için `logs` (audit) |
| `GET /api/v1/status` | Sistem durumu (düğümler, dizin, kaynaklar, ClickHouse, sertifikalar, açık uyarılar) |
| `GET /api/v1/alerts` | Süren ve son 7 günde düzelen uyarılar |
| `GET/PUT /api/v1/notify` | SMTP, uyarı ve rapor ayarları; parola dönmez (`smtp_password_set`), `smtp_password` verilmezse korunur |
| `POST /api/v1/notify/test` | `{"to"?: [...]}` test e-postası |
| `POST /api/v1/notify/report` | Zamanlanmış raporu hemen gönderir |
| `POST /v1/status` (8443, düğüm token'ı) | Düğüm durum raporu |
| `GET /metrics` (8443) | Prometheus; metrik token'ı + IP izin listesi |
