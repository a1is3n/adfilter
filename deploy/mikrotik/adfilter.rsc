# adfilter: MikroTik RouterOS v7 kuralları (7.13 veya üstü; /file/read gerekir).
#
# Ne yapar:
#   1. İstemci VLAN'larından DNS düğümleri dışındaki hedeflere giden 53/udp+tcp
#      trafiğini dst-nat ile filtre düğümüne yönlendirir (kapatmaz). DC ve
#      düğümlerin kendisi bu kuraldan muaftır. Hedef düğüm, düğümlerin DNS
#      cevabı verip vermediğine göre 30 sn'de bir seçilir (biri düşerse diğeri).
#   2. 853/tcp+udp (DoT, DoQ) dışarıya kapatılır.
#   3. Hagezi'nin DoH IP listesinden günlük güncellenen "adfilter-doh"
#      address-list'ine 443/tcp+udp kapatılır.
#
# Uygulama, kontrol ve geri alma: KURULUM.md "MikroTik". Bu betiğin oluşturduğu her
# kural "adfilter:" ile başlayan bir yoruma, her betik ve zamanlayıcı
# "adfilter-" ile başlayan bir ada sahiptir; adfilter-remove.rsc hepsini siler.
# Betik birden fazla kez çalıştırılabilir: önce eski adfilter kurallarını siler.
#
# Yalnızca aşağıdaki DEĞİŞKENLER bölümünü düzenleyin. Cihaza yazılan yorum ve
# log metinleri ASCII'dir (RouterOS UTF-8'i her yerde düzgün göstermez).

{
# ======================= DEĞİŞKENLER =======================
# İstemci VLAN arayüzleri (DHCP ile IP alan kullanıcı ağları).
:local clientIfaces {"vlan10-ofis";"vlan20-uretim";"vlan30-misafir"}
# Filtre DNS düğümlerinin IP'leri (öncelik sırasıyla).
:local dnsNodes {"10.0.0.21";"10.0.0.22"}
# Domain controller(lar): dış sorgularını filtre düğümlerine yönlendirir,
# kendisi dst-nat'tan muaftır (KURULUM.md "DC üzerinden bypass").
:local dcAddrs {"10.0.0.10"}
# İnternet çıkışı arayüz listesi (varsayılan yapılandırmada "WAN").
:local wanList "WAN"
# Düğüm sağlık denetiminde sorulan ad (düğüm AD DNS'e iletir) ve yedek ad.
:local probeName "filtre.example.internal"
# Hagezi DoH IP listesi (yalnızca IPv4).
:local dohUrl "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/ips/doh.txt"
# Güncelleme saati ve indirilen listenin en az satır sayısı (daha azsa liste
# bozuk sayılır, mevcut liste korunur).
:local dohTime "04:10:00"
:local dohMin 100
# ===========================================================

:put "adfilter: removing previous adfilter rules"
/ip firewall nat remove [find where comment~"^adfilter:"]
/ip firewall filter remove [find where comment~"^adfilter:"]
/ip firewall address-list remove [find where list~"^adfilter-" and list!="adfilter-doh"]
/interface list member remove [find where list="adfilter-clients"]
/interface list remove [find where name="adfilter-clients"]
/system scheduler remove [find where name~"^adfilter-"]
/system script remove [find where name~"^adfilter-"]

# ---- listeler ----
/interface list add name=adfilter-clients comment="adfilter: client VLANs"
:foreach i in=$clientIfaces do={
    /interface list member add list=adfilter-clients interface=$i comment="adfilter: client"
}
:foreach a in=$dnsNodes do={
    /ip firewall address-list add list=adfilter-dns-nodes address=$a comment="adfilter: DNS node"
    /ip firewall address-list add list=adfilter-exempt address=$a comment="adfilter: DNS node (exempt)"
}
:foreach a in=$dcAddrs do={
    /ip firewall address-list add list=adfilter-exempt address=$a comment="adfilter: DC (exempt)"
}

# ---- 1. DNS yönlendirme (dst-nat) ----
# Hedef başlangıçta ilk düğümdür; adfilter-dns-failover betiği gerektiğinde değiştirir.
:local target ($dnsNodes->0)
:local natFirst [/ip firewall nat find where chain=dstnat]
:foreach proto in={"udp";"tcp"} do={
    :if ([:len $natFirst] > 0) do={
        /ip firewall nat add chain=dstnat in-interface-list=adfilter-clients protocol=$proto dst-port=53 \
            src-address-list=!adfilter-exempt dst-address-list=!adfilter-dns-nodes \
            action=dst-nat to-addresses=$target to-ports=53 place-before=($natFirst->0) \
            comment=("adfilter: DNS redirect " . $proto)
    } else={
        /ip firewall nat add chain=dstnat in-interface-list=adfilter-clients protocol=$proto dst-port=53 \
            src-address-list=!adfilter-exempt dst-address-list=!adfilter-dns-nodes \
            action=dst-nat to-addresses=$target to-ports=53 \
            comment=("adfilter: DNS redirect " . $proto)
    }
}

# ---- 2. DoT/DoQ (853) ve 3. DoH (443, adfilter-doh) ----
# Kurallar forward zincirinin en başına eklenir (sıra korunur).
:local fwFirst [/ip firewall filter find where chain=forward]
:local rules {{"tcp";"853";"";"tcp-reset";"adfilter: DoT blocked (853/tcp)"};{"udp";"853";"";"";"adfilter: DoQ blocked (853/udp)"};{"tcp";"443";"adfilter-doh";"tcp-reset";"adfilter: DoH blocked (443/tcp)"};{"udp";"443";"adfilter-doh";"";"adfilter: DoH/HTTP3 blocked (443/udp)"}}
:foreach r in=$rules do={
    :local proto ($r->0)
    :local port ($r->1)
    :local dstList ($r->2)
    :local reset ($r->3)
    :local cmt ($r->4)
    :local id [/ip firewall filter add chain=forward protocol=$proto dst-port=$port out-interface-list=$wanList \
        src-address-list=!adfilter-exempt action=drop comment=$cmt]
    :if ($dstList != "") do={ /ip firewall filter set $id dst-address-list=$dstList }
    :if ($reset != "") do={ /ip firewall filter set $id action=reject reject-with=$reset }
    :if ([:len $fwFirst] > 0) do={ /ip firewall filter move $id destination=($fwFirst->0) }
}

# ---- DoH listesi güncelleme betiği ----
# Liste önce adfilter-doh-new'a yazılır; en az dohMin geçerli adres varsa
# eskisinin yerini alır. İndirme başarısızsa mevcut liste korunur.
/system script add name=adfilter-doh-update policy=ftp,read,write,test comment="adfilter: DoH IP list update" source=(":local url \"" . $dohUrl . "\"\r\n:local min " . $dohMin . "\r\n" . \
":local file \"adfilter-doh.txt\"\r\n\
:do { /tool fetch url=\$url dst-path=\$file mode=https check-certificate=yes } on-error={ :log warning \"adfilter: DoH list download failed, keeping current list\"; :error \"fetch\" }\r\n\
:delay 2s\r\n\
/ip firewall address-list remove [find where list=\"adfilter-doh-new\"]\r\n\
:local size [/file get [find where name=\$file] size]\r\n\
:local off 0\r\n:local rest \"\"\r\n:local n 0\r\n\
:while (\$off < \$size) do={\r\n\
  :local chunk ([/file read file=\$file offset=\$off chunk-size=32768 as-value]->\"data\")\r\n\
  :set off (\$off + 32768)\r\n\
  :local buf (\$rest . \$chunk)\r\n\
  :set rest \"\"\r\n\
  :local start 0\r\n\
  :local nl [:find \$buf \"\\n\" (\$start - 1)]\r\n\
  :while ([:typeof \$nl] = \"num\") do={\r\n\
    :local line [:pick \$buf \$start \$nl]\r\n\
    :if ([:typeof [:toip \$line]] = \"ip\") do={ :do { /ip firewall address-list add list=adfilter-doh-new address=\$line comment=\"adfilter: DoH\" } on-error={}; :set n (\$n + 1) }\r\n\
    :set start (\$nl + 1)\r\n\
    :set nl [:find \$buf \"\\n\" (\$start - 1)]\r\n\
  }\r\n\
  :set rest [:pick \$buf \$start [:len \$buf]]\r\n\
}\r\n\
:if ([:typeof [:toip \$rest]] = \"ip\") do={ :do { /ip firewall address-list add list=adfilter-doh-new address=\$rest comment=\"adfilter: DoH\" } on-error={}; :set n (\$n + 1) }\r\n\
/file remove [find where name=\$file]\r\n\
:if (\$n < \$min) do={\r\n\
  /ip firewall address-list remove [find where list=\"adfilter-doh-new\"]\r\n\
  :log warning (\"adfilter: DoH list has only \" . \$n . \" addresses, keeping current list\")\r\n\
  :error \"short list\"\r\n\
}\r\n\
/ip firewall address-list remove [find where list=\"adfilter-doh\"]\r\n\
/ip firewall address-list set [find where list=\"adfilter-doh-new\"] list=adfilter-doh\r\n\
:log info (\"adfilter: DoH list updated (\" . \$n . \" addresses)\")\r\n")

# ---- düğüm seçimi (failover) betiği ----
# Düğümlere sırayla bir DNS sorusu sorar; ilk cevap veren düğüm dst-nat hedefi olur.
:local nodeList ""
:foreach a in=$dnsNodes do={
    :if ($nodeList != "") do={ :set nodeList ($nodeList . ";") }
    :set nodeList ($nodeList . "\"" . $a . "\"")
}
/system script add name=adfilter-dns-failover policy=read,write,test comment="adfilter: DNS node failover" source=(":local nodes {" . $nodeList . "}\r\n:local probe \"" . $probeName . "\"\r\n\
:local cur [/ip firewall nat get [:pick [/ip firewall nat find where comment~\"^adfilter: DNS redirect\"] 0] to-addresses]\r\n\
:local pick \"\"\r\n\
:foreach a in=\$nodes do={\r\n\
  :if (\$pick = \"\") do={\r\n\
    :do { :resolve domain-name=\$probe server=\$a; :set pick \$a } on-error={\r\n\
      :do { :resolve domain-name=\"example.com\" server=\$a; :set pick \$a } on-error={}\r\n\
    }\r\n\
  }\r\n\
}\r\n\
:if (\$pick = \"\") do={ :log error \"adfilter: no DNS node answers\"; :error \"no node\" }\r\n\
:if (\$pick != \$cur) do={\r\n\
  /ip firewall nat set [find where comment~\"^adfilter: DNS redirect\"] to-addresses=\$pick\r\n\
  :log warning (\"adfilter: DNS redirect target \" . \$cur . \" -> \" . \$pick)\r\n\
}\r\n")

# ---- zamanlayıcılar ----
/system scheduler add name=adfilter-doh-update start-time=$dohTime interval=1d on-event=adfilter-doh-update \
    policy=ftp,read,write,test comment="adfilter: DoH list daily"
/system scheduler add name=adfilter-doh-boot start-time=startup on-event=":delay 60s; /system script run adfilter-doh-update" \
    policy=ftp,read,write,test comment="adfilter: DoH list at boot"
/system scheduler add name=adfilter-dns-failover start-time=startup interval=30s on-event=adfilter-dns-failover \
    policy=read,write,test comment="adfilter: DNS node failover"

:put "adfilter: downloading DoH list"
:do { /system script run adfilter-doh-update } on-error={ :put "adfilter: DoH list download failed now; the daily scheduler will retry" }
:put ("adfilter: done. adfilter-doh: " . [:len [/ip firewall address-list find where list="adfilter-doh"]] . " addresses")
}
