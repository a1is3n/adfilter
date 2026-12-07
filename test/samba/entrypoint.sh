#!/bin/bash
# Test DC'sini kurar ve çalıştırır. Çıktılar (keytab, CA, ortam dosyası) /out
# altına yazılır; testler bu dizini salt okunur bağlar. Her açılışta sıfırdan
# kurulur.
set -euo pipefail

REALM=${REALM:-EXAMPLE.INTERNAL}
DOMAIN=${DOMAIN:-EXAMPLE}
DC_HOST=${DC_HOST:-dc1}
FILTER_FQDN=${FILTER_FQDN:-filtre.example.internal}
PASS=${TEST_PASSWORD:-Test.Parola.2026}
STRONG_AUTH=${STRONG_AUTH:-}   # boş => Samba varsayılanı
OUT=/out
realm_lc=${REALM,,}
base_dn=DC=${realm_lc//./,DC=}
dc_fqdn=$DC_HOST.$realm_lc

rm -rf /var/lib/samba/* /etc/samba/smb.conf "$OUT"/*
mkdir -p /var/lib/samba/private "$OUT"

opts=(--option="dns forwarder = 127.0.0.11")
[ -n "$STRONG_AUTH" ] && opts+=(--option="ldap server require strong auth = $STRONG_AUTH")
samba-tool domain provision --realm="$REALM" --domain="$DOMAIN" --server-role=dc \
    --dns-backend=SAMBA_INTERNAL --adminpass="$PASS" --host-name="$DC_HOST" \
    --use-rfc2307 "${opts[@]}" >/var/log/provision.log
cp /var/lib/samba/private/krb5.conf /etc/krb5.conf

# İç CA ve DC'nin LDAPS sertifikası (KURULUM.md'deki openssl adımlarının aynısı).
tls=/var/lib/samba/private/tls-ca
mkdir -p "$tls" && cd "$tls"
openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj "/CN=Test Ic CA" \
    -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign \
    -keyout ca.key -out ca.pem 2>/dev/null
openssl req -newkey rsa:2048 -nodes -subj "/CN=$dc_fqdn" -keyout dc.key -out dc.csr 2>/dev/null
openssl x509 -req -in dc.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 30 \
    -extfile <(printf 'subjectAltName=DNS:%s\nextendedKeyUsage=serverAuth\nkeyUsage=critical,digitalSignature,keyEncipherment\n' "$dc_fqdn") \
    -out dc.pem 2>/dev/null
chmod 600 dc.key
sed -i "/\[global\]/a\\
	tls enabled = yes\\
	tls keyfile = $tls/dc.key\\
	tls certfile = $tls/dc.pem\\
	tls cafile = $tls/ca.pem" /etc/samba/smb.conf
cp ca.pem "$OUT/ca.pem"

# Servis hesabı, SPN, yalnızca AES ve keytab.
samba-tool user create svc_adfilter "$PASS.svc" --description="adfilter servis hesabi" >/dev/null
samba-tool user setexpiry svc_adfilter --noexpiry >/dev/null
samba-tool spn add "HTTP/$FILTER_FQDN" svc_adfilter
ldbmodify -H /var/lib/samba/private/sam.ldb >/dev/null <<EOF
dn: CN=svc_adfilter,CN=Users,$base_dn
changetype: modify
replace: msDS-SupportedEncryptionTypes
msDS-SupportedEncryptionTypes: 24
EOF
samba-tool domain exportkeytab "$OUT/adfilter.keytab" --principal="HTTP/$FILTER_FQDN"
samba-tool domain exportkeytab "$OUT/adfilter.keytab" --principal=svc_adfilter

# Test kullanıcıları ve gruplar:
#   ahmet  -> Muhasebe; ayrıca Duyurular (dağıtım grubu, tokenGroups'ta görünmemeli)
#   veli -> Yazilim -> Teknik (iç içe)
#   PC01$ makine hesabı
for u in ahmet veli; do samba-tool user create "$u" "$PASS" >/dev/null; done
samba-tool group add Muhasebe >/dev/null
samba-tool group add Teknik >/dev/null
samba-tool group add Yazilim >/dev/null
samba-tool group add Duyurular --group-type=Distribution >/dev/null
samba-tool group addmembers Muhasebe ahmet >/dev/null
samba-tool group addmembers Duyurular ahmet >/dev/null
samba-tool group addmembers Yazilim veli >/dev/null
samba-tool group addmembers Teknik Yazilim >/dev/null
samba-tool computer create PC01 >/dev/null
samba-tool user setpassword 'PC01$' --newpassword="$PASS" >/dev/null

# Web arayüzü rolleri:
#   yonetici -> DNSFilter-Admins ve DNSFilter-LogViewers (iç içe: BT-Yonetim)
#   izleyici -> DNSFilter-Viewers;  denetci -> DNSFilter-LogViewers
#   kilit    -> hesap kilitleme eşiği 3 olan PSO (domain varsayılanı 0 kalır)
for u in yonetici izleyici denetci kilit; do samba-tool user create "$u" "$PASS" >/dev/null; done
samba-tool user create gecici "$PASS" --given-name=Gecici --surname=Kullanici >/dev/null
for g in DNSFilter-Admins DNSFilter-Viewers DNSFilter-LogViewers BT-Yonetim; do samba-tool group add "$g" >/dev/null; done
samba-tool group addmembers BT-Yonetim yonetici >/dev/null
samba-tool group addmembers DNSFilter-Admins BT-Yonetim,gecici >/dev/null
samba-tool group addmembers DNSFilter-LogViewers yonetici,denetci >/dev/null
samba-tool group addmembers DNSFilter-Viewers izleyici >/dev/null
samba-tool domain passwordsettings pso create kilit-pso 1 --account-lockout-threshold=3 \
    --reset-account-lockout-after=30 --account-lockout-duration=30 >/dev/null
samba-tool domain passwordsettings pso apply kilit-pso kilit >/dev/null
chmod 644 "$OUT"/*.keytab

sid() { samba-tool "$1" show "$2" --attributes=objectSid | sed -n 's/^objectSid: //p'; }
cat >"$OUT/env" <<EOF
REALM=$REALM
DOMAIN=$DOMAIN
BASE_DN=$base_dn
DC_FQDN=$dc_fqdn
FILTER_FQDN=$FILTER_FQDN
PASSWORD=$PASS
SID_AHMET=$(sid user ahmet)
SID_VELI=$(sid user veli)
SID_MUHASEBE=$(sid group Muhasebe)
SID_YAZILIM=$(sid group Yazilim)
SID_TEKNIK=$(sid group Teknik)
SID_DUYURULAR=$(sid group Duyurular)
SID_DNSFILTER-ADMINS=$(sid group DNSFilter-Admins)
SID_DNSFILTER-VIEWERS=$(sid group DNSFilter-Viewers)
SID_DNSFILTER-LOGVIEWERS=$(sid group DNSFilter-LogViewers)
EOF
touch "$OUT/ready"
echo "DC hazır: $dc_fqdn ($REALM)"
exec samba -i --debug-stdout -d 1
