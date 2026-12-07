# adfilter: MikroTik kurallarını geri alır. adfilter.rsc'nin eklediği her şeyi
# (yorumu "adfilter:" ile başlayan NAT/filtre kuralları ve address-list
# girdileri, adfilter-clients arayüz listesi, adfilter-* betik ve
# zamanlayıcılar) siler; başka kurala dokunmaz. KURULUM.md "MikroTik", "Geri alma" paragrafı.

{
/system scheduler remove [find where name~"^adfilter-"]
/system script remove [find where name~"^adfilter-"]
/ip firewall nat remove [find where comment~"^adfilter:"]
/ip firewall filter remove [find where comment~"^adfilter:"]
/ip firewall address-list remove [find where list~"^adfilter-"]
/interface list member remove [find where list="adfilter-clients"]
/interface list remove [find where name="adfilter-clients"]
/file remove [find where name="adfilter-doh.txt"]
:put "adfilter: removed"
}
