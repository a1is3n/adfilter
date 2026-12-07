// node --test; make test-web.
import { test } from "node:test";
import assert from "node:assert/strict";
import { clientAddr, personText, rowCategories, selectorText } from "./format.ts";

test("seçici metni: IP büyük harf kalır (ıp değil)", () => {
  assert.equal(selectorText("ip:10.1.2.3"), "IP 10.1.2.3");
  assert.equal(selectorText("group:Destek_Bilgi"), "grup Destek_Bilgi");
  assert.equal(selectorText("user:ahmet"), "kullanıcı ahmet");
  assert.equal(selectorText("subnet:10.0.5.0/24"), "subnet 10.0.5.0/24");
});

test("istemci adresi: port ve protokol", () => {
  assert.equal(clientAddr({ client_ip: "10.1.2.3", src_port: 51234, proto: "udp" }), "10.1.2.3:51234 (udp)");
  assert.equal(clientAddr({ client_ip: "2001:db8::1", src_port: 53000, proto: "tcp" }), "[2001:db8::1]:53000 (tcp)");
  assert.equal(clientAddr({ client_ip: "10.1.2.3", src_port: 0, proto: "" }), "10.1.2.3");
});

test("log kategori hücresi: izinli satırda adın kategorileri", () => {
  assert.deepEqual(rowCategories({ action: "allow", category: "", categories: ["ads", "news"] }), { main: "", extra: ["ads", "news"], more: 0 });
  assert.deepEqual(rowCategories({ action: "allow", category: "", categories: ["a", "b", "c", "d", "e"] }), {
    main: "",
    extra: ["a", "b", "c"],
    more: 2,
  });
  // Engelde engelleyen kategori başta, diğerleri ikincil; tekrar edilmez.
  assert.deepEqual(rowCategories({ action: "block", category: "social", categories: ["news", "social"] }), {
    main: "social",
    extra: ["news"],
    more: 0,
  });
  assert.deepEqual(rowCategories({ action: "block", category: "not-allowlisted", categories: null }), {
    main: "not-allowlisted",
    extra: [],
    more: 0,
  });
  // Eski satır (categories yok).
  assert.deepEqual(rowCategories({ action: "allow", category: "" }), { main: "", extra: [], more: 0 });
});

test("kişi gösterimi: RADIUS kişisinde ad soyad ve maskeli kullanıcı adı", () => {
  assert.equal(personText({ username: "*******1234", display_name: "Ayşe Yılmaz" }), "Ayşe Yılmaz (*******1234)");
  assert.equal(personText({ username: "**2345" }), "**2345");
  assert.equal(personText({ username: "ahmet.kaya", display_name: "" }), "ahmet.kaya");
  assert.equal(personText({}), "");
});
