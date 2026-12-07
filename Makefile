GO_IMAGE ?= golang:1.27.4
# Node ve npm paketleri en az iki hafta önce yayımlanmış sürümlere sabitlenir.
NODE_IMAGE ?= node:24.21.0-bookworm-slim
NPM_BEFORE ?= 2026-11-09
# govulncheck da en az iki hafta önce yayımlanmış sürüme sabitlenir (v1.8.0: 2026-09-08).
GOVULNCHECK_VERSION ?= v1.8.0
TEST_NET = adfilter-test
TEST_PG = adfilter-test-pg
TEST_DB_URL = postgres://postgres:test@$(TEST_PG):5432/postgres?sslmode=disable
TEST_AD = adfilter-test-ad
TEST_CH = adfilter-test-ch
# Konteyner host kullanıcısıyla çalışır; modül ve derleme cache'i kalıcı volume'larda tutulur.
DOCKER_GO = docker run --rm -u $(shell id -u):$(shell id -g) \
	-v $(CURDIR):/src -w /src --network $(TEST_NET) -e ADFILTER_TEST_DATABASE_URL=$(TEST_DB_URL) \
	-v $(TEST_AD):/ad:ro -e ADFILTER_TEST_AD_DIR=/ad \
	-v $(TEST_CH):/ch:ro -e ADFILTER_TEST_CH_DIR=/ch -e ADFILTER_TEST_CH_URL=https://clickhouse:9443 \
	-v adfilter-gocache:/cache -e GOMODCACHE=/cache/mod -e GOCACHE=/cache/build -e HOME=/tmp \
	$(GO_IMAGE)
DOCKER_GO_LOAD = $(if $(LOAD_LISTS),$(subst --network,-v $(abspath $(LOAD_LISTS)):/lists:ro -e ADFILTER_LOAD_LISTS=/lists --network,$(DOCKER_GO)),$(DOCKER_GO))

.PHONY: memtest test test-go test-web vuln ui-audit testdb testdb-stop testad testad-stop testch testch-stop ui ui-lock vet build bench tidy load image generate
# Test zinciri: Go testleri (-race), Go bağımlılıklarında bilinen açıklar
# (govulncheck; kodun çağırdığı açık varsa başarısız) ve arayüz paketlerinde
# bilinen açıklar (npm audit, orta ve üstü). İkisi de ağ erişimi ister.
# test-web: arayüzün saf mantık testleri (node --test, ek paket yok).
test: test-go test-web vuln ui-audit
test-go: testdb testad testch
	$(DOCKER_GO) go test -race -count=1 ./...
vuln: testdb
	$(DOCKER_GO) go run golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION) ./...

# Testler için geçici PostgreSQL (veri tmpfs'te; durdurulunca silinir).
testdb:
	@docker network inspect $(TEST_NET) >/dev/null 2>&1 || docker network create $(TEST_NET) >/dev/null
	@docker start $(TEST_PG) >/dev/null 2>&1 || docker run -d --name $(TEST_PG) --network $(TEST_NET) \
		-e POSTGRES_PASSWORD=test --tmpfs /var/lib/postgresql/data postgres:17-alpine >/dev/null
	@for i in $$(seq 1 30); do docker exec $(TEST_PG) pg_isready -U postgres -q && break; sleep 1; done
testdb-stop:
	-docker rm -f $(TEST_PG)

# Kerberos/LDAP testleri için Samba AD DC (Debian paketi; test/samba). Konteyner
# her açılışta sıfırdan kurulur (~30 sn); çalışıyorsa yeniden kullanılır.
# Keytab, CA ve test SID'leri $(TEST_AD) volume'unda testlere salt okunur verilir.
testad:
	@docker network inspect $(TEST_NET) >/dev/null 2>&1 || docker network create $(TEST_NET) >/dev/null
	@docker build -q -t adfilter-test-ad:dev test/samba >/dev/null
	@docker start $(TEST_AD) >/dev/null 2>&1 || docker run -d --name $(TEST_AD) --cap-add SYS_ADMIN \
		--network $(TEST_NET) --hostname dc1 --network-alias dc1.example.internal \
		-v $(TEST_AD):/out adfilter-test-ad:dev >/dev/null
	@for i in $$(seq 1 120); do docker exec $(TEST_AD) bash -c 'test -f /out/ready && echo >/dev/tcp/127.0.0.1/636' 2>/dev/null && break; sleep 1; done
	@docker exec $(TEST_AD) test -f /out/ready || (docker logs $(TEST_AD) | tail -20; exit 1)
testad-stop:
	-docker rm -f $(TEST_AD)

# Loglama testleri için ClickHouse (deploy/clickhouse yapılandırmasıyla; veri
# tmpfs'te). Geçici CA ve test parolaları $(TEST_CH) volume'unda testlere verilir.
testch:
	@docker network inspect $(TEST_NET) >/dev/null 2>&1 || docker network create $(TEST_NET) >/dev/null
	@docker build -q -f test/clickhouse/Dockerfile -t adfilter-test-ch:dev . >/dev/null
	@docker start $(TEST_CH) >/dev/null 2>&1 || docker run -d --name $(TEST_CH) --network $(TEST_NET) \
		--network-alias clickhouse --tmpfs /var/lib/clickhouse:uid=101,gid=101 --ulimit nofile=262144:262144 \
		-v $(TEST_CH):/out adfilter-test-ch:dev >/dev/null
	@for i in $$(seq 1 60); do docker exec $(TEST_CH) wget -q -O /dev/null --no-check-certificate https://127.0.0.1:9443/ping 2>/dev/null && break; sleep 1; done
	@docker exec $(TEST_CH) wget -q -O /dev/null --no-check-certificate https://127.0.0.1:9443/ping || (docker logs $(TEST_CH) | tail -20; exit 1)
testch-stop:
	-docker rm -f $(TEST_CH)
vet: testdb
	$(DOCKER_GO) go vet ./...
build: testdb
	$(DOCKER_GO) go build ./...
bench: testdb
	$(DOCKER_GO) go test -run=^$$ -bench=. -benchmem ./...
tidy: testdb
	$(DOCKER_GO) go mod tidy
# Kategori indeksinin bellek ve arama ölçümü (MEMTEST domain, varsayılan 6 milyon).
MEMTEST ?= 6000000
memtest: testdb
	$(DOCKER_GO) sh -c 'ADFILTER_MEMTEST=$(MEMTEST) go test -count=1 -v -run TestIndexMemory ./internal/domain/'
# Yük testi (5.000 sorgu/sn). LOAD_LISTS=<dizin> gerçek kategori listeleriyle
# (<kategori>.txt) çalıştırır.
LOAD_LISTS ?=
load: testdb
	$(DOCKER_GO_LOAD) sh -c 'ADFILTER_LOAD=1 go test -count=1 -v -run "TestLoad$$" ./plugin/adfilter/'
# Web arayüzü (web/ -> web/dist). npm ci kilit dosyasına birebir uyar.
DOCKER_NODE = docker run --rm -u $(shell id -u):$(shell id -g) -v $(CURDIR)/web:/web -w /web \
	-v adfilter-npmcache:/npm -e npm_config_cache=/npm -e HOME=/tmp $(NODE_IMAGE)
ui:
	$(DOCKER_NODE) sh -c 'npm ci && npm run build'
test-web:
	$(DOCKER_NODE) node --test 'src/**/*.test.ts'
ui-audit:
	$(DOCKER_NODE) npm audit --audit-level=moderate
# package-lock.json'u yeniden üretir; dolaylı bağımlılıklar da NPM_BEFORE
# tarihinde yayımlanmış sürümlerle sınırlanır.
ui-lock:
	$(DOCKER_NODE) sh -c 'rm -rf node_modules package-lock.json && npm install --before=$(NPM_BEFORE)'

image:
	docker build -f Dockerfile.dns -t adfilter-dns:dev .
	docker build -f Dockerfile.api -t adfilter-api:dev .
generate:
	docker build -q --build-arg GO_IMAGE=$(GO_IMAGE) -t adfilter-tools:dev tools >/dev/null
	docker run --rm -u $(shell id -u):$(shell id -g) -v $(CURDIR):/src -w /src adfilter-tools:dev sh -c '\
		protoc -I proto --go_out=. --go_opt=module=github.com/a1is3n/adfilter \
			--go-grpc_out=. --go-grpc_opt=module=github.com/a1is3n/adfilter \
			proto/adfilter/v1/state.proto && sqlc generate'
