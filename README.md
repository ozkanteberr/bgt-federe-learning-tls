# FedIDS — Şifreli İletişim Kullanan Federe Öğrenme Tabanlı Saldırı Tespiti

KTÜ Bilgisayar Güvenliği Temelleri dönem ödevi. CICIoT2023 ortak veri paketi üzerinde ikili (Normal / Saldırı) MLP saldırı tespiti:

- **E1** merkezi eğitim,
- **E2–E7** Flower 1.44.0 ile 1 SuperLink + 4 SuperNode federe eğitim (her biri ayrı Docker konteyneri),
- TLS 1.3 (kendi CA'mız) ve CLI ile yönetilen **SuperNode kimlik doğrulaması** (EC P-384 anahtar çiftleri),
- 1 numaralı istemcide **label-flipping zehirleme** (%30/%60/%100) ve **savunma** (koordinat medyanı, tur medyanı normuna göre kırpma),
- ek olarak **E7**: aynı kötü niyetli istemci %100 çevirmeye ek olarak güncellemesini istemci sayısı kadar büyütür (model değiştirme saldırısı); FedAvg / medyan / kırpma karşılaştırılır.

Sonuç tabloları: [`results/summary.md`](results/summary.md) · şekiller: `results/figures/` · güvenlik kanıtları: `evidence/`.

## Gereksinimler

| | Sürüm (bu çalışmada) |
|---|---|
| Python | 3.12 (3.11–3.12) |
| Docker Desktop / Engine + Compose v2 | 29.1 |
| Paketler | `requirements.lock` (flwr 1.44.0, torch 2.9.1 CPU, numpy, pandas, scikit-learn, matplotlib) |

Donanım ve yazılım dökümü: `python -m fedids.env_info` → `results/env_info.txt`. GPU gerekmez.

## Sıfırdan kurulum

Komutlar proje kökünden çalıştırılır (Windows PowerShell örnekleri; Linux/macOS'ta `.venv/bin/...`).

```powershell
py -3.12 -m venv .venv
.venv\Scripts\python -m pip install -r requirements.lock
.venv\Scripts\python -m pip install -e ".[dev]" --no-deps
.venv\Scripts\python -m pytest
```

### 1. Veri paketi

Hocanın paketi `data/raw/FL_TLS_Ortak_Veri_v1/` altına konur (değiştirilmez, repoda yoktur). Başka bir paket proje klasörünün içine konur ve `config/common.yaml` içindeki `data_package` yolu değiştirilir; istemci dosyaları, SuperLink'in val/test dosyaları ve merkezi eğitim bu yolu izler. Ardından aşağıdaki bölüştürme komutu yeniden çalıştırılır (unutulursa eğitim başlamadan hata verir) ve eski sonuçların atlanmaması için `results_dir` de değiştirilir ya da `--force` kullanılır. Özellik listesi, ölçekleme parametreleri, istemci numaraları, Non-IID oranları, zehirleme oranları ve seed'ler **yalnızca** paketteki `ortak_yapilandirma.json` dosyasından okunur; kodda veri setine özgü sabit yoktur.

```powershell
.venv\Scripts\python -m fedids.data.partition
```

SHA-256 bütünlüğünü doğrular. Yalnızca `train` istemcilere bölünür (IID ve Non-IID, her seed için): `data/processed/client_<id>/seed_<seed>/{iid,noniid}.npz`. Bölüşüm tablosu `results/partitions.csv`'ye yazılır. Val/test yalnızca sunucuda kalır.

### 2. Sertifikalar ve düğüm anahtarları

```powershell
.venv\Scripts\python -m fedids.security.certs
.venv\Scripts\python -m fedids.security.node_keys
.venv\Scripts\python -m fedids.security.admin_token
```

`certs` şunları üretir:
- `certificates/`: kök CA ile SuperLink sertifikası (SAN: `superlink`, `localhost`, `127.0.0.1`);
- negatif testler için `rogue/` (güvenilmeyen CA) ve `wrong_host/` (yanlış ad) sertifikaları.

`node_keys` her istemci için EC SECP384R1 anahtar çifti üretir, ayrıca kayıt edilmeyecek bir fazladan düğüm ekler: `keys/node_<id>`, `keys/node_<id>.pub`.

`admin_token` rastgele bir yönetici anahtarı üretir. Anahtar `keys/admin.token` dosyasından yalnızca SuperLink'e bağlanır; `flwr` CLI ise `.flwr/credentials.yaml` dosyasından okur ve yalnızca `127.0.0.1:8000` adresine gönderir.

Bu klasörler `.gitignore`'dadır; **özel anahtar, yönetici anahtarı ve sertifika repoya girmez**.

### 3. Docker imajı ve CLI bağlantısı

```powershell
docker compose -f docker/compose.yml build superlink
```

Host'taki `flwr` CLI, `.flwr/config.toml` dosyasını kullanır (`FLWR_HOME=.flwr`). Bu dosya repoda yoktur; `root-certificates` değerine kendi mutlak yolunuzu yazın:

```toml
[superlink]
default = "local"

[superlink.local]
address = "localhost:8000"
insecure = true

[superlink.tls]
address = "127.0.0.1:8000"
root-certificates = "C:/.../bgt-donem-odevi/certificates/ca.crt"
```

Yönetici anahtarı adrese göre saklanır. Şifresiz `local` bağlantısı bu yüzden bilerek başka bir adla (`localhost`) yazılır: anahtar şifresiz bağlantıdan hiç gönderilmez.

## Deneyleri çalıştırma

**E1, merkezi eğitim** (seed 42, 43 ve 44; `--seeds` verilmezse yalnızca JSON'daki seed 42 çalışır):

```powershell
.venv\Scripts\python -m fedids.centralized --seeds 42 43 44
.venv\Scripts\python -m fedids.summary results/E1
```

**E2–E7, federe eğitim.** Yürütücü her koşuyu temiz bir dağıtımla başlatır:
1. `down -v` ile yeni SuperLink durumu oluşturur;
2. SuperLink'i başlatır;
3. TLS modunda her istemcinin açık anahtarını `flwr supernode register` ile kaydeder;
4. SuperNode'ları başlatır ve hepsi online olana kadar bekler;
5. `flwr run`'ı çalıştırır;
6. logları kaydeder ve dağıtımı kapatır.

```powershell
.venv\Scripts\python -m fedids.runner all --capture E2 E3
.venv\Scripts\python -m fedids.runner E7
.venv\Scripts\python -m fedids.runner E5 --seeds 42 --only flip30
.venv\Scripts\python -m fedids.runner E3 --rounds 2 --output-dir results/_smoke
.venv\Scripts\python -m fedids.runner all --dry-run
```

Satırlar sırasıyla:
- E2–E7 × seed 42/43/44 (51 koşu, ~2,5 saat); E2 ve E3 trafiği yakalanır.
- Yalnızca ek E7 deneyi (9 koşu).
- Tek bir koşu.
- Hızlı deneme.
- Yalnızca koşu planını listeler.

| Deney | Dağıtım | İletişim | Zehirleme | Birleştirme | Koşu adları |
|---|---|---|---|---|---|
| E2 | IID | şifresiz (`--insecure`, yalnızca izole ağ) | — | FedAvg | `iid` |
| E3 | IID | TLS + SuperNode auth | — | FedAvg | `iid` |
| E4 | Non-IID (%20/40/60/80 normal) | TLS + auth | — | FedAvg | `noniid` |
| E5 | IID | TLS + auth | istemci 1: %30/60/100 | FedAvg | `flip30`, `flip60`, `flip100` |
| E6 | IID | TLS + auth | temiz + 3 oran | medyan / kırpma | `median_clean`, `median_flip30`, …, `clip_flip100` |
| E7 (ek) | IID | TLS + auth | istemci 1: %100 + güncelleme ×4 | FedAvg / medyan / kırpma | `fedavg_flip100_x4`, `median_flip100_x4`, `clip_flip100_x4` |

Her koşunun çıktısı `results/<deney>/<koşu>/seed_<seed>/` klasörüne yazılır:

| Dosya | İçerik |
|---|---|
| `metrics.json` | son tur val/test metrikleri ve süre |
| `history.csv` | tur 0–10 val ve test metrikleri |
| `initial_model.pt`, `rounds/round_XX.pt`, `model.pt` | başlangıç ağırlıkları, her turdan sonraki ortak model, son model (git dışında) |
| `update_norms.csv` | her tur ve her istemci için güncelleme L2 normu |
| `clip_thresholds.csv` | kırpma eşiği (yalnızca kırpma koşularında) |
| `round_metrics.png`, `round_loss.png`, `confusion_matrix.png` | grafikler |
| `runner.json` | süre ve trafik özeti |
| `compose.log` | tüm konteyner logları |

Aynı seed, aynı istemci bölüşümünü, başlangıç ağırlıklarını (E1 ile aynı) ve çevrilecek etiketleri kullanır. Bu yüzden temiz, zehirli ve savunmalı koşular birebir karşılaştırılabilir.

**Sonuçları derlemek:**

```powershell
.venv\Scripts\python -m fedids.report
```

Ürettiği dosyalar:
- `results/summary.md` ve `summary_all.csv`: ortalama ± örneklem std;
- `comparisons.csv`: aynı seed'ler arasında eşleştirilmiş fark ve paired t-test;
- `traffic.csv`: dört istemci ile SuperLink arasındaki bayt ve paket sayısı, süre (konteyner içi trafik ayrı sütunda);
- `results/figures/` altında `learning_curves.png`, `poisoning_defense.png`, `update_norms.png`, `boosting_attack.png` (E7) ve `confusion_matrices.png`.

## Güvenlik testleri

**Kimlik doğrulama ve TLS** (4 pozitif + negatif testler, temiz bir dağıtımda):

```powershell
.venv\Scripts\python -m fedids.security.auth_suite
```

Sonuçlar `evidence/auth/` altına yazılır:
- `suite.json`: her test için beklenen, gözlenen hata satırı ve `server_evidence` (SuperLink günlüğündeki karşılığı; sunucunun reddettiği testlerde boşsa test başarısız sayılır);
- test başına `.log`: istemci çıktısı ve test başladıktan sonra SuperLink günlüğüne eklenen satırlar;
- `registered_nodes_superlink.log`, `supernode_list.json`, `forged_requests.json`, `management_requests.json`.

TLS kanıtları `evidence/tls/` altındadır: `tls_report.json` (sertifika alanları, SAN, parmak izi, el sıkışması sonuçları), `openssl x509 -text` dökümleri ve `openssl_verify.txt`. Bunlar yalnızca açık sertifikalardır.

| Tür | Test | Beklenen (istemci) | Sunucu günlüğü |
|---|---|---|---|
| Pozitif ×4 | Kayıtlı `node_1..4` | Kabul edilir, `online` | `activate-node` HTTP 200 ×4 |
| Negatif | Kayıtsız `node_5` | `[code: 2004] Failed to activate SuperNode` | `ApiError:2004`, HTTP 412 |
| Negatif | Yönetici anahtarı olmayan `node_5`, istemci ağından (`admin_probe`): kendini kaydetme, tahmini anahtarla kaydetme, istemci silme, düğüm listeleme, eğitim başlatma, ServerApp görevini alma | HTTP 401; ServerApp görevi için 403 | `register-node` HTTP 401; dört istemci `online` kalır |
| Negatif | Aynı `node_5` bu denemeden sonra bağlanır | `[code: 2004] Failed to activate SuperNode` | `ApiError:2004`, HTTP 412 |
| Negatif | Yanlış özel anahtar: `node_2` olarak yapılandırılmış ama başka özel anahtar taşıyan gerçek SuperNode | `[code: 2004] Failed to activate SuperNode` | `ApiError:2004`, HTTP 412 |
| Negatif | Yanlış özel anahtar (`auth_probe`): sahte imza, çalınmış node ID, eski imzanın tekrarı, imzadan sonra zaman damgası değiştirme | HTTP 401 `Invalid SuperNode authentication` | `send-node-heartbeat` HTTP 401 |
| Negatif | Yetkisi kaldırılan düğüm (`flwr supernode unregister`) | Hemen düşer, yeniden başlayınca reddedilir, aynı anahtar yeniden kaydedilemez (`[code: 23]`) | `pull-messages` HTTP 401 |
| TLS | Python istemcisi: doğru CA + `superlink` adı / güvenilmeyen CA / SAN dışı ad | kabul (TLS 1.3) / `CERTIFICATE_VERIFY_FAILED` / `Hostname mismatch` | — |
| TLS | Güvenilmeyen CA'lı sunucu | `CERTIFICATE_VERIFY_FAILED` | boş: reddi istemci verir, HTTP isteği hiç gönderilmez |
| TLS | Yanlış ana bilgisayar adlı sunucu | `Hostname mismatch` | boş (aynı neden) |

**Trafik analizi.** pcap'ler `tcpdump` ile SuperLink'in ağ ad alanında yakalanır:

```powershell
.venv\Scripts\python -m fedids.security.pcap_report evidence/pcap/E2_iid_seed42.pcap evidence/pcap/E3_iid_seed42.pcap
.venv\Scripts\python -m fedids.security.pcap_annotate evidence/pcap/plain.pcap evidence/pcap/tls.pcap evidence/pcap/E2_iid_seed42.pcap evidence/pcap/E3_iid_seed42.pcap --index evidence/pcap/annotations.json
```

Rapor şunları verir:
- paket ve bayt sayıları;
- TLS kayıt türleri;
- müzakere edilen sürüm ve şifre takımı (ServerHello);
- SNI;
- açıkta görülen Flower uç noktaları ve metrik adları.

`pcap_annotate`, her kaydın paket yorumlu bir `.annotated.pcapng` kopyasını yazar ("açıklamalı ağ kaydı"). Yorumlar şunları işaretler: TCP bağlantısı, ClientHello/SNI, ServerHello sürümü ve şifre takımı, ilk şifreli kayıtlar, şifresiz kayıtta okunabilen HTTP istek satırları ve protobuf alan adları. Wireshark'ta neyin nasıl gösterileceği: [`evidence/pcap/WIRESHARK.md`](evidence/pcap/WIRESHARK.md). Sayılar tshark 5.0.1 ile bağımsız olarak doğrulanmıştır: [`evidence/pcap/tshark_checks.txt`](evidence/pcap/tshark_checks.txt).

## Teslim arşivi

```powershell
.venv\Scripts\python -m fedids.package
```

`dist/teslim_<tarih>.zip` dosyasını üretir. İçinde git'teki tüm dosyalar, dört ham kayıt ve bunların açıklamalı pcapng'leri, ayrıca depoda tutulmayan `report/rapor.pdf` bulunur. Arşivdeki her dosya özel anahtar bloğu için taranır; `keys/`, `certificates/`, `.flwr/`, `data/`, `*.key`, `*.pem` yolları reddedilir.

## Canlı demo

```powershell
.venv\Scripts\python -m fedids.demo --pause --capture
.venv\Scripts\python -m fedids.demo --rounds 5 --aggregation median --poison-rate 1.0
```

Demo betiği her adımdan önce eşdeğer elle komutu yazdırır:
1. TLS'li SuperLink'i temiz durumla başlatır;
2. sertifikayı doğru CA, yanlış CA ve yanlış adla dener;
3. dört açık anahtarı kaydeder ve dört SuperNode'u başlatır (`supernode list`);
4. eğitimi çalıştırır (varsayılan 3 tur) ve son test ölçütlerini yazar;
5. kayıtsız `node_5` reddini istemci ve sunucu satırıyla gösterir;
6. `node_5`'in yönetici anahtarı olmadan kendini kaydedemediğini gösterir;
7. yanlış özel anahtarlı `node_2`'nin bağlanamadığını ve `node_2` adına gönderilen sahte isteklerin reddedildiğini gösterir;
8. bağlı `node_4`'ün yetkisini iptal eder: bağlantısı kesilir, yeniden başlatılınca reddedilir, aynı anahtar yeniden kaydedilemez;
9. güvenilmeyen CA'lı sunucuyu reddettirir;
10. `--capture` verilmişse kaydı özetler ve açıklamalı pcapng'yi üretir.

Çıktılar `results/_demo/` altına yazılır (git dışında). `--pause` her adımda Enter bekler.

## Canlı panel

```powershell
.venv\Scripts\python -m fedids.panel
```

Tarayıcıda `http://127.0.0.1:8090` açılır. Panel ayrı bir benzetim değildir: aşağıdaki "Elle çalıştırma" komutlarını çalıştırır, verdiği komutları ve çıktılarını "Komut kaydı" sayfasında gösterir.
- **Canlı eğitim:** tur sayısı, yerel epoch, birleştirme yöntemi, istemci 1'in saldırısı ve tohum seçilir; ölçütler her turda güncellenir.
- **Güvenlik denemeleri:** sertifika denetimi, kayıtsız istemci, kendini kaydetme, yanlış özel anahtar, sahte sunucu ve yetki iptali. Flower iptal edilen anahtarı bir daha kabul etmediği için yetki iptalinden sonra sistem temiz bir kayıt listesiyle yeniden açılır (yaklaşık 30 saniye); ekrandaki sonuçlar silinmez.
- **Kendi verinle dene:** eğitilmiş bir modelle dışarıdan gelen CSV dosyalarını değerlendirir.
- **Rapor sonuçları:** kayıtlı deneylerin üç tohum ortalamaları.

Panel yalnızca bu bilgisayardan erişilebilir ve başka web sayfalarından gelen istekleri reddeder. Sistemi "Sistemi kapat" düğmesi kapatır; terminaldeki Ctrl+C yalnızca paneli kapatır.

`flwr run .` göndermeden önce `.venv` dahil bütün proje klasörünü tarar ve bu yaklaşık yarım dakika sürebilir. Panel ve demo bu yüzden yalnızca `pyproject.toml`, `fedids/` ve `config/` kopyasını (`.flwr/app`) gönderir; oluşan paket aynıdır.

## Dışarıdan gelen veriyi değerlendirme

```powershell
.venv\Scripts\python -m fedids.evaluate_csv veri.csv
.venv\Scripts\python -m fedids.evaluate_csv veri.csv --model results/E1/seed_42/model.pt
```

Model yeniden eğitilmez; ölçekleme parametreleri ortak JSON'dan okunur, dosyadan hesaplanmaz. Dosyada 39 özellik sütunu bulunmalıdır; sıra ve büyük/küçük harf fark etmez. `label` sütunu (0/1 ya da `BENIGN`/saldırı adı) varsa ölçütler ve türlere göre sonuçlar yazılır, yoksa yalnızca tahminler üretilir. Eksik ya da sonsuz değerli satırlar atlanır ve sayısı bildirilir. Kayıt kayıt tahminler `results/_demo/predictions/` altındadır.

## Tur ve epoch sayısını değiştirme

```powershell
.venv\Scripts\python -m fedids.demo --rounds 4 --local-epochs 2
.venv\Scripts\python -m fedids.centralized --seeds 42 --epochs 5
```

`--rounds` federe tur sayısı, `--local-epochs` her istemcinin bir turdaki epoch sayısı, `--epochs` merkezi eğitimin epoch sayısıdır. `flwr run` ile aynı ayarlar `num-server-rounds` ve `local-epochs` anahtarlarıdır; 0, ortak JSON'daki değeri kullanır. Bu denemeler `results/_demo/` altına yazılır, raporlanan sonuçları değiştirmez.

## Elle çalıştırma

```powershell
$env:FLWR_HOME=".flwr"; $env:PYTHONUTF8="1"
docker compose -f docker/compose.yml --env-file docker/tls.env up -d superlink
.venv\Scripts\flwr supernode register keys/node_1.pub tls
docker compose -f docker/compose.yml --env-file docker/tls.env up -d supernode-1 supernode-2 supernode-3 supernode-4
.venv\Scripts\flwr supernode list tls
.venv\Scripts\flwr run . tls --stream --run-config "experiment='E3' run-name='demo' seed=42"
docker compose -f docker/compose.yml --env-file docker/tls.env down -v
```

`register` satırı `node_2`, `node_3` ve `node_4` için tekrarlanır. Ek seçenekler:
- Şifresiz mod için `docker/insecure.env` ve `local` bağlantısı kullanılır.
- Zehirleme, saldırgan istemcinin kendi ayarıyla verilir: `$env:POISON_RATE_1="0.3"` (ölçekleme için `$env:ATTACK_SCALE_1="4"`). Sunucu bu değerleri göndermez; tehdit modeli gereği saldırgan kendi verisini ve gönderdiği güncellemeyi kontrol eder.
- Kayıtsız istemcinin kendini kaydetme denemesi: `docker compose -f docker/compose.yml --env-file docker/tls.env --profile negative run --rm intruder python -m fedids.security.admin_probe`
- Yanlış özel anahtar: `$env:INTRUDER_KEY='keys/wrong/node_2'; $env:INTRUDER_PARTITION='2'` ayarlanıp `docker compose -f docker/compose.yml --env-file docker/tls.env --profile negative run --rm intruder` çalıştırılır (`keys/wrong/` anahtarını `auth_suite`, demo ve panel üretir); sonra iki değişken `Remove-Item Env:INTRUDER_KEY, Env:INTRUDER_PARTITION` ile silinir.
- Yetki iptali: `flwr supernode list tls` ile node-id bulunur, `flwr supernode unregister <node-id> tls` verilir. Aynı anahtar yeniden kaydedilemez; temiz liste için `down -v`.
- Negatif profiller: `--profile negative` (intruder), `--profile capture` (tcpdump).

## Proje yapısı

```
fedids/
  data/        dataset.py (paket + bütünlük), partition.py (IID/Non-IID), poison.py
  fl/          client_app.py, server_app.py (merkezi val/test), strategies.py (FedAvg/medyan/kırpma + norm kaydı; NaN/sonsuz değerli veya kayıt sayısını yanlış bildiren güncelleme atılır)
  security/    certs.py, node_keys.py, admin_token.py, superlink.py (yönetim denetimi), auth_probe.py, admin_probe.py, auth_suite.py, tls_evidence.py, pcap_report.py, pcap_annotate.py
  model.py, training.py, metrics.py, plots.py, centralized.py (E1), runner.py (E2–E7), report.py, summary.py, env_info.py
  panel/       canlı web paneli: controller.py (sistemi yönetir), server.py (yerel sunucu), static/ (sayfa)
  demo.py (canlı demo), evaluate_csv.py (dışarıdan CSV), package.py (teslim arşivi)
docker/        Dockerfile (CPU torch), compose.yml, tls.env, insecure.env
config/        common.yaml (paket, işlenmiş veri ve sonuç yolları)
tests/         pytest
```

## Notlar ve sınırlamalar

- Flower 1.44'te Fleet, Control ve Runtime API'leri tek bir HTTP sunucusundan (port 8000) sunulur; TLS bu sunucuya uygulanır. SuperNode kimlik doğrulaması TLS gerektirir ve yalnızca Fleet API'sini korur. Bu yüzden SuperLink `fedids.security.superlink` ile başlatılır: Control API (anahtar kaydı, eğitim başlatma) yönetici anahtarı ister, Runtime API yalnızca konteynerin içinden erişilebilir. Şifresiz modda (E2) kimlik doğrulama ve yönetici anahtarı yoktur.
- Sunucu TLS 1.3'ü müzakere eder; Flower'ın TLS 1.2'yi kapatan bir ayarı yoktur.
- Flower 1.44 SuperLink'inin SQLite durumu nadiren bir güncellemeyi kaydederken `database is locked` hatası verir ve tur tamamlanmaz. Yürütücü böyle bir koşuyu 600 s sonra temiz dağıtımla yeniden başlatır (`--timeout`, `--retries`). Aynı tohumla koşu deterministik olduğu için sonuç değişmez.
- `flwr supernode unregister` kalıcıdır: aynı açık anahtar yeniden kaydedilemez. Bu yüzden her koşu temiz durumla (`down -v`) başlar.
- `docker/compose.yml` paketteki 4 istemci için yazılmıştır. Farklı istemci sayısında `supernode-N` servisleri eklenmelidir; kod ve yürütücü istemci listesini JSON'dan alır.
- Seçim ve eşikler yalnızca val/temiz verilerle yapılır. Kırpma eşiği her turda o turun güncelleme normlarının medyanıdır; test kümesine bakılmaz.
