# FedIDS — Şifreli İletişim Kullanan Federe Öğrenme Tabanlı Saldırı Tespiti

KTÜ Bilgisayar Güvenliği Temelleri dönem ödevi. CICIoT2023 ortak veri paketi üzerinde ikili (Normal / Saldırı) MLP saldırı tespiti:

- **E1** merkezi eğitim,
- **E2–E6** Flower 1.44.0 ile 1 SuperLink + 4 SuperNode federe eğitim (her biri ayrı Docker konteyneri),
- TLS 1.3 (kendi CA'mız) ve CLI ile yönetilen **SuperNode kimlik doğrulaması** (EC P-384 anahtar çiftleri),
- 1 numaralı istemcide **label-flipping zehirleme** (%30/%60/%100) ve **savunma** (koordinat medyanı, tur medyanı normuna göre kırpma).

PDF rapor: [`report/rapor.pdf`](report/rapor.pdf) (kaynağı `report/rapor.html`; yeniden üretmek için `python report/build_pdf.py`, Edge veya Chrome gerekir) · sonuç tabloları: [`results/summary.md`](results/summary.md) · şekiller: `results/figures/` · güvenlik kanıtları: `evidence/`.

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

Hocanın paketi `data/raw/FL_TLS_Ortak_Veri_v1/` altına konur (değiştirilmez, repoda yoktur). Başka bir paket kullanılacaksa `config/common.yaml` içindeki `data_package` yolu değiştirilir. Özellik listesi, ölçekleme parametreleri, istemci numaraları, Non-IID oranları, zehirleme oranları ve seed'ler **yalnızca** paketteki `ortak_yapilandirma.json` dosyasından okunur; kodda veri setine özgü sabit yoktur.

```powershell
.venv\Scripts\python -m fedids.data.partition
```

SHA-256 bütünlüğünü doğrular. Yalnızca `train` istemcilere bölünür (IID ve Non-IID, her seed için): `data/processed/client_<id>/seed_<seed>/{iid,noniid}.npz`. Bölüşüm tablosu `results/partitions.csv`'ye yazılır. Val/test yalnızca sunucuda kalır.

### 2. Sertifikalar ve düğüm anahtarları

```powershell
.venv\Scripts\python -m fedids.security.certs
.venv\Scripts\python -m fedids.security.node_keys
```

`certs` şunları üretir:
- `certificates/`: kök CA ile SuperLink sertifikası (SAN: `superlink`, `localhost`, `127.0.0.1`);
- negatif testler için `rogue/` (güvenilmeyen CA) ve `wrong_host/` (yanlış ad) sertifikaları.

`node_keys` her istemci için EC SECP384R1 anahtar çifti üretir, ayrıca kayıt edilmeyecek bir fazladan düğüm ekler: `keys/node_<id>`, `keys/node_<id>.pub`.

Bu klasörler `.gitignore`'dadır; **özel anahtar ve sertifika repoya girmez**.

### 3. Docker imajı ve CLI bağlantısı

```powershell
docker compose -f docker/compose.yml build superlink
```

Host'taki `flwr` CLI, `.flwr/config.toml` dosyasını kullanır (`FLWR_HOME=.flwr`). Bu dosya repoda yoktur; `root-certificates` değerine kendi mutlak yolunuzu yazın:

```toml
[superlink]
default = "local"

[superlink.local]
address = "127.0.0.1:8000"
insecure = true

[superlink.tls]
address = "127.0.0.1:8000"
root-certificates = "C:/.../bgt-donem-odevi/certificates/ca.crt"
```

## Deneyleri çalıştırma

**E1, merkezi eğitim** (JSON'daki 3 seed):

```powershell
.venv\Scripts\python -m fedids.centralized
.venv\Scripts\python -m fedids.summary results/E1
```

**E2–E6, federe eğitim.** Yürütücü her koşuyu temiz bir dağıtımla başlatır:
1. `down -v` ile yeni SuperLink durumu oluşturur;
2. SuperLink'i başlatır;
3. TLS modunda her istemcinin açık anahtarını `flwr supernode register` ile kaydeder;
4. SuperNode'ları başlatır ve hepsi online olana kadar bekler;
5. `flwr run`'ı çalıştırır;
6. logları kaydeder ve dağıtımı kapatır.

```powershell
.venv\Scripts\python -m fedids.runner all --capture E2 E3
.venv\Scripts\python -m fedids.runner E5 --seeds 42 --only flip30
.venv\Scripts\python -m fedids.runner E3 --rounds 2 --output-dir results/_smoke
.venv\Scripts\python -m fedids.runner all --dry-run
```

Satırlar sırasıyla:
- E2–E6 × seed 42/43/44 (42 koşu, ~2,5 saat); E2 ve E3 trafiği yakalanır.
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

Her koşunun çıktısı `results/<deney>/<koşu>/seed_<seed>/` klasörüne yazılır:

| Dosya | İçerik |
|---|---|
| `metrics.json` | son tur val/test metrikleri ve süre |
| `history.csv` | tur 0–10 val ve test metrikleri |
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
- `traffic.csv`: bayt, paket ve süre;
- `results/figures/` altında `learning_curves.png`, `poisoning_defense.png` ve `update_norms.png`.

## Güvenlik testleri

**Kimlik doğrulama ve TLS** (4 pozitif + negatif testler, temiz bir dağıtımda):

```powershell
.venv\Scripts\python -m fedids.security.auth_suite
```

Sonuçlar `evidence/auth/` altına yazılır: `suite.json`, test başına log ve `supernode_list.json`.

| Tür | Test | Beklenen |
|---|---|---|
| Pozitif ×4 | Kayıtlı `node_1..4` | Kabul edilir, `online` |
| Negatif | Kayıtsız `node_5` | `Failed to activate SuperNode`, konteyner hata koduyla çıkar |
| Negatif | Yanlış özel anahtar (`auth_probe`): sahte imza, çalınmış node ID, eski imzanın tekrarı, imzadan sonra zaman damgası değiştirme | HTTP 401 `Invalid SuperNode authentication` |
| Negatif | Yetkisi kaldırılan düğüm (`flwr supernode unregister`) | Hemen düşer, yeniden başlayınca reddedilir, aynı anahtar yeniden kaydedilemez |
| TLS | Güvenilmeyen CA'lı sunucu | `CERTIFICATE_VERIFY_FAILED` |
| TLS | Yanlış ana bilgisayar adlı sunucu | `Hostname mismatch` |

**Trafik analizi.** Wireshark gerekmez; pcap'ler `tcpdump` ile SuperLink'in ağ ad alanında yakalanır:

```powershell
.venv\Scripts\python -m fedids.security.pcap_report evidence/pcap/E2_iid_seed42.pcap evidence/pcap/E3_iid_seed42.pcap
```

Rapor şunları verir:
- paket ve bayt sayıları;
- TLS kayıt türleri;
- müzakere edilen sürüm ve şifre takımı (ServerHello);
- SNI;
- açıkta görülen Flower uç noktaları ve metrik adları.

Yakalama dosyaları Wireshark'ta da açılabilir.

## Elle çalıştırma (demo)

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
- Zehirleme, saldırgan istemcinin kendi ayarıyla verilir: `$env:POISON_RATE_1="0.3"`. Sunucu bu oranı göndermez; tehdit modeli gereği saldırgan kendi verisini kontrol eder.
- Negatif profiller: `--profile negative` (intruder), `--profile capture` (tcpdump).

## Proje yapısı

```
fedids/
  data/        dataset.py (paket + bütünlük), partition.py (IID/Non-IID), poison.py
  fl/          client_app.py, server_app.py (merkezi val/test), strategies.py (FedAvg/medyan/kırpma + norm kaydı)
  security/    certs.py, node_keys.py, auth_probe.py, auth_suite.py, pcap_report.py
  model.py, training.py, metrics.py, plots.py, centralized.py (E1), runner.py (E2–E6), report.py, summary.py, env_info.py
docker/        Dockerfile (CPU torch), compose.yml, tls.env, insecure.env
config/        common.yaml (paket, işlenmiş veri ve sonuç yolları)
report/        rapor.html (PDF raporun kaynağı), build_pdf.py, rapor.pdf
tests/         pytest
```

## Notlar ve sınırlamalar

- Flower 1.44'te Fleet, Control ve Runtime API'leri tek bir HTTP sunucusundan (port 8000) sunulur; TLS bu sunucuya uygulanır. SuperNode kimlik doğrulaması TLS gerektirir.
- Sunucu TLS 1.3'ü müzakere eder; Flower'ın TLS 1.2'yi kapatan bir ayarı yoktur.
- `flwr supernode unregister` kalıcıdır: aynı açık anahtar yeniden kaydedilemez. Bu yüzden her koşu temiz durumla (`down -v`) başlar.
- `docker/compose.yml` paketteki 4 istemci için yazılmıştır. Farklı istemci sayısında `supernode-N` servisleri eklenmelidir; kod ve yürütücü istemci listesini JSON'dan alır.
- Seçim ve eşikler yalnızca val/temiz verilerle yapılır. Kırpma eşiği her turda o turun güncelleme normlarının medyanıdır; test kümesine bakılmaz.
