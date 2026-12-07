# CLAUDE.md — Proje bağlamı

KTÜ Bilgisayar Güvenliği dönem ödevi: CICIoT2023 üzerinde federe MLP saldırı tespiti, TLS, SuperNode kimlik doğrulaması, label-flipping zehirleme ve savunma. Tam isterler ve yol planı: `YOL_PLANI.md`.

## Çalışma kuralları
- Commit mesajları İngilizce, tercihen tek cümle (en fazla iki).
- Her commit tek bir iş yapar; dosyalar atomik ve tek sorumluluklu.
- Gereksiz yorum satırı yok; isimler kendini açıklasın.
- Her görev sonunda kullanıcıya Türkçe kısa bilgi ver: ne bitti, sırada ne var.
- Özel anahtar, sertifika, veri ve `.pt` dosyaları asla commit'lenmez (`.gitignore`).

## Sabit deney koşulları
- Hocanın veri paketi `data/raw/FL_TLS_Ortak_Veri_v1/` (değiştirilmez, commit'lenmez; `SHA256SUMS.txt` ile doğrulanır): `veri/train.csv` 40k, `val.csv` 5k, `test.csv` 5k, hepsi dengeli. Bölme hazır; yeniden bölme YASAK.
- Tek doğruluk kaynağı `ortak_yapilandirma.json`: özellik listesi/sırası (39), `mean`/`scale` (yeniden hesaplanmaz, `x' = (x - mean) / scale`), etiket sütunu, dosya yolları + SHA-256, Non-IID sayıları, zehirleme ayarları. Girdi olmayan sütunlar: `sample_id`, `attack_type`, `label`.
- Hoca projeyi farklı bir veri setiyle deneyecek: özellik sayısı, sütun adları, sınıf/istemci sayıları koda sabit yazılmaz; hepsi JSON'dan okunur. Paket klasörü parametre olarak verilir.
- Val/test yalnızca sunucuda; test seçim için kullanılmaz (seçim val ile).
- MLP: in → 64 → 32 → 1, ReLU, BCEWithLogitsLoss, Adam lr=0.001, batch 128. Merkezi: 10 epoch. FL: 10 tur, 1 yerel epoch.
- Pozitif sınıf = Saldırı (1). Metrikler: Accuracy, Precision, Attack Recall, F1, FPR, karışıklık matrisi.
- E3–E6 seed 42/43/44 → ortalama ± std.
- Non-IID istemci normal oranları: %20/%40/%60/%80.
- İstemci numaraları 1–4 (JSON `client_ids`). Kötü niyetli istemci: 1 numaralı; eğitim verisindeki attack etiketlerinin %30/%60/%100'ü → 0.
- Seed; başlangıç ağırlıklarını, istemci bölüştürmesini, karıştırmayı ve çevrilecek etiketleri belirler. Aynı seed'de temiz/zehirli/savunmalı koşular aynı bölüştürmeyi kullanır.

## Deney matrisi
E1 merkezi · E2 IID şifresiz (izole) · E3 IID TLS · E4 Non-IID TLS · E5 IID TLS + zehirleme (3 oran) · E6 E5 + savunma. E3–E6'da TLS + SuperNode auth açık.

## Flower 1.44.0 — kaynak koddan doğrulanmış bilgiler (hocanın istediği sürüm; 1.26.1 notları 1.44.0 ile yeniden kontrol edildi)
- Importlar: `from flwr.app import ArrayRecord, ConfigRecord, Context, Message, MetricRecord, RecordDict`, `from flwr.clientapp import ClientApp`, `from flwr.serverapp import Grid, ServerApp`, `from flwr.serverapp.strategy import FedAvg, FedMedian, FedTrimmedAvg`.
- ClientApp: `@app.train()` / `@app.evaluate()` → `def f(msg: Message, context: Context)`; ağırlıklar `msg.content["arrays"].to_torch_state_dict()`; dönüş `Message(content=RecordDict({"arrays": ArrayRecord(sd), "metrics": MetricRecord({... "num-examples": n})}), reply_to=msg)`.
- ServerApp: `@app.main()` → `def main(grid: Grid, context: Context)`; `strategy.start(grid=, initial_arrays=, num_rounds=, train_config=, evaluate_fn=)`; `evaluate_fn(server_round: int, arrays: ArrayRecord) -> MetricRecord | None` (tur 0 = başlangıç).
- `FedAvg(fraction_train=1.0, fraction_evaluate=..., min_train_nodes=, min_evaluate_nodes=, min_available_nodes=, weighted_by_key="num-examples")`. `fraction_evaluate=0.0` → istemci tarafı değerlendirme atlanır (merkezi değerlendirme kullanacağız).
- Özel strateji: `FedAvg` alt sınıfı, `aggregate_train(self, server_round, replies)` ve `configure_train(self, server_round, arrays, config, grid)` override edilebilir (norm clipping için global ağırlığı `configure_train`'de sakla).
- `Result`: `arrays`, `train_metrics_clientapp`, `evaluate_metrics_clientapp`, `evaluate_metrics_serverapp`. `start()` ayrıca `timeout`, `evaluate_config`, `should_stop` alır.
- **1.44'te taşıma HTTP**: SuperLink Fleet + Control + Runtime API'lerini tek uvicorn/FastAPI sunucusunda sunar, varsayılan `--host 127.0.0.1 --port 8000` (Docker'da `--host 0.0.0.0`). Eski gRPC portları (9091–9093) ve `--fleet-api-address/--control-api-address/--fleet-api-type` deprecated. TLS bayrakları (`--ssl-*`) bu HTTP sunucusuna uygulanır. SuperNode'un kendi yerel Runtime API'si var: `--port` (varsayılan 9094; aynı makinede her SuperNode'a ayrı port).
- SuperLink varsayılan olarak çalışma anında `uv sync` ile bağımlılık kurar → her zaman `--disable-runtime-dependency-installation` ver (yoksa torch indirebilir). SuperNode'da varsayılan kapalı.
- FAB `~/.flwr/apps/<publisher>.<app>.<ver>.<hash>/` altına kurulup oradan import edilir; bu yüzden FL kodundaki göreli yollar `fedids.config.runtime_path` ile sürecin cwd'sine göre çözülür (yerelde proje kökü, Docker'da `/app`).
- SuperLink: `flower-superlink --ssl-ca-certfile ca.crt --ssl-certfile server.pem --ssl-keyfile server.key --enable-supernode-auth --database <db>` (auth yalnızca TLS ile çalışır; şifresiz: `--insecure`).
- SuperNode: `flower-supernode --root-certificates ca.crt --auth-supernode-private-key <key> --superlink superlink:8000 --node-config 'partition-id=1 data-dir="data/processed"'` (+ saldırgan için `poison-rate=0.3`).
- Düğüm anahtarı: EC SECP384R1; özel anahtar OpenSSH PEM, açık anahtar OpenSSH formatı (`examples/flower-authentication/generate_creds.py` ile aynı).
- CLI: `flwr supernode register <pub> <conn>`, `flwr supernode list <conn>`, `flwr supernode unregister <node-id> <conn>` (kalıcı). `flwr run . <conn> --run-config <toml> --stream`.
- CLI bağlantı dosyası: `$FLWR_HOME/config.toml` → `[superlink] default="..."`, `[superlink.<ad>] address="superlink:8000"`, `root-certificates="..."` veya `insecure=true`.
- FAB paketleme `.gitignore`'a uyar; bağımlılıklar SuperLink/SuperNode ortamında önceden kurulu olmalı. SuperNode `--auth-supernode-public-key` deprecated; yalnızca özel anahtar verilir.
- `FedMedian` ağırlıksız medyan alır ve cevaplardaki dizileri `pop` ile tüketir → norm kaydı medyandan önce yapılmalı. Gerçek `Message` yalnızca çalışan run içinde kurulabilir; testlerde `content` + `has_error()` taşıyan sahte cevap kullanılır.
- Sunucu sertifikası SAN: `superlink`, `localhost`, `127.0.0.1`.

## Mimari kararlar
- Paket adı `fedids`; Flower bileşenleri `fedids.fl.server_app:app`, `fedids.fl.client_app:app`.
- Run-config (`pyproject.toml`): `experiment`, `run-name` (ör. `flip30`), `seed`, `num-server-rounds` (0 → JSON `num_rounds`), `partition-scheme` (`iid`/`noniid`), `aggregation` (`fedavg`/`median`/`clip`), `clip-norm`, `package-dir`, `output-dir`. lr/batch/yerel epoch JSON'dan okunur, sunucu `ConfigRecord` ile gönderir. İstemci node-config: `partition-id` (1–4), `data-dir`, opsiyonel `poison-rate`.
- FL çıktıları: `{output-dir}/{experiment}/{run-name}/seed_{seed}/` → `metrics.json` (son tur val/test), `history.csv` (tur 0–10 val+test), `update_norms.csv` (tur×istemci L2 normu, kırpmadan önce), `round_metrics.png`, `round_loss.png`, `confusion_matrix.png`, `initial_model.pt`, `model.pt`. Başlangıç ağırlıkları aynı seed'deki E1 ile birebir aynı.
- Yerel (Docker'sız) çalıştırma, proje kökünden: `flower-superlink --insecure --disable-runtime-dependency-installation`; 4× `flower-supernode --insecure --superlink 127.0.0.1:8000 --port 910<i> --node-config 'partition-id=<i> data-dir="data/processed"'`; `FLWR_HOME=.flwr flwr run . --stream --run-config '...'` (`.flwr/config.toml`: `address="127.0.0.1:8000"`, `insecure=true`). 10 tur ≈ 2 dk 20 s (tur başına ClientApp süreç başlatma yükü).
- Zehirleme oranı saldırgan istemcinin `--node-config` değerinde (`poison-rate`), sunucu tarafından gönderilmez — tehdit modeli gereği saldırgan istemci kendi verisini kontrol eder.
- İstemci verisi: `python -m fedids.data.partition` → `data/processed/client_{id}/seed_{seed}/{iid,noniid}.npz` (X ölçeklenmiş, y, ids) + `results/partitions.csv` tablosu. Val/test sunucu tarafında `DataPackage.load()` ile paketten okunur; istemci konteynerine yalnızca kendi `client_{id}` klasörü mount edilir.
- Veri API: `fedids.data.dataset.DataPackage` (open/verify_integrity/load/features/client_ids/positive_class), `fedids.data.partition`, `fedids.data.poison.flip_attack_labels(y, rate, positive_class, seed)`. Proje yolları `config/common.yaml` (`data_package`, `processed_dir`, `results_dir`) → `fedids.config.project_path(key)`. Testler: `python -m pytest`.
- Savunma: birincil `FedMedian` (4 istemci, ≤1 kötü niyetli; Krum için n > 2f+2 sağlanmıyor), ikincil norm clipping.
- Dağıtım: tek imaj `fedids:latest` (`docker/Dockerfile`: python:3.12-slim, CPU torch, `requirements.lock`, tcpdump, uid 1000 `flwr`, `/app/state` flwr'a ait). `docker/compose.yml` (proje `fedids`): superlink + supernode-1..4; profil `negative` → `intruder` (`INTRUDER_KEY`, varsayılan `keys/node_5`), profil `capture` → tcpdump (`network_mode: service:superlink`, `evidence/pcap/${CAPTURE_NAME}.pcap`). Mod `--env-file docker/tls.env` (E3–E6) veya `docker/insecure.env` (E2); `SERVER_CERT_DIR=certificates/rogue|wrong_host` negatif TLS testi; `POISON_RATE` supernode-1'e gider. Düğüm kaydı `superlink-state` volume'unda kalıcı.
- CLI host'tan: `FLWR_HOME=.flwr PYTHONUTF8=1 flwr ... tls` (`[superlink.tls]` address 127.0.0.1:8000, root-certificates mutlak yol). PYTHONUTF8 olmadan Windows konsolunda emoji hatası çıkar (işlem yine de yapılmış olabilir). Git Bash'te `docker compose run` komutlarına `MSYS_NO_PATHCONV=1` gerekir.
- Görev 5 doğrulamaları (elle): TLS 1.3 / TLS_AES_256_GCM_SHA384 müzakere ediliyor (sunucu TLS 1.2 ECDHE-ECDSA-AES256-GCM'i de kabul ediyor); 4 düğüm kayıt + online; aynı anahtar ikinci kez → `Public key already in use`; kayıtsız node_5 → `[code: 2004] Failed to activate SuperNode` (exit 305); rogue CA → `CERTIFICATE_VERIFY_FAILED unable to get local issuer`; wrong_host → `Hostname mismatch ... 'superlink'`. TLS uçtan uca 2 tur ≈ 1 dk 29 s. SuperNode TLS hatasından sonra tekrar denemiyor → sertifika değişince supernode'ları yeniden başlat.
- Auth araçları: `python -m fedids.security.auth_probe --owner-key keys/node_2 --other-key keys/node_5 --node-id <id>` heartbeat ile 5 senaryo dener (valid 200; forged_signature, stolen_node_id, replayed_old_signature (10 dk eski), timestamp_swapped_after_signing → 401 `Invalid SuperNode authentication`). Node ID: supernode logundaki `SuperNode ID:`. `flwr supernode unregister` → düğüm hemen düşer, yeniden başlayınca `Failed to activate` (305); aynı açık anahtar tekrar kaydedilemez (`Public key already in use`) → her deney temiz `superlink-state` (`down -v`) + yeniden register ile başlamalı.
- Yakalama analizi (Wireshark gerekmez): `python -m fedids.security.pcap_report evidence/pcap/plain.pcap evidence/pcap/tls.pcap --out evidence/pcap/report.json`. 2 tur ölçüm: plain 4928 paket / 2.29 MB, HTTP/1.1 istekleri ve `train-loss`, `partition-id`, `learning-rate` açıkta (pull-object 128, push-object 128, pull-messages 76...); TLS 5329 paket / 2.63 MB (~%15 fazla), 47 ServerHello hepsi TLS 1.3 + TLS_AES_256_GCM_SHA384, düz metin işaretçisi 0, sertifika bile şifreli (1.3). SNI `superlink` (düğümler), host CLI IP ile bağlandığı için SNI yok. Insecure modda da SuperNode'lar `flwr-public-key` başlığı gönderiyor (geçici anahtar) ama doğrulanmıyor. Aynı seed'de TLS ve plain koşular aynı val F1 (0.98561) → deterministik. `evidence/` henüz commit'lenmedi (Görev 6'da karar).
- Deney yürütücüsü host'ta yalnızca stdlib Python ile docker compose çağırır (Windows uyumlu).

## Durum
- [x] Görev 1: repo iskeleti, pinned pyproject, `config/common.yaml`, `fedids/config.py`
- [x] Ortam: `C:\Python312` ile `.venv` (`pip install -e ".[dev]"`), kilit `requirements.lock` (pip freeze), `python -m fedids.env_info` → `results/env_info.txt`. tshark/Wireshark kurulu değil (analiz `pcap_report` ile; ekran görüntüsü için istenirse kurulur).
- [x] Veri paketi `data/raw` altına yerleştirildi, SHA-256 doğrulandı.
- [x] Görev 2: `dataset.py` (hocanın yükleyicisiyle bit-bit aynı çıktı), `common.yaml` sadeleştirme, `partition.py` + tablo, `poison.py`, 18 pytest testi
- [x] Görev 3: `model.py` (`build_mlp`, `hidden_layers`), `metrics.py` (`classification_metrics`, logit >= 0 → saldırı), `training.py` (`seed_everything`, `make_loader`, `train_epoch`, `evaluate` — FL de bunları kullanacak), `plots.py`, `centralized.py`. E1 seed 42: test acc 0.9906, P 0.9992, recall 0.9820, F1 0.9905, FPR 0.0008, 6.7 s. Kaçırılan 45 saldırının hepsi düşük hacimli türler (ARP/DNS spoofing, vuln/port/host scan); DDoS/DoS/Mirai hatasız. 3 seed (ddof=1): acc 0.9902±0.0003, P 0.9985±0.0006, recall 0.9819±0.0002, F1 0.9901±0.0003, FPR 0.0015±0.0006; özet `python -m fedids.summary results/E1` → `summary_test.csv`.
- [x] Görev 4: `fl/client_app.py`, `fl/server_app.py` (`CentralEvaluator`), `fl/strategies.py` (`TrackedFedAvg`, `TrackedFedMedian`, `NormClippedFedAvg`), 38 test. Yerel insecure IID FedAvg seed 42 (geçici koşu): test F1 0.9903, recall 0.9816, FPR 0.0008 (E1 ile neredeyse aynı). Dürüst güncelleme normları: tur 1 ≈ 3.4, tur 2 ≈ 1.2, sonra 0.4–0.7 → sabit `clip-norm=1.0` ilk turlarda herkesi kırpıyor; E6'da eşik temiz koşu normlarından (val ile) seçilecek ya da tur medyanına göre uyarlanacak.
- [x] Görev 5: sertifika/rogue CA/düğüm anahtarı üretimi, Dockerfile, compose (TLS+auth / insecure), auth_probe, unregister, yakalama + pcap_report (44 test)
- [ ] Görev 6: deney yürütücüsü, auth testleri (4 pozitif / 3 negatif), pcap analizi, sonuç derleme/grafikler, env bilgisi, README
- [x] Flower 1.44.0 kuruldu, kilit yenilendi, API/CLI notları doğrulandı.
- Not: kullanıcının bilgisayarında disk alanı az; Docker imajlarını CPU-only torch ile küçük tut.
