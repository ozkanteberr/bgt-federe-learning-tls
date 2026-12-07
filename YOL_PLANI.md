# BGT Dönem Ödevi — Yol Planı
**Şifreli İletişim Kullanan Federe Öğrenme Tabanlı Saldırı Tespiti (CICIoT2023 · MLP · Flower · TLS · SuperNode Auth · Zehirleme/Savunma)**

> Not: Puanın **90'ı sözlü savunmadan** (canlı çalıştırma + kod değişikliği + sorular) geliyor. Yani hedef sadece "çalışan kod" değil; her satırı ve her güvenlik kararını açıklayabilmek. Plan bu yüzden her aşamada "öğrenilecek konu → uygulama → kanıt → savunmada sorulabilecekler" şeklinde ilerliyor.

---

## 0. İsterlerin Özeti (kontrol listesi)

| # | İster | Aşama | Kanıt / Çıktı |
|---|---|---|---|
| 1 | Ortak örneklem (50k: 25k benign / 25k attack), seed 42, 80/10/10 bölme, **bölme istemcilere dağıtmadan ÖNCE** | Veri | `split.py`, bölme log'u |
| 2 | Val/test yalnızca sunucuda; ölçekleme parametreleri ortak config'ten | Veri | config + tehdit modeli notu |
| 3 | Merkezi MLP (in→64→32→1, ReLU, BCEWithLogitsLoss, Adam 1e-3, bs 128, 10 epoch) | A / E1 | epoch kayıp eğrisi, ağırlıklar, süre, metrikler, karışıklık matrisi |
| 4 | Flower: 1 sunucu + 4 **ayrı süreç/konteyner** istemci, sürüm kilitli | B | `uv.lock`/`requirements.lock`, docker-compose |
| 5 | FedAvg, 10 tur, 1 yerel epoch, örnek sayısına göre ağırlıklı | B | tur bazlı metrikler |
| 6 | IID vs Non-IID (%20/40/60/80 normal) + veri miktarı/oran tablosu | B / E3–E4 | tablo + eğriler |
| 7 | TLS 1.3 (CA → sunucu sertifikası), şifresiz vs TLS pcap | C / E2–E3 | 2× `.pcapng`, açıklamalı ekran görüntüleri |
| 8 | Yanlış/güvenilmeyen sertifika ile bağlantı reddi | C | istemci hata çıktısı |
| 9 | 4 kayıtlı istemci, her birine ayrı EC anahtar çifti, CLI-managed SuperNode auth | C2 | `flwr supernode list` çıktısı |
| 10 | 4 pozitif + 3 negatif test (kayıtsız 5. istemci, yanlış özel anahtar, yetkisi kaldırılmış) | C2 | sunucu + istemci log'ları |
| 11 | İstemci 1: saldırı etiketlerinin %30/%60/%100'ünü "normal" yap | D / E5 | metrik karşılaştırma, anlamlılık tartışması |
| 12 | Savunma (koordinat medyanı / norm sınırlama) + temiz veride maliyet | E / E6 | karşılaştırma tablosu |
| 13 | E3–E6 için seed 42/43/44 → ortalama ± std | Tümü | sonuç tablosu |
| 14 | Ağ/işletim ölçümleri: gönderilen/alınan bayt, süre | C | ölçüm yöntemi açıklaması |
| 15 | README (sıfırdan çalıştırma), 6–10 sayfa PDF rapor, yazılım/donanım bilgisi, YZ kullanım beyanı | Teslim | — |
| 16 | **Özel anahtar/parola/token teslim dosyasında OLMAYACAK** | Teslim | `.gitignore`, son kontrol |

---

## 1. Öğrenilmesi Gereken Konular

### 1.1 Makine öğrenmesi temelleri
- **MLP (çok katmanlı algılayıcı)**: katman, nöron, ağırlık/bias, ileri yayılım, geri yayılım.
- **ReLU** aktivasyonu; neden çıkışta sigmoid yerine **tek logit** kullanıldığı.
- **BCEWithLogitsLoss**: sigmoid + ikili çapraz entropinin sayısal olarak kararlı birleşimi; eşik 0.5 ↔ logit 0.
- **Adam optimizasyonu**, öğrenme oranı, batch, epoch kavramları.
- **Eğitim / doğrulama / test ayrımı** ve **veri sızıntısı** (test verisini seçim için kullanmamak).
- **Ölçekleme (StandardScaler / MinMax)**: parametrelerin sadece eğitim kümesinden hesaplanması neden şart.
- **Metrikler**: Accuracy, Precision, Recall (Attack Recall = TPR), F1, **FPR = FP/(FP+TN)**, karışıklık matrisi; pozitif sınıfın "Saldırı" olması.
- **Tekrarlanabilirlik**: `torch.manual_seed`, `numpy`/`random` seed, `torch.use_deterministic_algorithms`, DataLoader worker seed'leri.
- **İstatistik**: 3 seed üzerinden ortalama ± standart sapma; "fark tohum değişkenliğinden büyük mü?" yorumlaması.

### 1.2 Veri seti
- **CICIoT2023**: 105 IoT cihazlı testbed, 33 saldırı / 7 kategori (DDoS, DoS, Recon, Web, Brute Force, Spoofing, Mirai); CSV'de akış tabanlı ~46 özellik.
- İkili etiketleme: `BenignTraffic` → 0, diğer hepsi → 1.
- Sınıf dengesi, özellik tipleri, NaN/inf temizliği (ortak örneklem büyük ihtimalle hazır gelecek).

### 1.3 Federe öğrenme
- FL'nin mantığı: veri yerinde kalır, **sadece model ağırlıkları** gider.
- **FedAvg**: ağırlıklı ortalama `w = Σ (n_k / n) · w_k`.
- **IID vs Non-IID** (etiket dağılım kayması), Non-IID'nin yakınsamaya etkisi (client drift).
- **Flower mimarisi (yeni Deployment Engine)**: `SuperLink` (sunucu tarafı, Fleet API + Control API), `SuperNode` (istemci tarafı), `ServerApp` / `ClientApp`, `flwr run`, `pyproject.toml` içinde `[tool.flwr.app.config]`, `Context`, `ArrayRecord`/`MetricRecord`, Strategy (FedAvg, FedMedian…), `evaluate_fn` ile **sunucu tarafı merkezi değerlendirme**.
- Flower'ın **simülasyon motoru ile deployment motoru farkı** (ödev ayrı süreç istiyor → deployment).
- `partition-id` ile her SuperNode'a kendi veri parçasını verme (`--node-config`).

### 1.4 Ağ güvenliği / kriptografi
- **TLS 1.2 vs 1.3** el sıkışması: ClientHello/ServerHello, anahtar paylaşımı (ECDHE), sertifika, Finished; TLS 1.3'te sertifikanın da şifreli olması.
- **PKI**: kendi CA'mızı kurmak, CSR, sertifika imzalama, **SAN (subjectAltName)** alanının önemi, güven zinciri, hostname doğrulama.
- **OpenSSL** komutları (anahtar/sertifika üretimi, `openssl s_client`, `openssl x509 -text`).
- **Asimetrik kriptografi**: EC (eliptik eğri) anahtar çiftleri, ECDSA imza, imzalı istek/zaman damgası ile **replay** koruması.
- **Kimlik doğrulama vs yetkilendirme vs gizlilik**: TLS neyi sağlar (kanal gizliliği/bütünlüğü + sunucu kimliği), SuperNode auth neyi sağlar (istemci kimliği + yetkili liste).
- **mTLS** (karşılaştırma için): istemci sertifikası ile alternatif çözüm — raporda tartışma maddesi olabilir.
- Anahtar saklama: dosya izinleri, `.gitignore`, gizli bilgilerin repoya girmemesi, güvenilir açık anahtar kaydının (SuperLink DB) korunması.

### 1.5 Ağ trafiği analizi
- **gRPC** ve **HTTP/2** (Flower'ın taşıma katmanı), **Protocol Buffers** ikili kodlaması — "okunamıyor ≠ şifreli" ayrımının kalbi bu: şifresiz modda protobuf ikili olduğu için göz ile okunmaz ama Wireshark ile **çözümlenebilir** (Decode As → HTTP2, gRPC/protobuf).
- **Wireshark / tshark**: arayüz seçimi, loopback yakalama (Windows'ta Npcap Loopback), Docker ağında yakalama, filtreler (`tcp.port==9092`, `tls.handshake`, `tls.record.content_type==23`), "Decode As".
- Bayt/süre ölçümü: tshark `-z conv,tcp` / `io,stat` istatistikleri.

### 1.6 Saldırgan ML (adversarial / poisoning)
- **Veri zehirleme – label flipping**: yetkili ama kötü niyetli istemci (insider tehdidi).
- Neden TLS/auth bunu durduramaz: güncelleme **geçerli kanaldan, geçerli kimlikle** geliyor; içerik doğrulanmıyor.
- **Bizans-dayanıklı toplulaştırma**: koordinat bazlı **medyan**, **trimmed mean**, **norm clipping**, Krum (4 istemcide Krum'un `n > 2f+2` şartı sağlanmaz → neden seçmediğimizi gerekçelendirmek iyi puan).
- 4 istemcide medyan = ortadaki iki değerin ortalaması → 1 kötü istemciye karşı dayanıklı, ama temiz IID veride hafif performans kaybı / Non-IID'de daha büyük kayıp.
- **Beklenen gözlem**: IID'de 4 istemciden yalnızca 1'i, saldırı etiketlerinin %30'unu çevirince global etkisi ~%7,5 etikete denk gelir → etki **anlamsız** çıkabilir. Ödev bunu öngörüyor; sonucu dürüstçe raporlayıp nedenini tartışacağız (%60 ve %100'de etki daha belirgin olmalı).

### 1.7 Mühendislik/araçlar
- Python sanal ortam + **sürüm kilidi** (`uv` veya `pip-tools`), PyTorch (CPU yeterli), pandas, scikit-learn, matplotlib.
- **Docker / docker-compose** (her istemci ayrı konteyner — en temiz çözüm) veya en az ayrı terminal süreçleri.
- Windows'ta Flower: Docker Desktop (WSL2) önerilir; native Windows'ta da süreçler çalıştırılabilir ama TLS/pcap için Docker ağı daha düzenli.
- Git, loglama (`logging`, JSON/CSV sonuç kayıtları), deney otomasyonu (betikler).

---

## 2. Proje Klasör Yapısı (önerilen)

```
bgt-donem-odevi/
├── README.md                  # sıfırdan kurulum ve çalıştırma
├── YOL_PLANI.md               # bu dosya
├── pyproject.toml             # Flower app + bağımlılıklar
├── uv.lock / requirements.lock
├── .gitignore                 # certs/*.key, keys/*, data/raw, *.pcapng(ham)
├── config/
│   ├── common.yaml            # ortak yapılandırma (seed, oranlar, scaler parametreleri)
│   └── experiments/E1..E6.yaml
├── data/
│   ├── raw/                   # ortak örneklem (teslim edilmez, büyükse)
│   └── processed/             # train/val/test + client_{0..3}_{iid,noniid}.npz
├── src/
│   ├── data/split.py          # 80/10/10 bölme (seed 42)
│   ├── data/partition.py      # IID / Non-IID istemci bölmesi + tablo
│   ├── data/poison.py         # label flipping (%30/60/100)
│   ├── model.py               # MLP 64-32-1
│   ├── train_utils.py         # train/eval, metrikler, karışıklık matrisi
│   ├── centralized.py         # E1
│   └── fl_app/
│       ├── client_app.py      # ClientApp
│       ├── server_app.py      # ServerApp + merkezi değerlendirme
│       └── strategies.py      # FedAvg, FedMedian / norm-clip
├── security/
│   ├── gen_certs.sh           # CA + sunucu sertifikası (SAN'lı)
│   ├── gen_bad_certs.sh       # güvenilmeyen CA (negatif test)
│   └── gen_node_keys.py       # 5 EC anahtar çifti (4 yetkili + 1 kayıtsız)
├── docker/
│   ├── Dockerfile
│   └── docker-compose.yml     # superlink + 4 supernode (+ saldırgan varyant)
├── scripts/
│   ├── run_experiment.sh      # E2..E6 × seed
│   ├── auth_tests.sh          # 4 pozitif + 3 negatif
│   └── capture.sh             # tshark yakalama
├── results/
│   ├── metrics/*.csv|json
│   ├── figures/*.png
│   └── logs/
├── evidence/
│   ├── pcap/plain.pcapng, tls.pcapng
│   ├── tls_reject/
│   └── auth_tests/
└── report/
    └── rapor.pdf
```

---

## 3. Aşama Aşama Yol Haritası

### Faz 0 — Ortam kurulumu (1–2 gün)
1. Python 3.11/3.12, `uv` (veya venv + pip-tools), Git.
2. **Hocanın belirttiği Flower sürümünü öğren** ve kilitle (dokümanlarda şu an v1.45.x var; CLI-managed SuperNode auth yeni sürümlerde). Sürüm farklıysa komutları ona göre uyarlayacağız.
3. PyTorch (CPU), pandas, scikit-learn, matplotlib, pyyaml.
4. Docker Desktop (WSL2), Wireshark + Npcap (loopback desteği işaretli), OpenSSL.
5. Donanım/yazılım bilgisini kaydeden betik (`python -m platform`, `pip freeze`, CPU/RAM).

**Çıktı:** çalışan ortam, `env_info.txt`.

### Faz 1 — Veri hazırlığı (ortak veri seti gelince, 1–2 gün)
1. Ortak örneklemi ve config'i incele: sütunlar, etiket sütunu, NaN/inf, sınıf dağılımı.
2. `split.py`: seed 42 ile **stratified** 80/10/10 → 40k/5k/5k. Bölme indekslerini kaydet.
3. Ölçekleme: **config'teki** parametreleri uygula (kendimiz yeniden hesaplamayacağız).
4. `partition.py`:
   - IID: eğitim kümesi 4 eşit, sınıf oranları korunmuş parça.
   - Non-IID: normal oranları %20/%40/%60/%80 (eşit miktar ~10k'şar) → **veri miktarı + fiili oran tablosu** üret.
5. Val/test sadece sunucu klasöründe; istemci konteynerlerine **mount edilmeyecek** (tehdit modeline yazılacak).

**Savunma sorusu hazırlığı:** "Gerçek FL'de scaler parametrelerini ham veri paylaşmadan nasıl hesaplardınız?" → istemciler yerel toplam/kare toplam/sayı gönderir, sunucu global ortalama/varyansı birleştirir (federe istatistik); güvenli toplulaştırma veya DP ile sızıntı azaltılır; min/max gönderimi uç değerleri sızdırır vb.

### Faz 2 — Aşama A / E1: Merkezi MLP (1–2 gün)
1. `model.py`: `Linear(d,64)-ReLU-Linear(64,32)-ReLU-Linear(32,1)`.
2. `centralized.py`: Adam 1e-3, bs 128, 10 epoch; her epoch eğitim kaybı + doğrulama kaybı/metrikleri; toplam süre; ağırlıkları kaydet.
3. Test: Accuracy, Precision, Attack Recall, F1, FPR + karışıklık matrisi PNG.
4. (Öneri) E1'i de 3 seed'le çalıştırıp referans çizgisi yapmak tabloyu güçlendirir.

### Faz 3 — Aşama B: Flower FL sistemi, önce şifresiz (2–3 gün)
1. Flower app iskeleti (`flwr new` ile başlatılıp düzenlenebilir).
2. `ClientApp`: kendi parçasını (`partition-id` node-config ile) yükler, 1 yerel epoch eğitir, ağırlık + örnek sayısı döner.
3. `ServerApp`: başlangıç ağırlıklarını seed ile üretip **kaydeder**, FedAvg (örnek-ağırlıklı), 10 tur, **her tur sonunda sunucu tarafı val + test değerlendirmesi** (`evaluate_fn`), tur bazlı CSV.
4. Çalıştırma: 1 `flower-superlink` + 4 `flower-supernode` **ayrı süreç/konteyner** (docker-compose).
5. Önce `--insecure` ile uçtan uca çalıştığını doğrula → bu aynı zamanda **E2** konfigürasyonu.
6. IID/Non-IID geçişini config ile yap.

### Faz 4 — Aşama C: TLS + paket analizi (2–3 gün)
1. `gen_certs.sh`: kendi CA → sunucu anahtarı + CSR → CA imzalı sertifika (**SAN: superlink, localhost, 127.0.0.1**).
2. SuperLink: `--ssl-ca-certfile --ssl-certfile --ssl-keyfile`; SuperNode: `--root-certificates ca.crt`.
3. TLS 1.3 doğrulama: `openssl s_client -connect ... -tls1_3` ve Wireshark'ta `tls.handshake.type`, sürüm alanı.
4. **E2 (şifresiz) yakalama**: Decode As → HTTP2 ile gRPC path'leri (`/flwr.proto.Fleet/...`), protobuf yükü içinde ağırlık byte'ları — "okunabilir değil ama çözümlenebilir" gösterimi.
5. **E3 (TLS) yakalama**: ClientHello/ServerHello, Application Data kayıtları; HTTP2 çözülemiyor.
6. **Negatif test**: farklı (güvenilmeyen) bir CA ile imzalı sunucu sertifikası ve/veya yanlış hostname → istemcinin bağlantıyı reddettiği log. Doğrulamayı kapatmak **yasak**.
7. Ağ ölçümleri: tshark ile toplam bayt (gönderilen/alınan), çalışma süresi; TLS ek yükü yorumu.

### Faz 5 — Aşama C2: İstemci kimlik doğrulaması (2 gün)
1. `gen_node_keys.py`: 5 EC anahtar çifti (4 yetkili + 1 "kayıtsız"); anahtarlar `keys/` altında, `.gitignore`'da, izinler kısıtlı.
2. SuperLink: `--enable-supernode-auth`; her SuperNode: `--auth-supernode-private-key`.
3. `flwr supernode register <pub> <federation>` ×4 → `flwr supernode list` çıktısı kanıt.
4. Testler (`auth_tests.sh`):
   - ✅ 4 yetkili istemci bağlanır.
   - ❌ (i) kayıtsız 5. istemci,
   - ❌ (ii) yanlış özel anahtar (kayıtlı açık anahtarla eşleşmeyen),
   - ❌ (iii) `flwr supernode unregister` ile yetkisi kaldırılan istemci.
   - Her biri için sunucu log'u + istemci çıktısı.
5. Rapor: TLS (kanal + sunucu kimliği) vs SuperNode auth (istemci kimliği + yetki listesi) karşılaştırması; anahtar saklama ve SuperLink veritabanının (açık anahtar kaydı) korunması.

### Faz 6 — Aşama B tamamlama: E3 & E4 deneyleri (1 gün)
- E3 (IID+TLS+auth) ve E4 (Non-IID+TLS+auth) × seed 42/43/44.
- Tur bazlı öğrenme eğrileri, son tur metrikleri ortalama ± std.

### Faz 7 — Aşama D: Zehirleme / E5 (1–2 gün)
1. `poison.py`: sadece istemci 1'in **eğitim** verisinde, `label==1` olanların %30/%60/%100'ünü seed'li seçimle 0 yap. Val/test'e dokunma.
2. E5: 3 oran × 3 seed = 9 koşu.
3. Temiz (E3) ile karşılaştır: ΔAttack Recall, ΔFPR, ΔF1; farkı seed std'si ile kıyasla (ör. |Δ| > 2·std ya da basit t-test).
4. Etki küçükse açıkça yaz ve nedenini tartış (1/4 istemci seyreltmesi, MLP'nin gürültüye dayanıklılığı, sınıfların kolay ayrışması).

### Faz 8 — Aşama E: Savunma / E6 (2 gün)
1. Birincil savunma: **koordinat bazlı medyan** (Flower `FedMedian` veya kendi stratejimiz). İkincil (opsiyonel, artı puan): **norm clipping** veya trimmed mean.
2. Gerekçe: 4 istemci, en fazla 1 kötü → medyan dayanıklı; Krum'un şartı sağlanmıyor.
3. E6: E5'teki 3 saldırı × 3 seed + **temiz veride savunma** × 3 seed (maliyet ölçümü).
4. Aynı bölme, aynı test kümesi, aynı tur/epoch bütçesi.

### Faz 9 — Sonuç derleme ve görselleştirme (1–2 gün)
- Tüm deneyleri tek tabloda topla (ortalama ± std).
- Grafikler: tur bazlı eğriler (E2–E6), karışıklık matrisleri, zehirleme oranı vs Attack Recall/F1 (FedAvg vs savunma), Non-IID tablo.

### Faz 10 — Rapor + README + teslim kontrolü (2–3 gün)
- **Rapor (6–10 sayfa)**: giriş, mimari şeması, **tehdit modeli** (varlıklar, aktörler, güven varsayımları: sunucu dürüst-ama-meraklı mı? val/test sunucuda), veri bölünmesi, deney düzeni, metrikler, grafikler, ağ analizi, 5 analiz sorusunun cevabı, sınırlamalar, kaynakça, YZ kullanım beyanı.
- **README**: sıfırdan kurulum, sertifika/anahtar üretimi, her deneyin komutu.
- Son kontrol: `git grep -i "PRIVATE KEY"`, `keys/`, `*.key` teslimde yok; pcap'lerde sır yok.

### Faz 11 — Sözlü savunma provası (sürekli + son 2–3 gün)
- Canlı demo senaryosu: sertifika üret → SuperLink başlat → 4 node register → eğitimi başlat → kayıtsız node reddi → tshark'ta TLS.
- Olası "kod değişikliği" istekleri için hazırlık: tur sayısı/oran değiştirme, savunmayı değiştirme, yeni metrik ekleme, başka istemciyi kötü niyetli yapma.

---

## 4. Takvim Önerisi (teslim: finallerden önceki hafta Pazartesi 17.00)

| Hafta | İş |
|---|---|
| 1 | Faz 0–2: ortam, veri bölme, merkezi MLP (E1) |
| 2 | Faz 3–4: Flower FL (E2), TLS + pcap |
| 3 | Faz 5–6: SuperNode auth testleri, E3/E4 × 3 seed |
| 4 | Faz 7–8: zehirleme (E5), savunma (E6) |
| 5 | Faz 9–11: grafikler, rapor, README, prova |

Toplam koşu sayısı yaklaşık: E1 (1–3) + E2 (1) + E3 (3) + E4 (3) + E5 (9) + E6 (12) ≈ **30 FL koşusu**. 50k kayıt ve küçük MLP ile her koşu birkaç dakika; otomasyon betiğiyle bir gecede biter.

---

## 5. Analiz Soruları — taslak cevap yönleri
1. **TLS hangi tehdide karşı korur?** Ağ dinleme (model güncellemelerinden çıkarım), araya girme/değiştirme (MITM), sahte sunucu. Korumaz: kötü niyetli uç noktalar.
2. **İstemci kimlik doğrulama/yetkilendirme neyi engeller?** Yetkisiz düğümlerin eğitime katılması, Sybil (sahte çoklu istemci), iptal edilmiş istemcilerin dönmesi.
3. **Yetkili istemci neden zehirleyebilir?** Kimlik ≠ dürüstlük; kanal ve kimlik doğru, ama yerel veri/eğitim sunucunun kontrolünde değil.
4. **Non-IID etkisi?** İstemci güncellemeleri farklı yönlere çeker → yavaş/kararsız yakınsama, FedAvg'de performans kaybı; ayrıca savunmaların "aykırı" istemciyi ayırt etmesini zorlaştırır.
5. **Savunmanın faydası ve sınırı?** Medyan tek aykırıyı bastırır; ama temiz veride bilgi kaybı, Non-IID'de dürüst istemciyi de bastırma, çoğunluk kötü niyetliyse çöker, sinsi (küçük) zehirlemeyi yakalayamaz.

---

## 6. Senden beklenenler / açık sorular
- [ ] Ortak örneklem CSV'si ve **ortak yapılandırma dosyası** (scaler parametreleri dahil).
- [ ] Dersin belirttiği **Flower sürümü**.
- [ ] Docker kullanabiliyor muyuz (Docker Desktop kurulu mu)? Yoksa ayrı terminal süreçleriyle mi ilerleyeceğiz?
- [ ] Grup mu bireysel mi? (Görev bölüşümü için)
