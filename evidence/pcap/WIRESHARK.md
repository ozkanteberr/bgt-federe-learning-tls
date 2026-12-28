# Ağ kayıtlarını Wireshark ile inceleme

Kayıtlar `tcpdump -i any tcp port 8000` ile SuperLink konteynerinin ağ ad alanında alındı (`docker/compose.yml` → `capture` servisi). Bağlantı katmanı Linux "cooked" SLL2'dir. Bu yüzden Ethernet MAC adresi görünmez; IP, port ve TCP olduğu gibi görünür.

| Dosya | Koşu | İçerik |
|---|---|---|
| `plain.pcap` / `plain.annotated.pcapng` | 2 turluk şifresiz deneme (`--insecure`) | düz HTTP/1.1 + protobuf |
| `tls.pcap` / `tls.annotated.pcapng` | 2 turluk TLS denemesi | TLS 1.3 el sıkışması + şifreli kayıtlar |
| `E2_iid_seed42.pcap` / `.annotated.pcapng` | E2, tohum 42, 10 tur | şifresiz deney |
| `E3_iid_seed42.pcap` / `.annotated.pcapng` | E3, tohum 42, 10 tur | TLS + SuperNode kimlik doğrulaması |

Ham `.pcap` dosyaları boyutları nedeniyle git'te değildir; teslim arşivinde vardır (`python -m fedids.package`). `.annotated.pcapng` dosyaları aynı paketleri taşır, ek olarak paket yorumları içerir. Yorumları `python -m fedids.security.pcap_annotate <pcap>...` üretir; yorumların çerçeve numaraları `annotations.json` dosyasındadır.

## Adım adım

1. **Dosyayı açın:** `E3_iid_seed42.annotated.pcapng`. *Statistics → Capture File Properties* penceresinde dosya açıklaması ve tüm paket yorumları listelenir.
2. **Yorumlu paketleri süzün:** `frame.comment` (Wireshark 4.x) veya `pkt_comment` (3.x). Her yorum o paketin neyi kanıtladığını söyler.
3. **Port 8000'i çözümletin.** Wireshark port 8000'i kendiliğinden tanımaz.
   - TLS kaydında: *Analyze → Decode As… → TCP port 8000 → TLS*.
   - Şifresiz kayıtta: aynı yoldan *HTTP* seçilir.
   - Not: föydeki "HTTP2" ipucu eski Flower sürümleri içindir. Flower 1.44 Fleet API'si **HTTP/1.1 + protobuf gövde** kullanır. HTTP2 seçilirse paketler çözülmez.

## TLS kaydında gösterilecekler (`E3_iid_seed42` / `tls`)

| Filtre | Görülen |
|---|---|
| `ip.dst == 172.19.0.2 && tcp.dstport == 8000` | Hedef IP ve port. TLS'te de açıktadır. |
| `tls.handshake.type == 1` | ClientHello: `supported_versions` = TLS 1.3, `key_share` (ECDHE), SNI. Düğümlerde SNI `superlink`'tir; IP ile bağlanan CLI ve ServerApp'te SNI yoktur. |
| `tls.handshake.type == 2` | ServerHello: TLS 1.3, `TLS_AES_256_GCM_SHA384`. |
| `tls.record.opaque_type == 23` | Şifreli uygulama kayıtları. Yalnızca uzunluk görünür. (`content_type == 23` TLS 1.3'te boş döner; Wireshark şifreli kaydın dış türünü `opaque_type` alanında gösterir.) |
| `http` | **Hiç paket yok.** HTTP istekleri TLS içinde taşınır. |

TLS 1.3'te sunucu sertifikası ServerHello'dan sonra şifreli gelir. Bu yüzden `tls.handshake.type == 11` (Certificate) **görünmez**; TLS 1.2 olsaydı görünürdü. Sertifika zinciri ve SAN kanıtı ayrıca `evidence/tls/` altındadır (`openssl x509 -text`, `openssl verify`, `tls_report.json`).

## Şifresiz kayıtta gösterilecekler (`E2_iid_seed42` / `plain`)

| Filtre | Görülen |
|---|---|
| `http.request` | `POST /v1/fleet/register-node`, `activate-node`, `pull-messages`, `push-object`... Yöntem, yol ve başlıklar okunur. `127.0.0.1` üzerindeki `/v1/runtime/*` istekleri, konteyner içindeki ServerApp sürecinin SuperLink ile konuşmasıdır. |
| `http.request.uri contains "push-object"` | İstemcinin model güncellemesini gönderdiği istekler. |
| `frame contains "train-loss"` | Protobuf gövdesindeki metrik adları ve yanındaki float değerler. |
| *Follow → HTTP Stream* | Bir isteğin tamamı: başlıklar ve protobuf gövdesi. |

**"Okunamaz ≠ şifreli".** Protobuf ikili bir *kodlamadır*: alan numarası + tip + değer. Şemayı bilen herkes `.proto` dosyasıyla (Flower açık kaynak) gövdeyi tam çözer; ağırlıklar ham float32 dizisidir. Şifreleme olduğunun kanıtı şunlardır:

1. TLS kayıt başlığı (content type 23);
2. el sıkışmasında anlaşılan AEAD şifre takımı;
3. anahtar olmadan hiçbir alanın çözülememesi.

## tshark ile bağımsız doğrulama

Kendi ayrıştırıcımızın (`pcap_report`) sayıları Wireshark 5.0.1 / tshark ile ayrıca doğrulandı. Komutlar ve çıktılar [`tshark_checks.txt`](tshark_checks.txt) dosyasındadır. E3 tohum 42 sonuçları:
- 123 ServerHello'nun (93'ü dört istemcinin) hepsi `0x0304` (TLS 1.3) / `0x1302` (TLS_AES_256_GCM_SHA384);
- SNI: 93 `superlink`, 30 boş;
- açıkta Certificate mesajı: 0;
- şifreli kayıt: 11.779, bunun 6.763'ü dört istemcinin (opaque_type 23);
- port 8000 HTTP olarak zorlanınca çözülen istek: 0.

E2'de ise tüm HTTP/1.1 istek yolları sayılabiliyor (641 `pull-object`, 640 `push-object`...). Dört açıklamalı pcapng'deki yorumlar da tshark'ta okunuyor.

## Trafik miktarı

*Statistics → Conversations → TCP* bağlantı başına bayt sayısını, *Statistics → Protocol Hierarchy* TLS/HTTP oranını verir. Aynı sayılar `evidence/pcap/report.json` ve `results/traffic.csv` dosyalarında da vardır (`pcap_report`).

Yakalama SuperLink konteynerinin içinden yapıldığı için üç ayrı trafik içerir. TLS bedeli yalnızca ilk satırdan hesaplanır (üç tohum ortalaması):

| Kaynak | E2 | E3 | Fark |
|---|---|---|---|
| Dört istemci (172.19.0.3–172.19.0.6) | 4,85 MB | 5,45 MB | **+%12,4** |
| Konteynerin içindeki ServerApp (127.0.0.1) | 3,11 MB | 3,29 MB | +%5,9 |
| Ana makinedeki `flwr` komutları (172.19.0.1) | 0,15 MB | 0,20 MB | +%34,0 |
| Yakalamanın tamamı | 8,11 MB | 8,95 MB | +%10,3 |

Yalnızca istemci trafiğini gösteren filtre: `ip.addr in {172.19.0.3 .. 172.19.0.6}`
