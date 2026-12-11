# Relaygate — Webhook Relay Gateway (Dogfooding rustnx)

> Status: **ide / rencana** · Dibuat: 2026-12-09
> Tujuan: menyelesaikan masalah nyata webhook di ERP sekaligus menjadi proyek dogfooding production untuk rustnx.

## Kenapa proyek ini

- **Kebutuhan nyata**, bukan proyek showcase. Lahir dari dua bug konkret di ERP (lihat di bawah).
- **Service terpisah**: ERP tetap di TypeScript, rustnx masuk production tanpa rewrite.
- **Menguji bagian paling kritis rustnx**: data, resilience, background service, auth, telemetry, health checks.
- **Bisa berkembang**: Relaygate → Egress → (mungkin) TraceDock. Uptime Kuma clone bisa memantau semuanya.

## Masalah di ERP saat ini

### 1. Webhook Mengantar ditolak kalau umurnya > 5 menit

`MengantarWebhookVerifier` memakai `maxAgeMs = 5 menit` terhadap `x-timestamp`. Akibatnya:

- Kalau ERP mati > 5 menit, setiap retry dari relay ditolak, dan semuanya berakhir di DLQ.
- Replay dari DLQ untuk event Mengantar selalu gagal.

### 2. Signature Shopee ikut menghitung URL

ERP menyusun URL dari `x-forwarded-proto`, `x-forwarded-host`, dan path request. Kalau relay meneruskan ke host atau path internal lain, signature gagal.

## Solusi inti: verifikasi di relay, re-sign ke ERP

1. **Relay memverifikasi signature provider saat menerima webhook**, selagi masih segar.
   - Untuk Shopee, URL publik diambil dari **konfigurasi per rute** (`public_url`), _bukan_ dari header `X-Forwarded-*`, karena header bisa dipalsukan.
2. Setelah lolos, **relay menandatangani amplopnya sendiri** ke ERP memakai format [Standard Webhooks](https://www.standardwebhooks.com/) (lihat `docs/decisions/0001-adopt-standard-webhooks.md`):
   ```
   webhook-id:        <event_id>
   webhook-timestamp: <delivery_ts>
   webhook-signature: v1,<base64(HMAC_SHA256(relay_secret, "{id}.{ts}.{body}"))>
   ```

   - `delivery_ts` = waktu pengiriman saat itu, jadi selalu segar, termasuk saat retry dan replay.
   - Signature dibandingkan secara constant-time oleh library `standardwebhooks`.
   - **Rotasi secret**: beberapa signature dipisah spasi dalam satu header `webhook-signature`, jadi ERP menerima secret aktif dan sebelumnya sekaligus.
   - Header asli dari provider ikut diteruskan sebagai `X-Relay-Original-*` untuk audit.
3. **ERP menerima dua jalur**: signature provider (langsung, sebagai cadangan) atau signature relay. Batas 5 menit hanya berlaku terhadap `webhook-timestamp`.
4. Perubahan di ERP kecil: **satu `RelaySignatureVerifier` bersama** (tipis di atas library `standardwebhooks`) untuk endpoint Shipping, Marketplace, dan Payment.
5. Konsekuensinya, secret provider juga harus disimpan di relay. Relay jadi target bernilai tinggi, jadi lindungi dengan baik.

## Desain per fitur

### Penyimpanan: SQLite WAL

- `journal_mode=WAL`, `synchronous=FULL`. Dengan `NORMAL`, commit terakhir bisa hilang saat listrik mati atau OS crash.
- **Kirim 200 ke provider hanya setelah commit.**
- Satu writer, plus `busy_timeout`.
- File di satu disk, dan di-backup dengan Litestream (lihat [Backup](#backup-litestream)).

### Retry dengan exponential backoff

- Dicoba ulang: **5xx, timeout, error koneksi, 408, 429**.
- 4xx lainnya permanen dan **langsung masuk DLQ**.
- Hormati `Retry-After`, beri jitter, dan batasi total waktunya (misalnya 24 jam) sebelum masuk DLQ.
- **Kontrak respons ERP**: event duplikat dibalas 2xx, atau 409 dianggap sudah terkirim.

### Deduplikasi

- Unique key: `(provider, coalesce(provider_event_id, sha256(raw_body)))`. Tidak semua provider punya event id (misalnya mutasi Moota).
- Teruskan ke ERP dengan `webhook-id` sebagai kunci idempotensi tambahan. **Inbox ERP tetap menjadi penjaga utamanya.**

### Urutan event (perlu diputuskan sejak awal)

- **Rekomendasi**: kirim paralel, dan buat ERP tahan terhadap urutan yang acak. Caranya, anggap webhook cuma pemicu lalu ambil status terbaru dari API provider, atau terapkan state machine yang statusnya cuma boleh maju.
- Alternatif: FIFO per kunci (`order_sn` atau nomor resi). Risikonya, satu event yang gagal terus akan memacetkan semua event di belakangnya untuk kunci yang sama.

### Dashboard dan replay 1-klik

- Isinya data pribadi (alamat pembeli, nama pengirim transfer Moota), jadi **wajib di balik login** (nanti Zitadel lewat OIDC). Jangan dibuka ke publik.
- Audit log: siapa yang melakukan replay dan kapan.
- Samarkan header rahasia (`Authorization`, signature) di tampilan. Sudah diterapkan: API admin mengirim header signature provider dan header yang tampak seperti kredensial dalam bentuk tersamar (4 karakter awal dan panjangnya).
- Retensi otomatis: event terkirim dihapus setelah 30 hari, DLQ setelah 90 hari (`Relay:Retention:DeliveredDays` dan `Relay:Retention:DeadDays`, `0` = simpan selamanya). Event yang belum terkirim tidak pernah dihapus. Sudah diterapkan sejak fase 1.

### Fan-out ke sandbox atau laptop (nanti)

- Jangan teruskan data production mentah ke luar server production. Samarkan dulu, atau batasi ke event tertentu.

### Deploy tanpa root

- `systemd --user` dengan `loginctl enable-linger`, port di atas 1024, dan Caddy di depan untuk TLS.

## Monitoring & alert

### Metrics (Prometheus `/metrics` via `map_metrics`)

| Metric                                           | Jenis     | Keterangan                                                           |
| ------------------------------------------------ | --------- | -------------------------------------------------------------------- |
| `airlock_ingest_total{provider,result}`        | counter   | Webhook masuk (`accepted`, `duplicate`, `bad_signature`, `missing_header`, `error`)    |
| `airlock_queue_depth{provider}`                | gauge     | Event yang belum terkirim                                            |
| `airlock_oldest_pending_age_seconds{provider}` | gauge     | Umur event tertua di antrean (**sinyal utama antrean menumpuk**)     |
| `airlock_dlq_depth{provider}`                  | gauge     | Jumlah event di DLQ                                                  |
| `airlock_deliveries_total{provider,outcome}`   | counter   | `delivered`, `retry`, `dead`                                         |
| `airlock_delivery_duration_seconds{provider}`  | histogram | Latensi pengiriman ke ERP                                            |
| `airlock_last_ingest_timestamp{provider}`      | gauge     | Kapan terakhir ada webhook masuk per provider                        |
| `airlock_db_size_bytes`, disk free             | gauge     | Kapasitas                                                            |

### Health checks (`rustnx::health_checks`)

- `/health/live`: proses hidup.
- `/health/ready`: DB bisa ditulis, disk cukup, worker pengiriman berjalan.
- `/health/queue`: **`Degraded` atau `Unhealthy` berdasarkan ambang antrean dan DLQ.** Endpoint ini bisa dipantau langsung oleh Uptime Kuma (monitor HTTP) tanpa perlu Prometheus.

### Aturan alert

| Alert                         | Kondisi (contoh)                                                             | Level                                                             |
| ----------------------------- | ---------------------------------------------------------------------------- | ----------------------------------------------------------------- |
| **DLQ bertambah**             | `increase(airlock_dlq_depth[10m]) > 0`                                     | Warning. **Critical untuk provider pembayaran** (Midtrans, Moota) |
| **Antrean menumpuk (umur)**   | `oldest_pending_age > 5m`                                                    | Warning                                                           |
|                               | `oldest_pending_age > 30m`                                                   | Critical (ERP kemungkinan mati)                                   |
| **Antrean menumpuk (jumlah)** | `queue_depth > 500` selama 10 menit                                          | Warning                                                           |
| Lonjakan signature gagal      | `rate(ingest_total{result="bad_signature"}[10m]) > 0.1/s`                    | Warning (secret salah, atau ada yang mencoba menyerang)           |
| Header signature hilang       | `rate(ingest_total{result="missing_header"}[10m]) > 0`                        | Warning (proxy membuang header, mis. nginx dengan underscore)    |
| Provider diam                 | Tidak ada ingest dari provider aktif selama > N jam (sesuaikan per provider) | Warning (rute Caddy atau pengaturan webhook di provider rusak)    |
| Relaygate down                | `/health/live` gagal                                                         | Critical (Uptime Kuma)                                            |
| Backup tertinggal             | Litestream lag > 5 menit atau ada error replikasi                            | Critical                                                          |
| Disk                          | Pemakaian > 80%                                                              | Warning                                                           |

Saluran alert: Telegram atau Discord lewat Uptime Kuma atau Grafana Alerting.

## Backup (Litestream)

- **Replikasi WAL terus-menerus** ke storage S3-compatible (Cloudflare R2, Backblaze B2, atau MinIO).
- Jalankan aplikasi sebagai child process Litestream supaya replikasi selalu aktif:
  ```bash
  litestream restore -if-db-not-exists -if-replica-exists /var/lib/relaygate/relaygate.db
  litestream replicate -exec "/usr/local/bin/relaygate"
  ```
- Contoh `litestream.yml`:
  ```yaml
  addr: ":9091" # metrics Litestream untuk alert lag atau error
  dbs:
    - path: /var/lib/relaygate/relaygate.db
      replicas:
        - type: s3
          bucket: relaygate-backup
          path: prod
          endpoint: https://<account>.r2.cloudflarestorage.com
          retention: 168h # 7 hari point-in-time restore
          snapshot-interval: 24h
  ```
- **Biarkan Litestream yang mengelola checkpoint.** Jangan jalankan `wal_checkpoint(TRUNCATE)` atau `VACUUM` manual tanpa memahami efeknya ke replikasi.
- **Keamanan**: bucket private, server-side encryption aktif, dan kredensial dengan hak minimum (cuma bucket ini), karena isinya data pribadi.
- **Batasan**: replikasinya async, jadi kalau disk rusak, data beberapa detik terakhir bisa hilang. Ini bisa diterima.
- **Latihan restore bulanan**: `litestream restore` ke lokasi sementara → `PRAGMA integrity_check` → bandingkan jumlah baris. Backup yang tidak pernah dicoba restore belum terbukti bisa dipakai.
- Secret (provider dan relay) **tidak disimpan di DB**, dan di-backup terpisah (password manager atau secret store).

## Egress gateway (fase 3, kebutuhan sekunder)

Reverse proxy per provider untuk panggilan keluar dari ERP, misalnya:
`http://egress.internal/shopee/api/v2/...` → `https://partner.shopeemobile.com/api/v2/...`

- Pakai reverse proxy, bukan forward proxy CONNECT, karena isi request harus bisa dilihat dan dicatat. Path harus sama persis, karena signature Shopee dan TikTok ikut menghitung path.
- **Allowlist host upstream** (mencegah SSRF). Hanya bisa diakses dari jaringan internal, dengan token antar-service.
- Log setiap panggilan (method, path, status, latensi, ukuran, body). Samarkan `Authorization`, `sign`, `access_token`, `partner_key`.
- Body besar (PDF label) dialirkan langsung. Yang disimpan cukup metadata dan hash.
- Correlation id (`X-Request-Id`, nomor order, atau AWB), lalu disambungkan dengan webhook di relaygate.
- Timeout dan batas body per rute, batas panggilan paralel per provider, circuit breaker (`503 upstream-open`).
- **Retry hanya untuk GET atau request yang membawa idempotency key.** POST (membuat pengiriman atau paket) tidak di-retry otomatis.
- Metrics dan alert per provider: tingkat error dan latensi p95.
- ⚠️ **Egress jadi satu titik gagal untuk semua panggilan keluar ERP.** Sediakan flag di ERP untuk memanggil provider langsung sebagai cadangan.

**Nanti, atau mungkin tidak sama sekali**: rate limit per toko (token bucket), cache GET (daftar area atau kurir, daftar bank), mode rekam dan putar ulang untuk sandbox, simulasi gangguan, egress yang memegang kredensial (mulai dari Moota, Mengantar, Resend, dan Midtrans; refresh token Shopee dan TikTok paling akhir).

## Fase

| Fase                 | Isi                                                                                                                                                                                                                                          | Target                    |
| -------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------- |
| **1. Relaygate MVP** | Rute Mengantar dan Shopee, verifikasi signature, SQLite FULL, 200 setelah commit, dedup, re-sign, retry per jenis kegagalan, DLQ, replay lewat admin API, **metrics, health checks, alert dasar, Litestream**. ERP: `RelaySignatureVerifier` | **2 minggu**              |
| 2. Dashboard         | Login OIDC (Zitadel), audit replay, penyamaran header, retensi, provider lain (Midtrans, Moota, TikTok)                                                                                                                                      | Setelah fase 1 stabil     |
| 3. Egress dasar      | Reverse proxy, allowlist, logging plus penyamaran, correlation id, timeout, circuit breaker, batas paralel                                                                                                                                   |                           |
| Nanti                | Rate limit per toko, cache, rekam dan putar ulang, simulasi gangguan, egress pemegang kredensial, fan-out                                                                                                                                    | Kalau memang terasa perlu |

Evaluasi setelah 2 minggu: seru dan ada hasilnya → lanjut. Bosan → ganti proyek, dengan alasan yang jelas.

## Celah rustnx yang ditemukan (backlog framework)

1. **Pragma koneksi SQLite** (`journal_mode`, `synchronous`, `busy_timeout`) belum bisa dikonfigurasi di `rustnx-data`. → _Fase 1_
2. **HTTP client bawaan** yang terhubung ke `ResiliencePipeline` dan `traceparent` belum ada. → _Fase 1_
3. **Batas body per rute**: `max_body_size_bytes` baru bisa diatur global. → _Fase 1 (nice to have)_
4. **OIDC**: JWT sudah mendukung `with_algorithm(RS256, ..)`, tapi belum ada pengambilan kunci dari JWKS, rotasi kunci, maupun alur login authorization code plus cookie session. → _Fase 2_
5. **Rate limiter untuk panggilan keluar** (token bucket per kunci). Yang ada sekarang cuma untuk request masuk. → _Fase 3_

Sudah tersedia: raw body `&Bytes` (untuk HMAC), `BackgroundService` plus restart policy, `ResiliencePipeline`, Prometheus metrics, health checks dengan status `Degraded`, dan telemetry.

## Konten "build in public"

- Before/after: bug 5 menit Mengantar dan bagaimana re-sign menyelesaikannya.
- Desain antrean SQLite yang tahan crash (`synchronous=FULL`, 200 setelah commit, Litestream).
- Screenshot Studio: trace dari webhook ke relaygate ke ERP.
- Angka: jumlah event yang sudah diproses, pemakaian memori, latensi.

## Ide lain (parkir, jangan dikerjakan sekarang)

- Tower adapter untuk `WebApplication` (feature `tower`, plus hook `.layer()` di server).
- Uptime Kuma clone, sekaligus untuk memantau relaygate dan ERP.
- TraceDock: dashboard untuk melacak dan me-replay operasi async yang gagal (evolusi relaygate plus penerimaan OTLP).
- HRMS ringan terinspirasi Frappe HR (tanpa DocType engine).
- Job board atau direktori Rust Indonesia.
