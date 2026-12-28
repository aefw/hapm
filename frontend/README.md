# HAProxy Manager (HAPM)

> Platform manajemen HAProxy terpusat — open-source, self-hosted, production-ready.

---

## Apa Itu HAPM?

**HAProxy Manager (HAPM)** adalah aplikasi web yang memungkinkan tim DevOps, SysAdmin, dan Engineer mengelola **seluruh node HAProxy** dari satu dashboard terpusat — tanpa perlu SSH manual ke setiap server.

HAProxy adalah load balancer dan proxy server paling populer di dunia, digunakan oleh perusahaan seperti GitHub, Twitter, dan Airbnb. Namun selama ini, mengelolanya membutuhkan skill teknis tinggi dan akses langsung ke server. **HAPM hadir untuk mengubah itu.**

---

## Masalah yang Dipecahkan

Ini bukan soal fitur. Ini soal masalah nyata yang dihadapi tim teknis setiap hari:

```
❌ SSH ke 10 server berbeda hanya untuk update satu domain
❌ Config HAProxy berubah di server tapi tidak ada yang tahu siapa yang mengubah
❌ Deploy gagal → rollback manual → downtime berjam-jam
❌ Certificate SSL expired karena tidak ada yang memantau
❌ Junior engineer takut menyentuh HAProxy karena syntax rumit
❌ Tidak ada jejak perubahan untuk kebutuhan audit keamanan
```

Dengan HAPM:

```
✅ Satu dashboard untuk semua node — tidak perlu SSH lagi
✅ Audit log lengkap — siapa, kapan, perubahan apa
✅ Rollback satu klik ke revisi manapun
✅ Indikator SSL expiry + renew otomatis via Let's Encrypt
✅ UI visual untuk routing — tidak perlu hafal syntax HAProxy
✅ RBAC — Viewer bisa lihat, Operator bisa edit, Admin bisa deploy
```

---

## Fitur Utama

```
Dashboard          → Overview semua node, status, dan deployment terakhir
Nodes              → Manajemen server HAProxy via SSH
Backend Pools      → Round-robin, least-conn, source hashing + health check
Domains            → Routing domain ke backend, SSL terminate/passthrough
SSL Certificates   → Upload manual atau Let's Encrypt otomatis
Deployments        → 6-tahap pipeline: generate → validate → backup → upload → reload → verify
Replications       → Sinkronisasi config antar node + drift detection
Config Revisions   → History lengkap setiap perubahan, diff viewer, rollback
Audit Logs         → Trail semua aksi dengan user, IP, dan timestamp
Settings           → Profil, ganti password, informasi sistem
```

---

## Gratis Sepenuhnya

**Rp 0.** HAPM adalah **100% open-source** di bawah lisensi MIT.

Tidak ada biaya lisensi, biaya per-node, biaya per-user, atau subscription bulanan. Satu-satunya yang Anda butuhkan adalah server untuk menjalankan HAPM — yang bisa semudah sebuah VPS kecil.

Bandingkan dengan alternatif komersial seperti NGINX Plus (USD 2.500+/tahun):

| Komponen | HAPM | Alternatif Komersial |
|---|---|---|
| Lisensi software | **Rp 0** | Rp 35.000.000+/tahun |
| Setup & konfigurasi | **1–2 jam** | Berminggu-minggu |
| Training tim | **< 1 hari** | Kursus khusus |
| Maintenance | **Minimal** (SQLite, single binary) | DBA + infra ops |
| Lock-in vendor | **Tidak ada** (MIT license) | Sangat tinggi |

**Biaya tersembunyi yang hilang dengan HAPM:**
- Waktu engineer yang habis untuk config manual
- Downtime akibat human error saat deploy
- Biaya audit keamanan karena tidak ada jejak perubahan

---

## Dijalankan di Mana Saja

HAPM dirancang untuk **self-hosted** — Anda yang kontrol data sepenuhnya:

| Environment | Cara Deploy |
|---|---|
| VPS / Bare Metal | Binary tunggal + SQLite, jalankan langsung |
| Docker | `docker-compose up -d` |
| Kubernetes | Helm chart (roadmap) |
| Akses via Browser | PWA — bisa diinstall seperti app native |
| Akses via Mobile | APK Android / iOS App |

Tidak ada data yang keluar dari infrastruktur Anda. **100% on-premise.**

---

## Untuk Siapa?

| Pengguna | Keuntungan |
|---|---|
| **Startup & Scale-up** | Load balancing profesional tanpa biaya lisensi |
| **Tim DevOps** | Kurangi toil dari manajemen HAProxy manual |
| **Hosting Provider** | Dashboard HAProxy sebagai nilai tambah ke klien |
| **Enterprise** | Audit trail & RBAC untuk compliance keamanan |
| **Developer Solo** | Kelola infrastruktur pribadi dengan UI yang bersih |

---

## Mudah Digunakan

HAPM dirancang dengan prinsip **zero-friction operations**:

**Untuk pengguna harian:**
- Login → Dashboard → Kelola — semua dalam 3 langkah
- Tidak perlu tahu syntax HAProxy untuk menambah domain atau backend
- Responsive di desktop, tablet, dan HP
- Bisa diinstall sebagai PWA — shortcut di homescreen

**Untuk administrator:**
- Deploy: single binary atau `docker-compose up`
- Database: SQLite (zero-config) atau MariaDB untuk skala besar
- Backup: cukup copy satu file `.db`
- Update: ganti binary, selesai

**Untuk developer yang ingin berkontribusi:**
- Framework7 + Vanilla JS — tidak ada framework kompleks
- Clean Architecture di sisi backend (Go)
- REST API yang terdokumentasi

---

## Transparan dan Real-time

Sistem yang baik tidak membuat pengguna bertanya-tanya apa yang sedang terjadi:

| Informasi | Cara ditampilkan |
|---|---|
| Status deploy | Progress 6 tahap yang terlihat langsung di UI |
| Error & pesan | Dialog yang jelas dengan pesan mudah dipahami |
| Perubahan config | Diff viewer — lihat apa yang berubah sebelum deploy |
| Status node | Badge Online/Offline/Unknown selalu ter-update |
| SSL expiry | Indikator hari tersisa, merah jika < 14 hari |
| Aktivitas tim | Audit log dengan nama user, waktu, dan detail aksi |
| Drift config | Deteksi otomatis jika config live berbeda dari database |

---

## Screenshot

```
┌─────────────────────────────────────────────────────────────┐
│  HAProxy     │  Dashboard                     [ Refresh ]   │
│  Manager     │─────────────────────────────────────────────│
│──────────────│  Nodes    Backends  Domains   Deployments    │
│  Dashboard   │   12        8         24          156        │
│  ─────────── │  online   pools    aktif     30 hari ini     │
│  Nodes       │                                              │
│  Backends    │  Status Nodes                                │
│  Domains     │  ┌──────────────────────────────────────┐   │
│  SSL         │  │ web-01   192.168.1.10  ● Online  2.8 │   │
│  ─────────── │  │ web-02   192.168.1.11  ● Online  2.8 │   │
│  Deployments │  │ db-lb    192.168.1.20  ● Online  2.6 │   │
│  Replications│  └──────────────────────────────────────┘   │
│  Revisions   │                                              │
│  ─────────── │  Deployment Terakhir                        │
│  Audit       │  ┌──────────────────────────────────────┐   │
│  Settings    │  │ web-01   ● success   verify   5m lalu │   │
│              │  │ web-02   ● success   verify   1j lalu │   │
│  ● admin     │  └──────────────────────────────────────┘   │
│  superadmin  │                                              │
└─────────────────────────────────────────────────────────────┘
```

---

## Teknologi

| Layer | Teknologi | Alasan |
|---|---|---|
| Backend | Go (net/http) | Zero-framework, binary tunggal, performa tinggi |
| Database | SQLite / MariaDB | Self-hosted friendly, zero-config |
| Security | Argon2id + AES-256-GCM + JWT | OWASP recommended |
| Frontend | Framework7 + Vanilla JS | PWA + Capacitor, tanpa React/Vue |
| Mobile | Capacitor | Android & iOS dari satu codebase |
| Deploy | Docker / systemd | Fleksibel untuk semua environment |

---

## Instalasi Cepat

### Via Docker

```bash
git clone https://github.com/aefw/haproxy-manager.git
cd haproxy-manager

cp .env.example .env
nano .env  # isi APP_ENCRYPTION_KEY, APP_JWT_ACCESS_SECRET, dll

docker-compose up -d

# Akses di http://localhost:8080
# Login default: admin / admin123 — ganti segera setelah login pertama
```

### Via Binary

```bash
wget https://github.com/aefw/haproxy-manager/releases/latest/download/hapm-linux-amd64

chmod +x hapm-linux-amd64
cp .env.example .env
# Edit .env sesuai kebutuhan

./hapm-linux-amd64
```

---

## Persyaratan Sistem

| Komponen | Minimum | Rekomendasi |
|---|---|---|
| OS | Linux (Ubuntu 20.04+) | Ubuntu 22.04 LTS |
| RAM | 256 MB | 512 MB+ |
| Disk | 100 MB | 1 GB+ |
| HAProxy di node | 1.8+ | 2.6+ |
| Browser | Chrome 90+ | Chrome/Firefox terbaru |

---

## Keamanan

HAPM dibangun dengan **security-first** dari pondasi:

- **Password**: Argon2id — tahan GPU attack, OWASP recommended
- **SSH Keys**: AES-256-GCM dengan encryption key dari environment — tidak pernah tersimpan plaintext
- **Token**: JWT HS512 dengan access token 15 menit + rotating refresh token 7 hari
- **Rate limiting**: 5 request/menit untuk login, lockout otomatis setelah 5 kali gagal
- **RBAC**: 4 level role (SuperAdmin, Admin, Operator, Viewer)
- **Audit trail**: Semua aksi dilog dengan IP, user agent, dan timestamp

---

## Kontribusi

HAPM menerima kontribusi dalam bentuk apapun:

- **Bug report** — Buka Issue di GitHub
- **Feature request** — Diskusikan di GitHub Discussions
- **Pull request** — Fork → Branch → PR
- **Dokumentasi** — Perbaikan atau panduan tambahan
- **Testing** — Laporan hasil test di berbagai environment

---

## Lisensi

**MIT License** — Bebas digunakan, dimodifikasi, dan didistribusikan untuk keperluan apapun, termasuk komersial.

---

## Repository

| Komponen | Repository |
|---|---|
| Backend (Go) | [github.com/aefw/haproxy-manager](https://github.com/aefw/haproxy-manager) |
| Frontend (Framework7) | [github.com/aefw/haproxy-manager-frontend](https://github.com/aefw/haproxy-manager-frontend) |

---

*"Infrastruktur yang kuat tidak harus rumit untuk dikelola."*
