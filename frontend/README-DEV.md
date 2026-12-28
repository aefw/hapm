# HAPM Frontend — Panduan Developer

> Panduan lengkap untuk setup development, build PWA, dan build APK Android/iOS.

---

## Daftar Isi

1. [Prasyarat](#1-prasyarat)
2. [Setup Development](#2-setup-development)
3. [Struktur Project](#3-struktur-project)
4. [Pola Koding](#4-pola-koding)
5. [Konfigurasi Environment](#5-konfigurasi-environment)
6. [Build PWA](#6-build-pwa)
7. [Build Android APK](#7-build-android-apk)
8. [Build iOS App](#8-build-ios-app)
9. [Deploy ke Production](#9-deploy-ke-production)
10. [Troubleshooting](#10-troubleshooting)

---

## 1. Prasyarat

Pastikan tools berikut sudah terinstall sebelum memulai:

| Tool | Versi Minimum | Cek Versi |
|---|---|---|
| Node.js | 18.x | `node -v` |
| npm | 9.x | `npm -v` |
| Java JDK | 17 (untuk Android) | `java -version` |
| Android Studio | Electric Eel+ | — |
| Xcode | 14+ (macOS, untuk iOS) | `xcodebuild -version` |

---

## 2. Setup Development

### 2.1 Clone dan Install

```bash
# Clone repository (monorepo — backend + frontend)
git clone https://github.com/aefw/hapm.git
cd hapm/frontend

# Install dependencies
npm install
```

### 2.2 Konfigurasi

```bash
# Set config ke mode development
cp src/js/config-dev.js src/js/config.js

# Edit jika perlu (API URL, dll)
nano src/js/config.js
```

Isi `src/js/config.js`:

```js
let config = {
  app_version : '1.0.0',
  app_name    : 'HAProxy Manager',
  bundle_id   : 'com.indonetsoft.clients.hapm',
  api_url     : '/api/v1',  // ← proxy ke backend :8080
  debug       : true,
};

export default config;
```

### 2.3 Jalankan Backend

Frontend membutuhkan backend HAPM berjalan. Jalankan dari `../backend` (monorepo yang sama):

```bash
# Di terminal lain — folder backend
cd ../backend
go run ./cmd/hapm
# Backend berjalan di http://localhost:8282 (default APP_PORT)
```

### 2.4 Jalankan Development Server

```bash
npm run dev
# Buka http://localhost:3000
```

Vite akan otomatis proxy `/api/*` ke `http://localhost:8080` sesuai konfigurasi di `vite.config.js`.

---

## 3. Struktur Project

```
hapm/frontend/
├── src/
│   ├── index.html              ← Entry point HTML
│   ├── manifest.json           ← PWA manifest
│   ├── app.f7                  ← Root component: sidebar + view-main
│   │
│   ├── js/
│   │   ├── app.js              ← Framework7 initialization
│   │   ├── config.js           ← Config aktif (jangan di-commit)
│   │   ├── config-dev.js       ← Config development
│   │   ├── config-publish.js   ← Config production
│   │   └── capacitor-app.js    ← Capacitor event handlers
│   │
│   ├── css/
│   │   └── app.css             ← Custom styles (sidebar, table, badge, dll)
│   │
│   ├── router/
│   │   └── routes.js           ← Definisi semua route + auth guard
│   │
│   ├── services/               ← API layer (fetch-based, bukan axios)
│   │   ├── api.js              ← Base: JWT inject, auto-refresh, error handling
│   │   ├── auth.service.js
│   │   ├── node.service.js
│   │   ├── backend.service.js
│   │   ├── domain.service.js
│   │   ├── ssl.service.js
│   │   ├── deployment.service.js
│   │   ├── replication.service.js
│   │   └── audit.service.js
│   │
│   ├── stores/
│   │   └── store.js            ← Framework7 createStore (combined state)
│   │
│   ├── utils/
│   │   ├── storage.js          ← localStorage: token & user helpers
│   │   └── format.js           ← Date, status label, role formatters
│   │
│   ├── pages/                  ← Halaman (.f7 component)
│   │   ├── login.f7
│   │   ├── dashboard.f7
│   │   ├── nodes/
│   │   ├── backends/
│   │   ├── domains/
│   │   ├── ssl/
│   │   ├── deployments/
│   │   ├── replications/
│   │   ├── revisions/
│   │   ├── audit/
│   │   ├── settings/
│   │   └── 404.f7
│   │
│   └── components/             ← Reusable components (.f7)
│       ├── StatusBadge.f7
│       ├── NodeStatusIndicator.f7
│       ├── DeploymentProgress.f7
│       └── LoadingOverlay.f7
│
├── package.json
├── vite.config.js
├── capacitor.config.json
└── www/                        ← Output build (auto-generated, gitignored)
```

---

## 4. Pola Koding

### 4.1 Framework7 Component (.f7)

Setiap halaman dan komponen menggunakan format ini:

```html
<template>
  <div class="page" data-name="nama-page">
    <div class="navbar hapm-navbar">
      <!-- navbar -->
    </div>
    <div class="page-content">
      <!-- konten dengan template literals -->
      ${variable}
      ${kondisi ? $h`<div>Ya</div>` : $h`<div>Tidak</div>`}
      ${array.map((item) => $h`<div>${item.nama}</div>`)}
    </div>
  </div>
</template>
<script>
  import serviceX from '../services/x.service.js';

  export default (props, { $on, $f7, $f7router, $update }) => {
    // State lokal (plain variables, bukan reactive object)
    let loading = false;
    let data    = [];

    // Load data
    const loadData = async () => {
      loading = true;
      $update(); // trigger re-render
      try {
        const res = await serviceX.getList();
        data = res.datas || res.data || [];
      } catch (err) {
        $f7.toast.show({ text: err.message, closeTimeout: 3000 });
      } finally {
        loading = false;
        $update();
      }
    };

    // Lifecycle hooks — urutan: pageMounted → pageInit → pageBeforeIn → pageAfterIn
    $on('pageMounted',   () => { /* mount ke DOM */ });
    $on('pageInit',      () => { /* inisialisasi F7 components */ });
    $on('pageBeforeIn',  () => { /* sebelum animasi masuk */ });
    $on('pageAfterIn',   () => { loadData(); /* after animasi masuk ← load data di sini */ });
    $on('pageBeforeOut', () => { /* cleanup sebelum keluar, stop interval */ });
    $on('pageAfterOut',  () => { /* setelah halaman keluar */ });

    return $render; // WAJIB — jangan dihapus
  };
</script>
```

### 4.2 Event Handler di Template

```html
<!-- Arrow function untuk inline -->
@click=${(e) => { e.preventDefault(); doSomething(item); }}

<!-- Reference ke function -->
@click=${doSomething}

<!-- Prevent default + call -->
@click=${(e) => { e.preventDefault(); openForm(); return false; }}

<!-- Input binding -->
@input=${(e) => { form.field = e.target.value; }}
@change=${(e) => { form.select = e.target.value; $update(); }}
```

### 4.3 Conditional Rendering

```html
<!-- Ternary dengan $h template tag -->
${isLoggedIn ? $h`<div>Welcome ${user.name}</div>` : $h`<div>Silakan login</div>`}

<!-- Atau tanpa $h untuk string kosong -->
${showBadge ? $h`<span class="badge">New</span>` : ''}

<!-- Nested kondisi -->
${loading ? $h`
  <div class="preloader"></div>
` : $h`
  ${data.length === 0 ? $h`
    <div class="empty">Kosong</div>
  ` : $h`
    <div class="list">...</div>
  `}
`}
```

### 4.4 List Rendering

```html
${items.map((item, idx) => $h`
  <tr>
    <td>${item.nama}</td>
    <td>${item.status}</td>
    <td>
      <a href="#" @click=${(e) => { e.preventDefault(); deleteItem(idx); }}>
        Hapus
      </a>
    </td>
  </tr>
`)}
```

### 4.5 Service Pattern

```js
// services/contoh.service.js
import api from './api.js';

const contohService = {
  getList(params)  { return api.get('/contoh', params); },
  getOne(id)       { return api.get(`/contoh/${id}`); },
  create(data)     { return api.post('/contoh', data); },
  update(id, data) { return api.put(`/contoh/${id}`, data); },
  delete(id)       { return api.delete(`/contoh/${id}`); },
};

export default contohService;
```

### 4.6 Navigasi

```js
// Navigasi ke halaman lain
$f7router.navigate('/path/ke/halaman');

// Kembali
$f7router.back();

// Navigasi dengan parameter
$f7router.navigate(`/nodes/edit/${nodeId}`);

// Clear history (setelah login/logout)
$f7router.navigate('/dashboard', { clearPreviousHistory: true, reloadAll: true });
```

### 4.7 UI Helpers

```js
// Toast notification
$f7.toast.show({ text: 'Berhasil disimpan', closeTimeout: 2000 });

// Dialog alert
$f7.dialog.alert('Terjadi error', 'Judul');

// Dialog confirm
$f7.dialog.confirm('Yakin ingin hapus?', 'Konfirmasi', () => {
  // callback jika klik Ya
});

// Progress bar
$f7.progressbar.show('multi');
$f7.progressbar.hide();

// Custom event (lintas komponen)
$f7.emit('nama:event', payload);
$f7.on('nama:event', (payload) => { ... });
```

---

## 5. Konfigurasi Environment

### Development (`src/js/config-dev.js`)

```js
let config = {
  app_version : '1.0.0',
  app_name    : 'HAProxy Manager',
  bundle_id   : 'com.indonetsoft.clients.hapm',
  api_url     : '/api/v1',   // relative path, diproxy Vite ke localhost:8080
  debug       : true,
};
export default config;
```

### Production (`src/js/config-publish.js`)

```js
let config = {
  app_version : '1.0.0',
  app_name    : 'HAProxy Manager',
  bundle_id   : 'com.indonetsoft.clients.hapm',
  api_url     : '/api/v1',   // relative path, dilayani oleh backend langsung
  debug       : false,
};
export default config;
```

### Untuk Capacitor (Mobile)

Jika API bukan di localhost, update `api_url` ke URL absolut:

```js
api_url: 'https://hapm.example.com/api/v1',
```

---

## 6. Build PWA

### 6.1 Proses Build

```bash
# Set ke config production
cat src/js/config-publish.js > src/js/config.js

# Build
npm run build

# Output: folder www/
```

### 6.2 Verifikasi Build

```bash
# Preview hasil build secara lokal
npm run preview
# Buka http://localhost:4173
```

### 6.3 Deploy PWA ke Server

Output build ada di folder `www/`. Deploy ke web server Anda:

```bash
# Via rsync ke VPS
rsync -avz --delete www/ user@server:/var/www/hapm/

# Atau copy langsung ke folder static backend Go (lihat juga: make build-frontend di backend/Makefile)
cp -rf www/* ../backend/web/dist/
```

### 6.4 Konfigurasi Nginx (jika standalone)

```nginx
server {
    listen 80;
    server_name hapm.example.com;

    root /var/www/hapm;
    index index.html;

    # SPA fallback — semua route ke index.html
    location / {
        try_files $uri $uri/ /index.html;
    }

    # Proxy API ke backend HAPM
    location /api/ {
        proxy_pass http://localhost:8080;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
    }
}
```

### 6.5 PWA Manifest & Icons

Tambahkan icon di `src/static/icons/`:

```bash
mkdir -p src/static/icons

# Generate dari satu sumber gambar (192px dan 512px)
# Simpan sebagai:
# src/static/icons/icon-192.png
# src/static/icons/icon-512.png
```

File `src/manifest.json` sudah terkonfigurasi. PWA akan bisa di-install dari browser dengan klik **"Add to Home Screen"**.

---

## 7. Build Android APK

### 7.1 Prasyarat Android

```bash
# Pastikan Android Studio terinstall
# Pastikan Android SDK terinstall (biasanya di ~/Library/Android/sdk atau ~/Android/Sdk)

# Set ANDROID_SDK_ROOT
export ANDROID_SDK_ROOT=~/Library/Android/sdk   # macOS
# atau
export ANDROID_SDK_ROOT=~/Android/Sdk           # Linux

# Tambahkan ke ~/.bashrc atau ~/.zshrc
echo 'export ANDROID_SDK_ROOT=~/Android/Sdk' >> ~/.zshrc
```

### 7.2 Tambahkan Platform Android

```bash
# Hanya perlu dilakukan sekali
npx cap add android
```

### 7.3 Build APK Debug

```bash
# 1. Set config production
cat src/js/config-publish.js > src/js/config.js

# 2. Build web assets
npm run build

# 3. Sync ke Capacitor
npx cap sync android

# 4. Build APK debug
cd android
./gradlew assembleDebug
cd ..

# 5. APK tersimpan di:
# android/app/build/outputs/apk/debug/app-debug.apk
open android/app/build/outputs/apk/debug/
```

### 7.4 Install APK ke Device via ADB

```bash
adb install -r android/app/build/outputs/apk/debug/app-debug.apk
```

### 7.5 Build APK Release (untuk distribusi)

```bash
# Buat keystore jika belum ada
keytool -genkey -keystore android.keystore \
  -alias hapm \
  -keyalg RSA \
  -keysize 2048 \
  -validity 10000

# Build release APK
cd android
./gradlew assembleRelease
cd ..

# Sign APK
jarsigner -verbose \
  -sigalg SHA256withRSA \
  -digestalg SHA-256 \
  -keystore android.keystore \
  android/app/build/outputs/apk/release/app-release-unsigned.apk hapm

# Align APK
zipalign -v 4 \
  android/app/build/outputs/apk/release/app-release-unsigned.apk \
  android/app/build/outputs/apk/release/app-release.apk
```

### 7.6 Build AAB (Google Play Store)

```bash
cd android
./gradlew bundleRelease
cd ..

# Sign AAB
jarsigner -verbose \
  -sigalg SHA256withRSA \
  -digestalg SHA-256 \
  -keystore android.keystore \
  android/app/build/outputs/bundle/release/app-release.aab hapm
```

### 7.7 Konfigurasi Android

Edit `android/variables.gradle`:

```groovy
ext {
    minSdkVersion    = 26
    compileSdkVersion = 36
    targetSdkVersion  = 36
}
```

Edit `android/gradle/wrapper/gradle-wrapper.properties`:

```properties
distributionUrl=https\://services.gradle.org/distributions/gradle-8.13-all.zip
```

### 7.8 Script Build Cepat (Linux/macOS)

```bash
#!/bin/bash
# Simpan sebagai scripts/build-android.sh
cat src/js/config-publish.js > src/js/config.js
npm run build
npx cap sync android
cd android
./gradlew assembleDebug
cd ..
echo "APK: android/app/build/outputs/apk/debug/app-debug.apk"
```

---

## 8. Build iOS App

> Hanya bisa dilakukan di macOS dengan Xcode terinstall.

### 8.1 Prasyarat iOS

```bash
# Install CocoaPods
sudo gem install cocoapods

# Tambahkan platform iOS (hanya sekali)
npx cap add ios
```

### 8.2 Build iOS

```bash
# 1. Set config production
cat src/js/config-publish.js > src/js/config.js

# 2. Build web assets
npm run build

# 3. Sync ke Capacitor
npx cap sync ios

# 4. Buka di Xcode
npx cap open ios
# Atau:
open ios/App/App.xcworkspace
```

### 8.3 Di Xcode

1. Pilih target **App**
2. Tab **Signing & Capabilities** → pilih Team (Apple Developer Account)
3. Pilih device atau simulator
4. Klik **Run (▶)**

### 8.4 Build untuk TestFlight / App Store

1. Di Xcode: **Product → Archive**
2. Tunggu proses archive selesai
3. **Window → Organizer** → pilih archive terbaru
4. Klik **Distribute App**
5. Pilih **App Store Connect** atau **TestFlight**

---

## 9. Deploy ke Production

### Alur Lengkap Development → Production

```bash
# Development
cat src/js/config-dev.js > src/js/config.js
npm run dev

# ↓ Siap deploy ↓

# Production
cat src/js/config-publish.js > src/js/config.js
npm run build

# Deploy PWA
rsync -avz --delete www/ user@server:/var/www/hapm/

# Deploy Android
npx cap sync android
cd android && ./gradlew assembleRelease && cd ..

# Deploy iOS
npx cap sync ios
# lanjut di Xcode
```

### Integrasi dengan Backend Go

Frontend HAPM bisa di-embed langsung ke binary backend:

```bash
# 1. Build frontend
npm run build

# 2. Copy ke folder web/dist backend (atau: make build-frontend di backend/)
cp -rf www/* ../backend/web/dist/

# 3. Build binary backend (sudah embed frontend)
cd ../backend
go build -o hapm ./cmd/hapm

# 4. Jalankan — satu binary, satu port
./hapm
# Frontend + API tersedia di http://localhost:8282
```

---

## 10. Troubleshooting

### `npm run dev` — Error "Cannot find module"

```bash
rm -rf node_modules package-lock.json
npm install
```

### Vite tidak proxy ke backend

Pastikan backend berjalan di port 8080, cek `vite.config.js`:

```js
proxy: {
  '/api': {
    target: 'http://localhost:8080',  // ← harus sama dengan port backend
    changeOrigin: true,
  },
},
```

### Capacitor — "Android SDK not found"

```bash
export ANDROID_SDK_ROOT=~/Android/Sdk       # Linux
export ANDROID_SDK_ROOT=~/Library/Android/sdk  # macOS
```

### `npx cap sync` — "No platforms added"

```bash
npx cap add android
npx cap add ios   # macOS saja
```

### Gradle build gagal di Android

```bash
cd android
./gradlew clean
cd ..
npx cap sync android
cd android
./gradlew assembleDebug
```

### Framework7 — `.f7` file tidak ter-compile

Pastikan `@framework7/vite-plugin` ada di `devDependencies` dan terkonfigurasi di `vite.config.js`:

```js
import framework7 from '@framework7/vite-plugin';

export default defineConfig({
  plugins: [
    framework7({ buildTarget: 'core' }),  // ← 'core' untuk Framework7 Core
  ],
});
```

### Auth — Token tidak tersimpan setelah login

Cek `src/utils/storage.js` — pastikan key sama di seluruh codebase:

```js
const KEY_ACCESS  = 'hapm_access_token';
const KEY_REFRESH = 'hapm_refresh_token';
const KEY_USER    = 'hapm_user';
```

### CORS error saat development

Pastikan backend HAPM mengizinkan origin dari Vite dev server. Backend sudah punya CORS middleware — cek konfigurasi `APP_CORS_ORIGIN` di `.env` backend.

---

## Referensi

| Resource | Link |
|---|---|
| Framework7 Docs | https://framework7.io/docs |
| Framework7 Components | https://framework7.io/kitchen-sink/core |
| Capacitor Docs | https://capacitorjs.com/docs |
| Vite Docs | https://vitejs.dev/guide |
| HAProxy Docs | https://www.haproxy.org/download/2.8/doc/configuration.txt |

---

## Kontak Developer

- **Repository**: [github.com/aefw/hapm](https://github.com/aefw/hapm) — monorepo (`backend/` + `frontend/`)
- **Organisasi**: AEFW
- **License**: MIT

---

*HAPM Frontend — Framework7 Core + Capacitor + Vite*
