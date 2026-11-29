# Langkah manual: GitHub environment, ruleset tag, dan SonarCloud

Semua langkah di bawah dikerjakan di UI; tidak ada yang bisa dilakukan dari repo.

---

## 1. GitHub Environment `release` (bagian dari A1)

Workflow `release.yml` sekarang menyebut `environment: name: release`. Tanpa environment itu ada di repo, job publish tetap jalan tetapi **tanpa** approver — jadi buat dulu.

1. Buka repo → **Settings** → **Environments** → **New environment**.
2. Nama: `release` (harus persis; case-sensitive).
3. Klik **Configure environment**.
4. Centang **Required reviewers**, lalu tambahkan minimal satu reviewer (akunmu, atau akun lain).
5. Opsional: **Prevent self-review**. Baca catatan di bawah sebelum mencentang.
6. **Save protection rules**.

**Deployment branches/tags**: biarkan default (*All branches*) atau batasi ke tag `v*`. Job ini hanya berjalan pada `refs/tags/v*`, jadi membatasi ke tag tidak mengubah perilaku tetapi mempersempit permukaan.

### Catatan "Prevent self-review"

- Opsi ini mencegah orang yang **memicu** deployment menyetujuinya sendiri.
- Kalau kamu satu-satunya maintainer, mengaktifkannya akan **memblokir setiap rilis**: kamu memicu lewat tag push, dan kamu tidak boleh menyetujui. Praktisnya butuh reviewer kedua.
- Untuk repo dengan dua maintainer atau lebih: aktifkan, karena tanpa itu satu orang bisa men-tag, menyetujui, dan menerbitkan artefak ter-attestasi sendirian.
- Rekomendasi: **jangan aktifkan** selama masih solo maintainer; aktifkan begitu ada reviewer kedua.

### Dukungan plan

- Environment, environment secret, dan deployment protection rules (termasuk required reviewers) tersedia untuk **repo publik di semua plan**.
- Untuk **repo privat**, fitur ini butuh **GitHub Pro**, **GitHub Team**, atau **GitHub Enterprise**.
- Cek status repo: **Settings** → **General** → paling atas tertulis "Public"/"Private". Kalau privat dan plan gratisan, opsi ini akan tampil terkunci; dalam kasus itu alternatifnya: (a) jadikan repo publik, (b) upgrade plan, atau (c) ganti gate approver dengan gate otomatis berbasis `workflow_run` (CI hijau untuk commit yang di-tag) yang tidak butuh plan berbayar — beri tahu saya kalau mau opsi (c), karena itu perubahan workflow, bukan UI.

---

## 2. Ruleset pembatasan pembuatan tag (A1, opsi c)

Tujuannya: tag `v*` hanya bisa dibuat oleh maintainer, sehingga "bisa membuat ref" tidak otomatis berarti "bisa menerbitkan rilis".

1. **Settings** → **Rules** → **Rulesets** → **New ruleset** → **New tag ruleset**.
2. **Ruleset Name**: `protect-release-tags`.
3. **Enforcement status**: `Active`.
4. **Target tags** → **Add target** → **Tag** → pattern `v*` (atau `v[0-9]*` bila ingin lebih ketat).
5. **Rules** → aktifkan:
   - **Restrict creations** — hanya bypass actor yang bisa membuat tag yang cocok.
   - **Restrict updates** — tag yang sudah ada tidak bisa dipindahkan.
   - **Restrict deletions**.
6. **Bypass list** → tambahkan **Repository admin** (atau akun spesifik). Tanpa bypass, kamu sendiri tidak bisa membuat tag rilis.
7. **Create**.

### Dukungan plan

- Ruleset tersedia untuk repo publik; untuk repo privat, **GitHub Team** atau **Enterprise**.
- Kalau repo privat di plan personal, opsi setara adalah **Settings → Tags → Protected tags** (fitur lama) atau tetap mengandalkan environment approver (langkah 1) sebagai satu-satunya gerbang.

---

## 3. SonarCloud: kecualikan Kotlin hasil generate

56 dari 60 issue berasal dari satu file generated (`crates/wpmulti-uniffi/generated/kotlin/.../wpmulti_uniffi.kt`, 3 528 baris) yang ditimpa setiap `uniffi-bindgen generate`. Proyek ini memakai **Automatic Analysis**, jadi pengecualian hanya bisa di UI SonarCloud.

1. Buka `https://sonarcloud.io/project/overview?id=pkok1099_wpmulti-rs`.
2. **Administration** → **General Settings** → **Analysis Scope**.
3. Tab **Source File Exclusions** → **Add Pattern**, isi:
   ```
   crates/wpmulti-uniffi/generated/**
   ```
4. (Opsional) Tab **Duplications** → tambahkan pola yang sama, supaya file generated tidak memengaruhi metrik duplikasi.
5. **Save**.
6. Analisis berikutnya (setelah push ke `main`) akan memakai aturan ini. Untuk memicu lebih cepat: **Administration** → **Analysis Method** → jalankan analisis, atau cukup push.

Hasil yang diharapkan: 60 issue → **4 issue** (3 × `rust:S9168` yang sudah diperbaiki di branch, 1 × `rust:S1612` yang juga sudah diperbaiki), lalu 0 setelah branch di-merge.

---

## 4. Setelah branch di-merge

1. Push `audit/run-2-fixes` (belum di-push).
2. Pastikan langkah 1 dan 2 sudah ada **sebelum** tag rilis berikutnya.
3. Cek kualitas: `git log --oneline origin/main..HEAD` harus 7 commit, semuanya lolos `cargo check`.
4. Buka tiga issue dari `FOLLOW-UPS.md` (DoH netstack path, known gaps, run-3 audit).
