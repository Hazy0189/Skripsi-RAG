# Instrumen Anotasi Ahli (Label Referensi CR/IR/AR dan Prioritas)

Dokumen ini adalah instrumen pelabelan, bukan hasil eksperimen. Mengikuti
`METHODOLOGY.md` (Independent annotation) dan `DATA_COLLECTION.md` (pemisahan
skenario dan referensi). Label adalah **target evaluasi** dan tidak boleh
berpindah ke input model.

## 1. Prosedur dan pemerintahan label

1. **Anotator tunggal** (peneliti) menganotasi setiap skenario **tanpa melihat
   prediksi model, skor Environmental, atau output rubrik prioritas**. Anotasi
   dilakukan per skenario secara terpisah dan pada sesi terpisah dari
   eksperimen.
2. **Dosen pembimbing mereview** hasil anotasi sebelum eksperimen dijalankan.
   Hasil review (setuju/ubah + alasan) dicatat sebagai *adjudication record*.
   Label final = anotasi yang telah direview dosen.
3. Status keterbatasan dilaporkan di Bab Hasil: label bukan *multi-expert
   independent annotation*, melainkan *researcher-derived reference labels*
   mengikuti rubrik eksplisit dengan satu tingkat review pembimbing.
4. Rujukan penurunan: [1] FIRST, *CVSS v3.1 Specification Document*, 2019
   (bagian Supplementary Metrics: CR/IR/AR) + kriteria operasional organisasi
   pada data studi kasus.

## 2. Rubrik penurunan CR/IR/AR (aturan eksplisit)

`X` (Not Defined) dipakai **hanya** jika bukti organisasi tidak memadai —
dengan alasan eksplisit; `X` bukan "tidak penting". Sesuai [1], CR/IR/AR
menyatakan kebutuhan CIA pada sistem tujuan (organisasi), bukan dampak pada
perangkat lunak itu sendiri.

### CR (Confidentiality Requirement) — diturunkan dari data yang dilindungi

| Bukti organisasi | CR |
|---|---|
| Data bersifat `Restricted` atau kategori regulasi berdampak besar (mis. PCI-DSS, data PII berklasifikasi tertinggi) | H — kompromi kerahasiaan berdampak katastropik bagi organisasi |
| `Confidential` (rahasia dagang, dokumen internal sensitif) | M — dampak terbatas namun nyata |
| `Internal` | M jika volume/kedudukan data menyebabkan dampak operasional; jika tidak, L |
| `Public` | L |
| Klasifikasi `unknown` dan tidak ada bukti dokumen | X |

### IR (Integrity Requirement) — diturunkan dari risiko manipulasi data

| Bukti organisasi | IR |
|---|---|
| Sistem memproses transaksi keuangan, otentikasi/IAM, atau data audit | H — manipulasi menyebabkan keputusan/hak akses salah |
| Konten/operasional yang kesalahan datanya mengganggu proses bisnis | M |
| Informasional, mudah dikoreksi, tanpa proses turunan | L |
| Tidak ada bukti proses bisnis | X |

### AR (Availability Requirement) — diturunkan dari ketergantungan operasional

| Bukti organisasi | AR |
|---|---|
| Fungsi bisnis `Mission Critical` atau layanan menghadap publik yang penghentiannya menghentikan operasi | H |
| Ketergantungan tinggi namun ada jalur alternatif / SLA dapat diterima | M |
| Kegunaan rendah / digunakan sporadis | L |
| Ketergantungan operasional tidak terdokumentasi | X |

Aturan umum: `H` menuntut bukti tertulis dari dokumen konteks atau data
inventaris, bukan asumsi umum. Setiap nilai selain `X` wajib mengutip
`evidence_ids` (ID dokumen/asal bukti pada data studi kasus).

### Applicability

| Kondisi | Label |
|---|---|
| Inventaris terverifikasi (`inventory_verified=true`) DAN versi terpasang berada dalam rentang rentan | Confirmed |
| Inventaris terverifikasi DAN produk/versi tidak sesuai konfigurasi NVD | Not Applicable |
| CPE tidak tersedia, format tidak didukung, atau inventaris tidak lengkap | Unknown |

Kesimpulan `Not Applicable` **hanya sah** bila kelengkapan inventaris telah
diverifikasi (lihat `METHODOLOGY.md` sumber persiapan). Label Unknown tidak
diubah menjadi tebakan.

### Prioritas (independen, tanpa menjalankan rubrik)

Anotator menentukan sendiri prioritas organisasi sesuai konteks kebijakan
organisasi (eksposur, kritisnya aset, sensitivitas data, dampak operasional):

- `priority`: P1–P4 **hanya jika** applicability = Confirmed.
- `investigation_priority`: P1–P4 **hanya jika** applicability = Unknown.
- Kosong (None) untuk Not Applicable.
- Nilai prioritas TIDAK boleh diambil dari output `organizational_priority.py`
  (rubrik v2.0) maupun dari model — perbandingan rubrik-vs-label menjadi
  tidak sah bila label berasal dari rubrik itu sendiri.

## 3. Format file label (JSONL, terpisah dari input model)

```json
{"scenario_id":"S01","cve_id":"CVE-2024-0001","asset_id":"SRV-002",
 "annotator_id":"R1","applicability":"Confirmed",
 "cr":"H","ir":"M","ar":"L","priority":"P2","investigation_priority":null,
 "evidence_ids":["portal-note","asset:SRV-002"],
 "rationale":"Alasan eksplisit per metrik mengikuti rubrik §2",
 "annotated_at":"2026-11-18T10:00:00+07:00"}
```

File label disimpan di `data/private/case_study/labels.jsonl` dan tidak pernah
di-ingest ke koleksi RAG.

## 4. Adjudikasi review dosen

Satu JSON per skenario setelah review, disimpan sebagai
`labels_adjudicated.jsonl`:

```json
{"scenario_id":"S01","reviewer_id":"P1","decision":"accepted",
 "changes":{"cr":["M","H"]},"review_note":"alasan perubahan",
 "reviewed_at":"2026-11-18"}
```

Label yang digunakan evaluasi adalah `labels_adjudicated.jsonl`; file asli
`labels.jsonl` disimpan untuk audit.

## 5. Label relevansi retrieval (terpisah)

Satu JSON per skenario, `relevance_labels.jsonl` — daftar `document_id` yang
secara substantif relevan untuk pasangan skenario/aset:

```json
{"scenario_id":"S01","relevant_document_ids":["portal-note","sla-portal"]}
```

Dokumen yang "mirip namun tidak relevan" untuk pasangan tersebut TIDAK diberi
label relevan. Label ini tidak masuk konteks model.

## 6. Checklist sebelum eksperimen

- [ ] Semua skenario sudah dianotasi pada file label.
- [ ] Setiap nilai non-X punya `evidence_ids` yang ada pada data studi kasus.
- [ ] Tidak ada field label yang tersalin ke `context.jsonl` maupun CSV aset
      (kolom `confidentiality_requirement` dst. pada CSV adalah baseline
      atribut aset yang boleh, namun baseline CIA aset dideklarasikan
      terpisah dari label per skenario; `llm_assessment` mengecualikan
      baseline CIA dari konteks model secara otomatis).
- [ ] Review dosen selesai dan adjudikasi terekam.
- [ ] Skema file memvalidasi (`pytest tests/test_evaluation_infrastructure.py`
      tidak dimodifikasi; validasi manual per format di atas).
