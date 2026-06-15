# 🔐 S-DES Simulator
### Web Simulasi Simplified Data Encryption Standard

> Tugas Individu — Mata Kuliah Kriptografi  
> Semester Genap 2025/2026

---

## 📋 Deskripsi

Aplikasi web interaktif yang mengimplementasikan algoritma **S-DES (Simplified Data Encryption Standard)** secara lengkap dengan visualisasi setiap tahapan perhitungan. S-DES adalah versi penyederhanaan DES yang dirancang untuk keperluan pembelajaran kriptografi.

**Spesifikasi Algoritma:**
- Input Plaintext/Ciphertext: **8-bit**
- Input Kunci: **10-bit**
- Jumlah Round: **2 putaran**
- Struktur: **Feistel Network**

---

## 🚀 Fitur Aplikasi

### Fungsionalitas Utama
- ✅ Input 8-bit plaintext/ciphertext dan 10-bit kunci (validasi otomatis)
- ✅ Mode **Enkripsi** (Plaintext → Ciphertext)
- ✅ Mode **Dekripsi** (Ciphertext → Plaintext)
- ✅ Tombol **Proses S-DES** dan **Reset**
- ✅ Output ditampilkan dalam kotak bit terpisah
- ✅ Contoh cepat (quick examples) untuk testing
- ✅ Counter bit real-time
- ✅ Validasi input dengan pesan error

### Tampilan Step-by-Step
**Key Generation:**
1. Permutasi P10 pada kunci 10-bit
2. Pembagian → Left Shift 1 (LS-1) pada kiri & kanan
3. Permutasi P8 → **K1**
4. Left Shift 2 (LS-2) pada kiri & kanan
5. Permutasi P8 → **K2**

**Enkripsi / Dekripsi:**
1. Initial Permutation (IP)
2. Round Function 1:
   - Expansion Permutation (EP): 4-bit → 8-bit
   - XOR dengan K1 (enkripsi) atau K2 (dekripsi)
   - Substitusi S-Box S0 & S1 (dengan tabel highlight)
   - Permutasi P4
   - XOR dengan L
3. Swap (SW) kiri dan kanan
4. Round Function 2 (tanpa swap):
   - Proses sama, menggunakan K2 (enkripsi) atau K1 (dekripsi)
5. Inverse Initial Permutation (IP⁻¹) → Output Final

---

## 📁 Struktur File

```
sdes-app/
├── index.html      # Halaman utama aplikasi
├── style.css       # Stylesheet (Dark Cyber Theme)
├── script.js       # Implementasi algoritma S-DES + UI renderer
└── README.md       # Dokumentasi ini
```

---

### Deploy (hosting)
Dapat di-deploy ke layanan static hosting:

| Platform | Cara Deploy |
|----------|-------------|
| **GitHub Pages** | Push ke repo → Settings → Pages → Deploy from branch |
| **Vercel** | `npx vercel` atau import dari GitHub |
| **Hostinger (.my.id)** | Upload via File Manager / FTP |

---

## 🧮 Tabel Permutasi S-DES

| Nama | Nilai |
|------|-------|
| **P10** | [3, 5, 2, 7, 4, 10, 1, 9, 8, 6] |
| **P8** | [6, 3, 7, 4, 8, 5, 10, 9] |
| **IP** | [2, 6, 3, 1, 4, 8, 5, 7] |
| **IP⁻¹** | [4, 1, 3, 5, 7, 2, 8, 6] |
| **EP** | [4, 1, 2, 3, 2, 3, 4, 1] |
| **P4** | [2, 4, 3, 1] |

### S-Box S0
```
Row\Col  00  01  10  11
00        1   0   3   2
01        3   2   1   0
10        0   2   1   3
11        3   1   3   2
```

### S-Box S1
```
Row\Col  00  01  10  11
00        0   1   2   3
01        2   0   1   3
10        3   0   1   0
11        2   1   0   3
```

---

## 🧪 Contoh Uji Coba

### Enkripsi
| Plaintext | Kunci | Ciphertext |
|-----------|-------|------------|
| `10101010` | `1010000010` | (jalankan di aplikasi) |
| `00000000` | `1111111111` | (jalankan di aplikasi) |

### Dekripsi
Masukkan ciphertext hasil enkripsi dengan kunci yang sama → harus menghasilkan plaintext awal.

---

## 🎨 Desain

**Tema:** Dark Cyber — terinspirasi dari estetika keamanan siber modern  
**Palette:**
- Background: `#0a0e1a` (deep navy)
- Accent: `#00f5d4` (cyan-teal)
- Violet: `#7c3aed`
- K1: `#f59e0b` (amber)
- K2: `#10b981` (emerald)

**Font:**
- Display: Space Grotesk
- Body: Inter
- Monospace/Code: JetBrains Mono

**Fitur UI:**
- Animasi partikel biner (0/1) di background
- Bit cells dengan glow effect
- S-Box dengan highlight sel yang dipilih
- Animasi bit output satu per satu
- Responsive design (mobile-friendly)

---

## 📚 Referensi

1. Stallings, W. (2017). *Cryptography and Network Security: Principles and Practice* (7th ed.). Pearson Education.
2. Schaefer, E.F. (1996). *A simplified data encryption standard algorithm*. Cryptologia, 20(1), 77-84.
3. NIST. (1977). *Data Encryption Standard (DES)*. Federal Information Processing Standards Publication 46.

---

## 📝 Catatan Akademik

> Kode ini dikembangkan sebagai tugas individu mata kuliah Kriptografi.  
> Algoritma S-DES diimplementasikan dari nol menggunakan vanilla JavaScript.

---

## 👨‍💻 Pengembang

Nama: [Nisa Muziyawati]

Program Studi: [Teknik Informatika]

Mata Kuliah: Kriptografi

*S-DES Simulator — Kriptografi Semester Genap 2025/2026*
