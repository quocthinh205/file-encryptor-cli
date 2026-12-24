# 🔒 File Encryptor/Decryptor CLI

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.8%2B-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="Python 3.8+">
  <img src="https://img.shields.io/badge/Dependencies-Zero-2EA44F?style=for-the-badge" alt="Zero Dependencies">
  <img src="https://img.shields.io/badge/License-MIT-yellow?style=for-the-badge" alt="MIT License">
</p>

<p align="center">
  <a href="#-tiếng-việt">🇻🇳 Tiếng Việt</a> •
  <a href="#-english">🇬🇧 English</a>
</p>

---

## 🇻🇳 Tiếng Việt

### Giới thiệu
**File Encryptor/Decryptor CLI** là công cụ dòng lệnh viết bằng **Python thuần** (không cần cài thư viện ngoài), cho phép đọc file văn bản (`.txt`) hoặc **mọi file nhị phân bất kỳ** (`.png`, `.pdf`, `.zip`, `.mp3`, `.bin`...), mã hóa bằng khóa theo thuật toán **XOR**, **Thay thế byte theo khóa (S-Box)** hoặc **Kết hợp (Combo)**, rồi xuất ra file mới.

### Tính năng nổi bật
| Tính năng | Mô tả |
|---|---|
| **Hỗ trợ mọi loại file** | Xử lý an toàn cả file `.txt` (UTF-8 / tiếng Việt) lẫn file nhị phân bất kỳ nhờ cơ chế đọc/ghi từng khối (`64 KiB` streaming), tiết kiệm RAM kể cả với file dung lượng lớn. |
| **3 thuật toán mã hóa bằng khóa** | `xor` (Repeating-Key XOR), `sub` (Thay thế byte 256 giá trị S-Box sinh từ `SHA-256(key)`), và `combo` (kết hợp XOR + Thay thế byte). |
| **Kiểm tra toàn vẹn SHA-256** | Mặc định gắn header `FENC` (38 byte) lưu thuật toán & mã băm `SHA-256` của file gốc — tự động nhận diện thuật toán và báo lỗi ngay nếu nhập sai khóa hoặc file bị hỏng. |
| **Chế độ `--raw` thuần byte** | Tùy chọn xuất trực tiếp byte đã biến đổi không kèm header (giữ nguyên kích thước byte 1:1). |
| **An toàn dữ liệu** | Tự chặn ghi đè trực tiếp file gốc, yêu cầu cờ `-f/--force` nếu file đích đã tồn tại, hỗ trợ nhập khóa ẩn bằng `getpass` hoặc đọc từ file khóa (`-K`). |

### Cấu trúc dự án
```text
file-encryptor-cli/
├── encryptor/
│   ├── __init__.py
│   ├── algorithms.py       # Thuật toán XOR, Byte Substitution (S-Box) & Combo
│   └── processor.py        # Xử lý streaming file, header FENC & kiểm tra SHA-256
├── tests/
│   ├── __init__.py
│   └── test_encryptor.py   # Bộ kiểm thử tự động (unittest)
├── main.py                 # Điểm chạy CLI & Menu tương tác song ngữ
├── LICENSE
└── README.md
```

### Cài đặt & Yêu cầu
- Yêu cầu **Python 3.8+** (không cần cài thêm gói bên thứ ba).
```bash
git clone https://github.com/quocthinh205/file-encryptor-cli.git
cd file-encryptor-cli
```

### Hướng dẫn sử dụng

#### 1. Chế độ Menu tương tác
Chạy không kèm tham số để mở menu tương tác:
```bash
python main.py
```

#### 2. Chế độ dòng lệnh (CLI)
- **Mã hóa file `.txt` bằng XOR:**
  ```bash
  python main.py encrypt -i note.txt -o note.enc -a xor -k "matkhau123"
  ```
- **Mã hóa file nhị phân (ảnh, PDF, ZIP...) bằng Thay thế byte (`sub`) hoặc Kết hợp (`combo`):**
  ```bash
  python main.py encrypt -i photo.png -o photo.png.enc -a sub -k "matkhau123"
  python main.py encrypt -i archive.zip -o archive.zip.enc -a combo -k "matkhau123"
  ```
- **Giải mã file (tự động nhận diện thuật toán & xác thực SHA-256):**
  ```bash
  python main.py decrypt -i photo.png.enc -o photo_recovered.png -k "matkhau123"
  ```
- **Xem thông tin header file đã mã hóa (`inspect`):**
  ```bash
  python main.py inspect -i photo.png.enc
  ```
- **Chế độ `--raw` (mã hóa/giải mã byte thuần không header):**
  ```bash
  python main.py encrypt -i data.bin -o data_raw.enc -a xor -k "secret" --raw
  python main.py decrypt -i data_raw.enc -o data_out.bin -a xor -k "secret" --raw
  ```
- **Dùng file khóa (`-K`) hoặc nhập khóa ẩn:**
  ```bash
  # Bỏ qua -k để chương trình hỏi nhập mật khẩu ẩn
  python main.py encrypt -i secret.txt -o secret.enc -a combo

  # Hoặc dùng một file bất kỳ làm khóa
  python main.py encrypt -i secret.txt -o secret.enc -a xor -K my.key
  ```

#### 3. Chạy bộ kiểm thử (Unit Tests)
```bash
python -m unittest discover -s tests -v
```

> ⚠️ **Lưu ý bảo mật:** Dự án này được xây dựng cho mục đích học tập và thực hành xử lý file nhị phân / mật mã cơ bản. Với dữ liệu nhạy cảm thực tế, hãy sử dụng các chuẩn mã hóa hiện đại như AES-GCM hoặc ChaCha20-Poly1305.

---

## 🇬🇧 English

### Introduction
**File Encryptor/Decryptor CLI** is a zero-dependency **Python** command-line tool that reads any `.txt` or **arbitrary binary file** (`.png`, `.pdf`, `.zip`, `.mp3`, `.bin`, etc.), encrypts it with a key using **Repeating-Key XOR**, **Keyed Byte Substitution (256-byte S-Box)**, or **Combo (XOR + Substitution)**, and writes the result to a new file.

### Key Features
| Feature | Description |
|---|---|
| **Works on Any File Type** | Safely processes both UTF-8 text files and arbitrary binary files using `64 KiB` streaming chunks for low memory usage. |
| **3 Key-Based Algorithms** | `xor` (Repeating-Key XOR), `sub` (deterministic bijective 256-byte S-Box derived from `SHA-256(key)`), and `combo` (layered XOR + Byte Substitution). |
| **Built-in SHA-256 Integrity Check** | Writes a compact 38-byte `FENC` header storing the algorithm ID and original `SHA-256` hash — automatically detects the algorithm on decryption and rejects wrong keys or corrupted files. |
| **Optional `--raw` Mode** | Outputs pure byte-for-byte transformed data without any header (exact 1:1 file size). |
| **Safe by Default** | Prevents in-place overwrite of the source file, requires `-f/--force` to overwrite an existing output file, and supports hidden password prompts (`getpass`) or key files (`-K`). |

### Project Structure
```text
file-encryptor-cli/
├── encryptor/
│   ├── __init__.py
│   ├── algorithms.py       # XOR, Keyed Byte Substitution (S-Box) & Combo
│   └── processor.py        # Chunked file I/O, FENC header & SHA-256 verification
├── tests/
│   ├── __init__.py
│   └── test_encryptor.py   # Automated unit test suite
├── main.py                 # CLI & bilingual interactive menu entry point
├── LICENSE
└── README.md
```

### Requirements & Setup
- Requires **Python 3.8+** (standard library only).
```bash
git clone https://github.com/quocthinh205/file-encryptor-cli.git
cd file-encryptor-cli
```

### Usage

#### 1. Interactive Menu Mode
Run without arguments to open the interactive prompt:
```bash
python main.py
```

#### 2. Command-Line Interface (CLI)
- **Encrypt a `.txt` file with XOR:**
  ```bash
  python main.py encrypt -i note.txt -o note.enc -a xor -k "secret123"
  ```
- **Encrypt any binary file with Keyed Byte Substitution (`sub`) or Combo (`combo`):**
  ```bash
  python main.py encrypt -i photo.png -o photo.png.enc -a sub -k "secret123"
  python main.py encrypt -i archive.zip -o archive.zip.enc -a combo -k "secret123"
  ```
- **Decrypt a file (auto-detects algorithm & verifies SHA-256):**
  ```bash
  python main.py decrypt -i photo.png.enc -o photo_recovered.png -k "secret123"
  ```
- **Inspect an encrypted file's header metadata:**
  ```bash
  python main.py inspect -i photo.png.enc
  ```
- **Raw byte-to-byte mode (`--raw`, no header):**
  ```bash
  python main.py encrypt -i data.bin -o data_raw.enc -a xor -k "secret" --raw
  python main.py decrypt -i data_raw.enc -o data_out.bin -a xor -k "secret" --raw
  ```
- **Use a key file (`-K`) or interactive hidden prompt:**
  ```bash
  # Omit -k to enter the key securely without echoing
  python main.py encrypt -i secret.txt -o secret.enc -a combo

  # Or pass a key file
  python main.py encrypt -i secret.txt -o secret.enc -a xor -K my.key
  ```

#### 3. Running Tests
```bash
python -m unittest discover -s tests -v
```

> ⚠️ **Security Note:** This toolkit is designed for learning and practicing binary file I/O and classical byte-level transformations. For production security, use authenticated modern ciphers such as AES-GCM or ChaCha20-Poly1305.

---

## 📄 License
Distributed under the **MIT License**. See [LICENSE](LICENSE) for details.
