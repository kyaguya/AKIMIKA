# Kebijakan Manajemen Secret, Kriptografi & Rotasi Kredensial (Mika)

## 1. Inventaris Material Kriptografi & Secret
- **Password Pemilik (`users.password_hash`):** Di-hash menggunakan Argon2id (`argon2.PasswordHasher`) dengan salt acak per pengguna. Password mentah tidak pernah disimpan maupun dicatat ke log.
- **Session Token (`sessions.id`):** Dihasilkan melalui `secrets.token_urlsafe(32)` (256-bit CSPRNG) dan dikirim melalui cookie `HttpOnly` + `SameSite=Strict`.
- **CSRF Token (`sessions.csrf_token`):** Dihasilkan melalui `secrets.token_urlsafe(32)` dan diverifikasi dengan perbandingan waktu konstan (`hmac.compare_digest`).
- **Teacher LLM API Key (`TEACHER_API_KEY`):** Disimpan di luar repository pada file `.env` lokal atau variabel lingkungan OS, dibungkus oleh `pydantic.SecretStr`.

## 2. Perlindungan File Konfigurasi Lokal
- File `.env` wajib masuk ke `.gitignore` dan tidak boleh di-commit ke Git.
- Hanya template `.env.example` dengan nilai placeholder non-rahasia yang disimpan di repository.
- Pada sistem POSIX (Linux/macOS/WSL2), hak akses `.env` dibatasi ke `0600` (`harden_env_file_permissions`).

## 3. Prosedur Rotasi `TEACHER_API_KEY`
1. Terbitkan API key baru dari penyedia LLM eksternal (mis. OpenRouter/OpenAI).
2. Perbarui nilai `TEACHER_API_KEY` pada `.env` atau panggil `settings.rotate_teacher_api_key(new_key)` saat runtime.
3. Verifikasi fingerprint kunci baru melalui `secret_fingerprint` tanpa mencatat nilai kunci mentah.
4. Cabut (*revoke*) API key lama pada dashboard penyedia LLM.

## 4. Prosedur Rotasi & Pemulihan Kredensial Pemilik
1. Perbarui `password_hash` pada tabel `users` menggunakan `hash_password(new_password)`.
2. Panggil `revoke_user_sessions(conn, user_id)` untuk menggugurkan seluruh sesi dan CSRF token lama secara instan.
3. Jika akses pemilik hilang sepenuhnya pada instalasi lokal, hentikan layanan Mika, lakukan backup database via `create_database_backup()`, reset baris `setup_state` (`locked = 0`) secara terkendali, jalankan `/api/v1/setup` ulang, lalu verifikasi bahwa sesi lama sudah tidak berlaku.