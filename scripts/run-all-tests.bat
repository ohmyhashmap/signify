@echo off
REM Menjalankan seluruh pengujian SIGNIFY. Jalankan dari folder utama proyek.
REM Untuk bagian E2E, backend harus sedang berjalan di http://127.0.0.1:8080 (go run ./cmd/server).
echo ===== 1/3 Go: unit test (kripto, hashing, token, helper) =====
pushd backend && go test ./... && popd || (echo GAGAL: go test & exit /b 1)
echo.
echo ===== 2/3 Frontend: unit + komponen test =====
pushd frontend && call npm test && popd || (echo GAGAL: npm test & exit /b 1)
echo.
echo ===== 3/3 End-to-end terhadap backend yang berjalan =====
node scripts\e2e.mjs || (echo GAGAL: e2e & exit /b 1)
echo.
echo SEMUA PENGUJIAN LULUS
