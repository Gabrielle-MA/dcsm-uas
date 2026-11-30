# DCSM Secure Distributed File Storage

Target lab: `https://192.168.92.120` melalui Traefik/MetalLB. Lihat `scope.txt` untuk penempatan dan batas uji. Empat VM berbagi satu host. Jangan gunakan data nyata.

## Build dan uji Compose

Pada builder Linux amd64 dengan Podman, podman-compose, Python dan OpenSSL, di root proyek jalankan:

```sh
podman build --platform linux/amd64 -t localhost/dcsm:lab-v1 .
mkdir -p .runtime
sh scripts/pki.sh .runtime/pki 192.168.92.120
for id in storage-a storage-b storage-c gateway web browser; do
  podman unshare chown -R 10001:10001 ".runtime/pki/$id"
done
podman-compose -p dcsmtest up -d
python3 scripts/demo-accounts.py .runtime/local-passwords demo-writer demo-reader podman exec -it dcsmtest_gateway_1
python3 scripts/smoke.py https://localhost:9443 .runtime/pki/ca.crt demo-writer demo-reader --password-file .runtime/local-passwords
podman-compose -p dcsmtest stop storage-b storage-c
python3 scripts/smoke.py https://localhost:9443 .runtime/pki/ca.crt demo-writer demo-reader --password-file .runtime/local-passwords --deny-without-replica
podman-compose -p dcsmtest down
```

Simpan `.runtime` privat. Sertifikat lab dan Compose harus diterbitkan terpisah. File kata sandi demo hanya untuk data dummy, bukan untuk dibagikan atau dikomit. Retensi volume membuat akun tetap ada setelah Compose dihentikan; pada run berikutnya pakai akun yang sama atau nama dummy baru, bukan menimpa database.

## Lab MicroK8s

Prasyarat: A–D Ready, Traefik dan MetalLB sehat. Buat direktori `/var/lib/dcsm/storage-a`, `storage-b`, `storage-c`, `gateway` pada node pemilik masing-masing, UID/GID 10001 dan mode 0700. Impor arsip dari `podman save --format docker-archive localhost/dcsm:lab-v1` dengan `sudo microk8s ctr images import -` pada A–D. Pada A, gunakan salinan proyek dan buat PKI yang berbeda dari Compose:

```sh
mkdir -p .runtime
sh scripts/pki.sh .runtime/lab-pki 192.168.92.120
sudo sh scripts/deploy.sh localhost/dcsm:lab-v1 .runtime/lab-pki
sudo microk8s kubectl --context microk8s -n dcsm exec -it deployment/gateway -- python -m app.gateway.main account budi Contributor Confidential
```

CLI meminta password tanpa echo. `Reader` bisa membaca label sampai clearance; `Contributor` juga dapat mengunggah di label yang sama dan menghapus berkas miliknya pada label itu. `Public` tetap butuh login. Pasang **CA publik** lab di trust store yang ditujukan untuk demo (atau `--cacert` pada curl), verifikasi sidik jari, dan jangan bypass peringatan TLS. Jangan salin private key CA ke Windows. Untuk uji dengan akun dummy yang punya kedua role:

```sh
python3 scripts/smoke.py https://192.168.92.120 .runtime/lab-pki/ca.crt budi rina
```

Rollback tanpa menghapus volume atau kredensial: `sudo sh scripts/deploy.sh rollback unused`. Deployment berikutnya memulihkan workload dan rute dengan tag image yang dipilih. Jangan menghapus PV/PVC atau direktori node saat rollback. PVC memakai local disk (`Retain`); kapasitas di manifest adalah kapasitas penjadwalan, bukan kuota filesystem.

## Uji crash deterministik T08

Pada builder Podman `dcsm-d`, gunakan image `localhost/dcsm:lab-v1` dan PKI **Compose** dari langkah build (bukan PKI Kubernetes). Dari root proyek jalankan `bash scripts/run-t08-crash.sh`. Runner membuat jaringan privat dan tiga volume sementara, tidak memublikasikan port dan tidak menyentuh namespace atau PVC Kubernetes. Jangan jalankan modul pemicu secara manual pada storage cluster.

Runner membunuh primary setelah ACK persisten dari replika, tepat sebelum commit lokal atau tepat sesudah commit lokal tetapi sebelum respons. Klien tidak mengulang unggahan. Setelah tiap crash, runner memulai primary normal dengan volume yang sama, memeriksa daftar/unduh, dan membaca jurnal SQLite untuk membuktikan versi tidak terduplikasi. Exit 0 berarti kedua skenario lulus pada image yang diuji.

## Insiden replikasi

Setujui target dummy dan rollback sebelum mulai. Rekam daftar Pods/Events serta log storage-a dan versi/hash baseline. Kurangi satu StatefulSet backup menjadi 0; uji unggah dummy dengan satu backup tersisa. Kembalikan replika ke 1. Buktikan resinkronisasi dengan mencocokkan versi, label, pemilik, SHA-256, serta tombstone dari jurnal SQLite read-only pada PVC A dan backup. Jangan menyimpulkan pulih hanya dari `Ready`. Catat waktu dan temuan di paket laporan. Tidak ada promosi otomatis. Delete adalah tombstone logis, bukan penghapusan aman byte historis.
