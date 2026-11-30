#!/bin/sh
set -eu
umask 077
out=$1
ip=$2
mkdir "$out"
cd "$out"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -sha256 -days 90 -subj /CN=DCSM-Lab-CA -addext basicConstraints=critical,CA:TRUE,pathlen:0 -addext keyUsage=critical,keyCertSign,cRLSign -keyout ca.key -out ca.crt
for id in storage-a storage-b storage-c gateway web browser; do
  mkdir "$id"
  case $id in
    browser) san="IP:$ip,DNS:localhost"; use=serverAuth ;;
    *) san="DNS:$id"; use=serverAuth,clientAuth ;;
  esac
  openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=$id" -keyout "$id/tls.key" -out "$id/request.csr"
  printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=%s\nsubjectAltName=%s\n' "$use" "$san" > "$id/ext"
  openssl x509 -req -sha256 -days 30 -in "$id/request.csr" -CA ca.crt -CAkey ca.key -CAcreateserial -extfile "$id/ext" -out "$id/tls.crt"
  cp ca.crt "$id/ca.crt"
  rm "$id/request.csr" "$id/ext"
done
