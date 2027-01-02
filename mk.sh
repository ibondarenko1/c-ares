#!/bin/bash
# test PKI for the Schannel experiments
set -e
export MSYS_NO_PATHCONV=1
cd "$1"
ca(){ openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout $1.key -out $1.pem -days 365 -subj "/CN=$1" -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign 2>/dev/null; }
leaf(){ # name issuer ext newkey...
 n=$1 i=$2 e=$3; shift 3
 openssl req "$@" -nodes -keyout $n.key -out $n.csr -subj "/CN=$n" 2>/dev/null
 printf "$e" > $n.ext
 openssl x509 -req -in $n.csr -CA $i.pem -CAkey $i.key -CAcreateserial -days 365 -extfile $n.ext -out $n.pem 2>/dev/null; }
EC="-newkey ec -pkeyopt ec_paramgen_curve:P-256"
ca root; ca other
leaf inter root 'basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n' $EC
leaf server root 'subjectAltName=DNS:dot.test\nextendedKeyUsage=serverAuth\n' $EC
leaf client-ec root 'extendedKeyUsage=clientAuth\nkeyUsage=digitalSignature\n' $EC
leaf client-rsa root 'extendedKeyUsage=clientAuth\nkeyUsage=digitalSignature\n' -newkey rsa:2048
leaf client-int inter 'extendedKeyUsage=clientAuth\nkeyUsage=digitalSignature\n' $EC
cat client-int.pem inter.pem > client-int-chain.pem
for k in ec rsa; do
 openssl pkcs8 -topk8 -in client-$k.key -v2 aes-256-cbc -v2prf hmacWithSHA256 -passout pass:secret -out client-$k-enc.key
 openssl pkcs8 -topk8 -in client-$k.key -v1 PBE-SHA1-3DES -passout pass:secret -out client-$k-3des.key
done
openssl pkey -in client-ec.key -traditional -out client-ec-trad.key
openssl pkey -in client-rsa.key -traditional -out client-rsa-trad.key
openssl pkcs12 -export -in client-ec.pem -inkey client-ec.key -passout pass:secret -out client-ec.pfx
openssl pkcs12 -export -in client-rsa.pem -inkey client-rsa.key -passout pass:secret -out client-rsa.pfx
openssl pkcs12 -export -in client-rsa.pem -inkey client-rsa.key -passout pass:secret -CSP 'Microsoft Enhanced RSA and AES Cryptographic Provider' -out client-rsa-csp.pfx
openssl pkcs12 -export -in client-rsa.pem -inkey client-rsa.key -passout pass:secret -CSP 'Microsoft Software Key Storage Provider' -out client-rsa-ksp.pfx
ls
