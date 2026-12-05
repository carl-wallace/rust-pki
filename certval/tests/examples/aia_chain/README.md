# aia_chain

Fourteen CA certificates, `00.der` to `13.der`, for the test that drives dynamic building to its
path length limit (`stops_at_the_path_length_limit` in `src/validator/dynamic_build.rs`).
Certificate *n* carries a caIssuers URI naming certificate *n*+1
(`http://example.invalid/aia/<n+1>.der`), so every fetch adds a certificate that points somewhere
new and only the loop's limit stops it.

They are not meant to validate: each is a P-256 CA certificate (basicConstraints CA:true) issued by
a throwaway key under `CN=AIA chain fixture root`, which is not included and is never an anchor.
Valid from 2020-01-01 to 2040-01-01.

Generated with OpenSSL 4.1.0 on 2026-12-04:

```
openssl ecparam -name prime256v1 -genkey -noout -out root.key
openssl req -new -x509 -key root.key -subj "/CN=AIA chain fixture root" -set_serial 1 \
  -not_before 20200101000000Z -not_after 20400101000000Z -out root.pem
# for n in 00..13, next = n + 1:
openssl ecparam -name prime256v1 -genkey -noout -out k$n.key
openssl req -new -key k$n.key -subj "/CN=AIA chain fixture $n" -out c$n.csr
#   ext$n.cnf: basicConstraints=critical,CA:true
#              keyUsage=critical,keyCertSign,cRLSign
#              authorityInfoAccess=caIssuers;URI:http://example.invalid/aia/$next.der
#              subjectKeyIdentifier=hash
#              authorityKeyIdentifier=keyid
openssl x509 -req -in c$n.csr -CA root.pem -CAkey root.key -set_serial $((100 + n)) \
  -not_before 20200101000000Z -not_after 20400101000000Z -extfile ext$n.cnf -outform DER -out $n.der
```
