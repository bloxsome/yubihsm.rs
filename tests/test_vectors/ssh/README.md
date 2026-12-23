SSH certificate signing example from Yubico's [yubihsm-shell] 2.8.0
(`examples/ssh.c`, `ssh_req.dat` and `ssh_ca_pvtkey.pem`), licensed under the
Apache License 2.0.

- `template.bin`: SSH template, allowing CA key IDs 0x0001, 0x00ab, 0x0014,
  0x0005 and 0x003a
- `ca_key.bin`: the example's RSA-2048 CA key, as the concatenated primes
- `request.bin`: timestamp (4 bytes), signature (256 bytes) and certificate data
- `signature.bin`: expected response, i.e. the end of the signed certificate

The CA key is published by Yubico and must only be used for testing.

[yubihsm-shell]: https://github.com/Yubico/yubihsm-shell
