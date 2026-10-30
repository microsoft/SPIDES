# MicroNet local TLS

`micronet-cert.pem` and `micronet-key.pem` are a self-signed certificate and key used only by the
isolated benchmark environment. They are public test fixtures, not production credentials.

The certificate covers the MicroNet domains plus `localhost` and `127.0.0.1`. The harness and
inspector accept this certificate only for their isolated browser/control-plane connections.
