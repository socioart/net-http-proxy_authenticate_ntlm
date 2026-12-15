# v0.2.1

## Bugfix
- Fix NTLM response calculation with OpenSSL 3 (DES keys were chained because the IV was not reset)
- Load OpenSSL legacy provider for MD4 / DES on OpenSSL 3
- Add `base64` and `nkf` (`kconv`) to dependencies for Ruby 3.4
- Detect NTLM when the proxy returns multiple `Proxy-Authenticate` headers
- Use `Net::HTTPClientException` instead of deprecated `Net::HTTPServerException`

# v0.1.1

## Bugfix
- Send request body at least once to avoid 400 bad request

# v0.1.0

- initial release
