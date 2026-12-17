Test-only TLS material for tests/test_smtp_transport.py.

* smtp-test-ca.pem        a throwaway certificate authority, generated for these tests (EC P-256, 2026-2046)
* smtp-test-localhost.pem its certificate for "localhost" / 127.0.0.1 plus the matching private key

They are trusted ONLY by the SSL context the tests build explicitly (load_verify_locations on smtp-test-ca.pem).
They are not installed anywhere, protect nothing, and are never used by the application, which always verifies
against the operating system's trust store. Never reuse them for anything else.
