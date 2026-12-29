# Sourced by everything that builds the Go core: the linker settings shared across platforms.
# It sets variables instead of printing: a failure inside another command's $(...) would not stop the build.

# tlsdemote256ecc=0: Go 1.27.5 moved the default TLS key share from X25519 to P-384; keep the ClientHello unchanged
# x509sslcertoverrideplatform=0: since Go 1.27 SSL_CERT_FILE and SSL_CERT_DIR would replace the Windows and macOS certificate store
CORE_GODEBUG="multipathtcp=0,tlsdemote256ecc=0,x509sslcertoverrideplatform=0"
CORE_LDFLAGS="-w -s -X runtime.godebugDefault=$CORE_GODEBUG"
