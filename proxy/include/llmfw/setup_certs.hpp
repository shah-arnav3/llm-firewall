#pragma once
// Creating the local CA and leaf, and trusting the CA: shared by `llmfw-setup certs`,
// `llmfw-setup trust` and `llmfw-setup install`.

#include <filesystem>
#include <stdexcept>
#include <string>
#include <string_view>

#include "llmfw/config.hpp"
#include "llmfw/openssl_ptr.hpp"
#include "llmfw/setup_keychain.hpp"

namespace llmfw::setup {

/// The CA certificate, leaf certificate and leaf key files a config names.
struct CertFiles {
  std::filesystem::path ca;
  std::filesystem::path leaf;
  std::filesystem::path key;

  [[nodiscard]] static CertFiles from(const CertConfig& certs);
};

/// The certificate files cannot be used as they are: missing, unreadable, or ca.pem is
/// not a name-constrained llm-firewall CA. Nothing was changed. The message names the file.
class CertificateError : public std::runtime_error {
 public:
  using std::runtime_error::runtime_error;
};

struct CreatedCa {
  std::string common_name;
  std::string sha256_fingerprint;
};

/// The first certificate in a PEM file, or null if the file cannot be read or holds none.
[[nodiscard]] X509Ptr readPemCertificate(const std::filesystem::path& path);

/// Creates the certificates' directory (0700), a CA named for `host_name` and today's
/// date, and a leaf it signs; writes the leaf and key, destroys the CA key, then writes
/// ca.pem (the certificate only, 0644). Existing files are replaced; callers that must
/// not replace them check first. Changes nothing in the Keychain.
/// @throws std::runtime_error on an OpenSSL failure, std::system_error on an I/O error.
CreatedCa createCertificates(const CertFiles& files, std::string_view host_name);

/// Trusts ca.pem for SSL in the login keychain (macOS asks the user to confirm), then
/// checks that macOS now trusts the leaf for claude.ai, as a TLS client would see it.
/// @return the CA's SHA-256 fingerprint.
/// @throws CertificateError if the CA or the leaf cannot be read, or the CA is not one
///         llm-firewall would trust; the Keychain is unchanged.
/// @throws std::runtime_error if trusting fails or is cancelled, or macOS still does not
///         trust the leaf afterwards.
std::string trustCertificates(KeychainTrust& keychain, const CertFiles& files);

}  // namespace llmfw::setup
