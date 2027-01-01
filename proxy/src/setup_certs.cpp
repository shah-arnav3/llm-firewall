#include "llmfw/setup_certs.hpp"

#include <chrono>

#include <openssl/pem.h>
#include <openssl/x509.h>

#include "llmfw/fs_util.hpp"
#include "llmfw/setup_ca.hpp"
#include "llmfw/setup_leaf.hpp"
#include "llmfw/trust_verifier.hpp"

namespace llmfw::setup {

CertFiles CertFiles::from(const CertConfig& certs) {
  return {certs.dir / certs.ca_cert_file, certs.dir / certs.leaf_cert_file, certs.dir / certs.leaf_key_file};
}

X509Ptr readPemCertificate(const std::filesystem::path& path) {
  const BioPtr bio(BIO_new_file(path.c_str(), "r"));
  return X509Ptr(bio ? PEM_read_bio_X509(bio.get(), nullptr, nullptr, nullptr) : nullptr);
}

CreatedCa createCertificates(const CertFiles& files, std::string_view host_name) {
  createPrivateDirectories(files.ca.parent_path());
  CaSpec ca_spec;
  ca_spec.common_name = caCommonName(host_name, std::chrono::floor<std::chrono::days>(std::chrono::system_clock::now()));
  EphemeralCa ca = generateConstrainedCa(ca_spec);
  const IssuedLeaf leaf = issueLeaf(ca, LeafSpec{});
  destroyCaKey(ca);
  writeLeaf(leaf, files.leaf, files.key);
  writeFileAtomically(files.ca, caCertificatePem(ca), 0644);
  return {ca_spec.common_name, sha256Fingerprint(*ca.cert)};
}

std::string trustCertificates(KeychainTrust& keychain, const CertFiles& files) {
  const X509Ptr ca = readPemCertificate(files.ca);
  const X509Ptr leaf = readPemCertificate(files.leaf);
  if (!ca || !leaf) {
    throw CertificateError("cannot read " + (ca ? files.leaf : files.ca).string() + "; run llmfw-setup certs first");
  }
  try {
    checkTrustableCa(*ca);
  } catch (const std::invalid_argument& e) {
    throw CertificateError(files.ca.string() + " will not be trusted: " + e.what());
  }
  keychain.trustCa(files.ca);

  // The macOS trust evaluation the proxy uses for origins, given the leaf and the CA
  // as a TLS client would see them: it succeeds only if the CA's trust is in effect.
  // macOS does not look up the issuer in the keychain, so the CA must be in the chain.
  STACK_OF(X509)* chain = sk_X509_new_null();
  sk_X509_push(chain, leaf.get());
  sk_X509_push(chain, ca.get());
  const VerifyResult verdict = SystemTrustVerifier().verify(chain, "claude.ai");
  sk_X509_free(chain);
  if (!verdict.ok) {
    throw std::runtime_error("macOS still does not trust " + files.leaf.string() + " for claude.ai: " + verdict.reason);
  }
  return sha256Fingerprint(*ca);
}

}  // namespace llmfw::setup
