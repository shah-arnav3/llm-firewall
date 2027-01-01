#include <gtest/gtest.h>
#include <sys/stat.h>
#include <unistd.h>

#include <filesystem>
#include <fstream>
#include <string>

#include "llmfw/setup_ca.hpp"
#include "llmfw/setup_certs.hpp"

namespace fs = std::filesystem;
using llmfw::setup::CertFiles;

namespace {

class TempDir {
 public:
  TempDir() {
    std::string tmpl = (fs::temp_directory_path() / "llmfw-certs-XXXXXX").string();
    path_ = ::mkdtemp(tmpl.data());
  }
  ~TempDir() { fs::remove_all(path_); }
  TempDir(const TempDir&) = delete;
  TempDir& operator=(const TempDir&) = delete;
  [[nodiscard]] const fs::path& path() const { return path_; }

 private:
  fs::path path_;
};

unsigned modeOf(const fs::path& path) {
  struct stat st {};
  return ::stat(path.c_str(), &st) == 0 ? st.st_mode & 0777 : 0;
}

}  // namespace

TEST(SetupCerts, CertFilesComeFromTheConfig) {
  llmfw::CertConfig certs;
  certs.dir = "/c";
  const CertFiles files = CertFiles::from(certs);
  EXPECT_EQ(files.ca, "/c/ca.pem");
  EXPECT_EQ(files.leaf, "/c/leaf.pem");
  EXPECT_EQ(files.key, "/c/leaf.key");
}

TEST(SetupCerts, CreatesATrustableCaAndItsLeafWithPrivateModes) {
  TempDir tmp;
  const fs::path dir = tmp.path() / "certs";
  const CertFiles files{dir / "ca.pem", dir / "leaf.pem", dir / "leaf.key"};
  const llmfw::setup::CreatedCa created = llmfw::setup::createCertificates(files, "host-a");

  EXPECT_EQ(created.common_name.rfind(llmfw::setup::kCaCommonNamePrefix, 0), 0u) << created.common_name;
  EXPECT_NE(created.common_name.find("host-a"), std::string::npos);
  const llmfw::X509Ptr ca = llmfw::setup::readPemCertificate(files.ca);
  ASSERT_TRUE(ca);
  EXPECT_EQ(llmfw::setup::sha256Fingerprint(*ca), created.sha256_fingerprint);
  EXPECT_NO_THROW(llmfw::setup::checkTrustableCa(*ca));
  EXPECT_TRUE(llmfw::setup::readPemCertificate(files.leaf));
  EXPECT_EQ(modeOf(dir), 0700u);
  EXPECT_EQ(modeOf(files.key), 0600u);
  EXPECT_EQ(modeOf(files.ca), 0644u);
}

TEST(SetupCerts, TrustRefusesMissingOrForeignCertificatesWithoutRunningTheTool) {
  TempDir tmp;
  // A tool that would fail the test if run: the checks come first.
  const llmfw::setup::CertFiles missing{tmp.path() / "ca.pem", tmp.path() / "leaf.pem", tmp.path() / "leaf.key"};
  llmfw::setup::KeychainTrust keychain(tmp.path() / "no-such-security-tool", tmp.path() / "k.keychain-db");
  EXPECT_THROW((void)llmfw::setup::trustCertificates(keychain, missing), llmfw::setup::CertificateError);

  // A leaf certificate is not a CA llm-firewall would trust.
  const CertFiles real{tmp.path() / "c" / "ca.pem", tmp.path() / "c" / "leaf.pem", tmp.path() / "c" / "leaf.key"};
  (void)llmfw::setup::createCertificates(real, "host-b");
  const CertFiles leaf_as_ca{real.leaf, real.leaf, real.key};
  EXPECT_THROW((void)llmfw::setup::trustCertificates(keychain, leaf_as_ca), llmfw::setup::CertificateError);
}
