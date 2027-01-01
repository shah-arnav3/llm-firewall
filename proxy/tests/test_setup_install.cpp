#include <gtest/gtest.h>
#include <sys/stat.h>
#include <unistd.h>

#include <filesystem>
#include <fstream>
#include <stdexcept>
#include <string>

#include "llmfw/setup_install.hpp"

namespace fs = std::filesystem;
using llmfw::setup::InstallManifest;

namespace {

class TempDir {
 public:
  TempDir() {
    std::string tmpl = (fs::temp_directory_path() / "llmfw-install-XXXXXX").string();
    path_ = ::mkdtemp(tmpl.data());
  }
  ~TempDir() { fs::remove_all(path_); }
  TempDir(const TempDir&) = delete;
  TempDir& operator=(const TempDir&) = delete;
  [[nodiscard]] const fs::path& path() const { return path_; }

 private:
  fs::path path_;
};

void writeText(const fs::path& path, const std::string& text) { std::ofstream(path) << text; }

}  // namespace

TEST(InstallManifest, RoundTripsThroughJsonWithOwnerOnlyMode) {
  TempDir dir;
  InstallManifest manifest;
  manifest.ca_sha256_fingerprint = std::string(64, 'a');
  manifest.created_files = {"/Users/x/Library/LaunchAgents/dev.llmfirewall.proxy.plist",
                            "/tmp/odd \"name\" with \\ and \t tab and caf\xC3\xA9"};
  manifest.created_dirs = {"/Users/x/Library/Logs/llm-firewall"};
  manifest.loaded_agents = {"dev.llmfirewall.proxy", "dev.llmfirewall.collector"};
  const fs::path path = dir.path() / "install-manifest.json";
  llmfw::setup::writeManifest(manifest, path);

  EXPECT_EQ(llmfw::setup::readManifest(path), manifest);
  struct stat st {};
  ASSERT_EQ(::stat(path.c_str(), &st), 0);
  EXPECT_EQ(st.st_mode & 0777, 0600);
}

TEST(InstallManifest, AnEmptyManifestRoundTrips) {
  TempDir dir;
  const fs::path path = dir.path() / "m.json";
  llmfw::setup::writeManifest(InstallManifest{}, path);
  EXPECT_EQ(llmfw::setup::readManifest(path), InstallManifest{});
}

TEST(InstallManifest, AMissingFileIsNoManifest) {
  TempDir dir;
  EXPECT_EQ(llmfw::setup::readManifest(dir.path() / "none.json"), std::nullopt);
}

TEST(InstallManifest, RejectsMalformedOrForeignFiles) {
  TempDir dir;
  const fs::path path = dir.path() / "m.json";
  for (const char* bad : {"{\"version\": 1", "[1, 2]", "{\"version\": 2, \"ca_sha256_fingerprint\": \"\", "
                          "\"created_files\": [], \"created_dirs\": [], \"loaded_agents\": []}",
                          "{\"version\": 1}"}) {
    writeText(path, bad);
    EXPECT_THROW((void)llmfw::setup::readManifest(path), std::runtime_error) << bad;
  }
}

TEST(RenderTemplate, ReplacesEveryTokenAndEscapesForXml) {
  const std::string out = llmfw::setup::renderTemplate(
      "<string>@BIN_DIR@/llmfw-proxy</string><string>@CONFIG@</string><string>@BIN_DIR@</string>",
      {{"BIN_DIR", "/Users/a&b/bin"}, {"CONFIG", "/c/<x>\"'.yaml"}});
  EXPECT_EQ(out,
            "<string>/Users/a&amp;b/bin/llmfw-proxy</string><string>/c/&lt;x&gt;&quot;&apos;.yaml</string>"
            "<string>/Users/a&amp;b/bin</string>");
}

TEST(RenderTemplate, AValueThatLooksLikeATokenIsNotExpandedAgain) {
  EXPECT_EQ(llmfw::setup::renderTemplate("@A@ @B@", {{"A", "@B"}, {"B", "b"}}), "@B b");
}

TEST(RenderTemplate, ATokenWithoutAValueIsAnError) {
  EXPECT_THROW((void)llmfw::setup::renderTemplate("@BIN_DIR@ @JAVAHOME@", {{"BIN_DIR", "/b"}}), std::invalid_argument);
}
