#include <gtest/gtest.h>
#include <sys/stat.h>
#include <unistd.h>

#include <filesystem>
#include <fstream>
#include <stdexcept>
#include <sstream>
#include <string>
#include <vector>

#include "llmfw/setup_install.hpp"
#include "llmfw/setup_process.hpp"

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

std::string readText(const fs::path& path) {
  std::ostringstream out;
  out << std::ifstream(path).rdbuf();
  return out.str();
}

/// A fake `launchctl` that appends each run's arguments to a log. `print` exits with
/// `print_status` (0 = loaded); `bootstrap` and `bootout` exit with `change_status`.
class FakeLaunchctl {
 public:
  FakeLaunchctl(int print_status, int change_status) {
    writeText(tool(), "#!/bin/sh\necho \"$*\" >> '" + log().string() + "'\n[ \"$1\" = print ] && exit " +
                          std::to_string(print_status) + "\nexit " + std::to_string(change_status) + "\n");
    fs::permissions(tool(), fs::perms::owner_all);
  }
  [[nodiscard]] fs::path tool() const { return dir_.path() / "launchctl"; }
  [[nodiscard]] fs::path log() const { return dir_.path() / "calls.log"; }
  [[nodiscard]] std::vector<std::string> calls() const {
    std::vector<std::string> out;
    std::istringstream in(fs::exists(log()) ? readText(log()) : "");
    for (std::string line; std::getline(in, line);) {
      out.push_back(line);
    }
    return out;
  }

 private:
  TempDir dir_;
};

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

TEST(LaunchAgents, BootstrapsIntoTheUsersGuiDomain) {
  const FakeLaunchctl fake(0, 0);
  llmfw::setup::LaunchAgents(fake.tool(), 501).bootstrap("/a/dev.llmfirewall.proxy.plist");
  EXPECT_EQ(fake.calls(), std::vector<std::string>{"bootstrap gui/501 /a/dev.llmfirewall.proxy.plist"});
}

TEST(LaunchAgents, AFailedBootstrapThrows) {
  const FakeLaunchctl fake(0, 5);
  EXPECT_THROW(llmfw::setup::LaunchAgents(fake.tool(), 501).bootstrap("/a.plist"), std::runtime_error);
}

TEST(LaunchAgents, BootsOutOnlyALoadedAgent) {
  const FakeLaunchctl loaded(0, 0);
  EXPECT_TRUE(llmfw::setup::LaunchAgents(loaded.tool(), 501).bootout("dev.llmfirewall.proxy"));
  EXPECT_EQ(loaded.calls(), (std::vector<std::string>{"print gui/501/dev.llmfirewall.proxy",
                                                      "bootout gui/501/dev.llmfirewall.proxy"}));
  const FakeLaunchctl unloaded(113, 0);
  EXPECT_FALSE(llmfw::setup::LaunchAgents(unloaded.tool(), 501).bootout("dev.llmfirewall.proxy"));
  EXPECT_EQ(unloaded.calls(), std::vector<std::string>{"print gui/501/dev.llmfirewall.proxy"});
}

TEST(LaunchAgents, IsLoadedFollowsTheExitStatusOfPrint) {
  EXPECT_TRUE(llmfw::setup::LaunchAgents(FakeLaunchctl(0, 0).tool(), 501).isLoaded("x"));
  EXPECT_FALSE(llmfw::setup::LaunchAgents(FakeLaunchctl(113, 0).tool(), 501).isLoaded("x"));
}

TEST(LaunchdTemplates, BothRenderIntoValidPlists) {
  TempDir dir;
  const std::vector<std::pair<std::string, std::string>> vars = {
      {"BIN_DIR", "/Users/a&b/bin"}, {"CONFIG", "/Users/a&b/llm-firewall.yaml"}, {"LOGS_DIR", "/Users/a&b/logs"},
      {"JAVA", "/Library/Java/jdk-21/Contents/Home"}, {"COLLECTOR_DIST", "/Users/a&b/bin/llmfw-collector"}};
  for (const char* label : {"dev.llmfirewall.proxy", "dev.llmfirewall.collector"}) {
    const fs::path source = fs::path(LLMFW_REPO_DIR) / "launchd" / (std::string(label) + ".plist");
    const std::string rendered = llmfw::setup::renderTemplate(readText(source), vars);
    EXPECT_NE(rendered.find(std::string("<string>") + label + "</string>"), std::string::npos) << label;
    EXPECT_NE(rendered.find("/Users/a&amp;b/llm-firewall.yaml"), std::string::npos) << label;
    const fs::path out = dir.path() / (std::string(label) + ".plist");
    writeText(out, rendered);
    EXPECT_EQ(llmfw::setup::runToolStatus("/usr/bin/plutil", {"-lint", out.string()},
                                          llmfw::setup::ToolOutput::kDiscard), 0) << label;
  }
}
