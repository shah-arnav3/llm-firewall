#include <gtest/gtest.h>
#include <sys/stat.h>
#include <unistd.h>

#include <filesystem>
#include <fstream>
#include <stdexcept>
#include <sstream>
#include <string>
#include <vector>

#include "llmfw/setup_ca.hpp"
#include "llmfw/setup_certs.hpp"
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

namespace {

/// A CA fingerprint that is in no keychain, so untrusting it runs no tool.
const std::string kAbsentCa(64, 'e');

unsigned modeOf(const fs::path& path) {
  struct stat st {};
  return ::stat(path.c_str(), &st) == 0 ? st.st_mode & 0777 : 0;
}

}  // namespace

TEST(Installation, RecordsEachChangeAndSavesTheManifestAfterIt) {
  TempDir tmp;
  const fs::path manifest = tmp.path() / "m.json";
  const fs::path src = tmp.path() / "src";
  fs::create_directories(src / "lib");
  writeText(src / "run", "#!/bin/sh\n");
  fs::permissions(src / "run", fs::perms::owner_all | fs::perms::group_read | fs::perms::group_exec);
  writeText(src / "lib" / "a.jar", "jar");

  llmfw::setup::Installation installation(manifest);
  installation.createDirectory(tmp.path() / "a" / "b");
  installation.writeFile(tmp.path() / "a" / "b" / "config.yaml", "x: 1\n", 0600);
  installation.copy(src, tmp.path() / "a" / "b" / "dist");
  installation.adoptFile(tmp.path() / "ca.pem");
  installation.recordCa(kAbsentCa);
  installation.recordAgent("dev.llmfirewall.proxy");

  const auto& m = installation.manifest();
  EXPECT_EQ(m.created_dirs, (std::vector<fs::path>{tmp.path() / "a", tmp.path() / "a" / "b", tmp.path() / "a/b/dist",
                                                   tmp.path() / "a/b/dist/lib"}));
  EXPECT_EQ(m.created_files.size(), 4u);
  EXPECT_EQ(m.loaded_agents, std::vector<std::string>{"dev.llmfirewall.proxy"});
  EXPECT_EQ(llmfw::setup::readManifest(manifest), m) << "saved after the last change";
  EXPECT_EQ(modeOf(tmp.path() / "a"), 0700u);
  EXPECT_EQ(modeOf(tmp.path() / "a/b/config.yaml"), 0600u);
  EXPECT_EQ(modeOf(tmp.path() / "a/b/dist/run"), 0750u) << "copies keep file modes";
  EXPECT_EQ(readText(tmp.path() / "a/b/dist/lib/a.jar"), "jar");
  EXPECT_THROW(installation.copy(src, tmp.path() / "a" / "b" / "dist"), std::system_error) << "never over existing files";
}

TEST(Installation, UndoReversesTheManifestAndKeepsFilesInstallDidNotCreate) {
  TempDir tmp;
  const fs::path manifest = tmp.path() / "m.json";
  llmfw::setup::Installation installation(manifest);
  installation.createDirectory(tmp.path() / "app" / "bin");
  installation.writeFile(tmp.path() / "app" / "bin" / "tool", "t", 0755);
  installation.recordCa(kAbsentCa);
  installation.recordAgent("dev.llmfirewall.proxy");
  installation.recordAgent("dev.llmfirewall.collector");
  writeText(tmp.path() / "app" / "llm-firewall.db", "data");  // Made later by the collector.

  const FakeLaunchctl loaded(0, 0);
  llmfw::setup::KeychainTrust keychain(tmp.path() / "no-such-security-tool", tmp.path() / "k.keychain-db");
  llmfw::setup::undo(installation.manifest(), manifest, llmfw::setup::LaunchAgents(loaded.tool(), 501), keychain);

  EXPECT_EQ(loaded.calls(), (std::vector<std::string>{"print gui/501/dev.llmfirewall.collector",
                                                      "bootout gui/501/dev.llmfirewall.collector",
                                                      "print gui/501/dev.llmfirewall.proxy",
                                                      "bootout gui/501/dev.llmfirewall.proxy"}));
  EXPECT_FALSE(fs::exists(tmp.path() / "app" / "bin"));
  EXPECT_TRUE(fs::exists(tmp.path() / "app" / "llm-firewall.db")) << "and so its directory stays";
  EXPECT_FALSE(fs::exists(manifest));

  const FakeLaunchctl unloaded(113, 0);
  EXPECT_NO_THROW(llmfw::setup::undo(installation.manifest(), manifest, llmfw::setup::LaunchAgents(unloaded.tool(), 501),
                                     keychain))
      << "undo can be repeated";
}

TEST(InstallSteps, TheInstalledConfigCapturesAndDecrypts) {
  const std::string example = readText(fs::path(LLMFW_REPO_DIR) / "config" / "llm-firewall.yaml");
  const std::string installed = llmfw::setup::installedConfig(example);
  EXPECT_NE(installed.find("\n  mode: full\n"), std::string::npos);
  EXPECT_NE(installed.find("\n  decrypt: true\n"), std::string::npos);
  EXPECT_EQ(installed.find("metadata_only\n"), std::string::npos);
  EXPECT_THROW((void)llmfw::setup::installedConfig("proxy:\n  mode: full\n"), std::invalid_argument);
}

TEST(InstallSteps, AdoptsOnlyTrustedCertificatesWhoseLeafTheCaIssued) {
  TempDir tmp;
  llmfw::CertConfig certs;
  certs.dir = tmp.path() / "certs";
  const auto files = llmfw::setup::CertFiles::from(certs);
  const std::string fingerprint = llmfw::setup::createCertificates(files, "host-a").sha256_fingerprint;
  const std::vector<llmfw::setup::InstalledCa> trusted = {{fingerprint, "llm-firewall local CA (host-a)", true}};

  EXPECT_TRUE(llmfw::setup::canAdoptCertificates(certs, trusted));
  EXPECT_FALSE(llmfw::setup::canAdoptCertificates(certs, {{fingerprint, "cn", false}})) << "present but not trusted";
  EXPECT_FALSE(llmfw::setup::canAdoptCertificates(certs, {})) << "not in the keychain";

  llmfw::CertConfig other;
  other.dir = tmp.path() / "other";
  (void)llmfw::setup::createCertificates(llmfw::setup::CertFiles::from(other), "host-b");
  fs::copy_file(other.dir / "leaf.pem", files.leaf, fs::copy_options::overwrite_existing);
  fs::copy_file(other.dir / "leaf.key", files.key, fs::copy_options::overwrite_existing);
  EXPECT_FALSE(llmfw::setup::canAdoptCertificates(certs, trusted)) << "a leaf another CA issued";

  fs::remove(files.key);
  EXPECT_FALSE(llmfw::setup::canAdoptCertificates(certs, trusted)) << "a missing key";
}

TEST(InstallSteps, NewCertificatesAreRecordedBeforeTheyAreTrusted) {
  TempDir tmp;
  llmfw::CertConfig certs;
  certs.dir = tmp.path() / "certs";
  llmfw::setup::Installation installation(tmp.path() / "m.json");
  // The fake tool succeeds without adding the CA anywhere, so the trust check fails.
  writeText(tmp.path() / "security", "#!/bin/sh\nexit 0\n");
  fs::permissions(tmp.path() / "security", fs::perms::owner_all);
  llmfw::setup::KeychainTrust keychain(tmp.path() / "security", tmp.path() / "k.keychain-db");

  EXPECT_THROW((void)llmfw::setup::installCertificates(installation, keychain, certs, "host-c"), std::runtime_error);
  const auto files = llmfw::setup::CertFiles::from(certs);
  EXPECT_EQ(installation.manifest().created_files, (std::vector<fs::path>{files.ca, files.leaf, files.key}));
  EXPECT_EQ(installation.manifest().ca_sha256_fingerprint,
            llmfw::setup::sha256Fingerprint(*llmfw::setup::readPemCertificate(files.ca)))
      << "so undo can untrust a CA whose trust check failed";
}

TEST(InstallSteps, InstallsAnAgentFromItsTemplate) {
  TempDir tmp;
  writeText(tmp.path() / "agent.plist.in", "<string>@CONFIG@</string>\n");
  const FakeLaunchctl fake(0, 0);
  llmfw::setup::Installation installation(tmp.path() / "m.json");
  llmfw::setup::installAgent(installation, llmfw::setup::LaunchAgents(fake.tool(), 501), tmp.path() / "agent.plist.in",
                             tmp.path() / "agent.plist", "dev.llmfirewall.proxy", {{"CONFIG", "/c.yaml"}});
  EXPECT_EQ(readText(tmp.path() / "agent.plist"), "<string>/c.yaml</string>\n");
  EXPECT_EQ(fake.calls(), std::vector<std::string>{"bootstrap gui/501 " + (tmp.path() / "agent.plist").string()});
  EXPECT_EQ(installation.manifest().created_files, std::vector<fs::path>{tmp.path() / "agent.plist"});
  EXPECT_EQ(installation.manifest().loaded_agents, std::vector<std::string>{"dev.llmfirewall.proxy"});
  EXPECT_THROW(llmfw::setup::installAgent(installation, llmfw::setup::LaunchAgents(fake.tool(), 501),
                                          tmp.path() / "missing.in", tmp.path() / "x.plist", "x", {}),
               std::runtime_error);
}

TEST(InstallSteps, FindsJava21WithJavaHome) {
  TempDir tmp;
  writeText(tmp.path() / "java_home", "#!/bin/sh\n[ \"$1 $2\" = \"-v 21\" ] || exit 2\necho /Library/Java/jdk-21/Home\n");
  fs::permissions(tmp.path() / "java_home", fs::perms::owner_all);
  EXPECT_EQ(llmfw::setup::findJava21(tmp.path() / "java_home"), "/Library/Java/jdk-21/Home");
  writeText(tmp.path() / "none", "#!/bin/sh\nexit 1\n");
  fs::permissions(tmp.path() / "none", fs::perms::owner_all);
  EXPECT_THROW((void)llmfw::setup::findJava21(tmp.path() / "none"), std::runtime_error);
}

TEST(RunToolOutput, ReadsOutputLargerThanAPipeBufferWithoutBlocking) {
  TempDir tmp;
  writeText(tmp.path() / "big", "#!/bin/sh\nhead -c 200000 /dev/zero | tr '\\000' x\necho\n");
  fs::permissions(tmp.path() / "big", fs::perms::owner_all);
  const std::string out = llmfw::setup::runToolOutput(tmp.path() / "big", {});
  EXPECT_EQ(out, std::string(200000, 'x')) << "and the trailing newline is removed";
}
