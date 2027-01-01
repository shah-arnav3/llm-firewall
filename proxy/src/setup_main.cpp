// llmfw-setup: sets Claude up so its traffic goes through llmfw-proxy.
//
//   llmfw-setup profile [--config <path>] [--output <path>] [--scope user|system]
//       Writes a macOS configuration profile that sets only Claude's egressProxyPacUrl to
//       the proxy's PAC (http://<listen address>:<port>/proxy.pac). It does not install
//       it; installing it is the user's step in System Settings.
//   llmfw-setup certs [--config <path>] [--force]
//       Creates the name-constrained local CA and the leaf certificate in the
//       configured certs directory, then destroys the CA key. It changes nothing in
//       the Keychain. Existing certificate files are replaced only with --force.
//   llmfw-setup trust [--config <path>]
//       Checks that <certs>/ca.pem is a name-constrained llm-firewall CA, adds it to the
//       login keychain and trusts it for SSL in the user trust domain with Apple's
//       `security` tool (macOS asks to confirm), then checks that macOS trusts the leaf
//       for claude.ai.
//   llmfw-setup untrust
//       Removes the trust settings and the certificate of every llm-firewall CA in the
//       keychain (macOS asks to confirm each).
//   llmfw-setup install [--repo <dir>]
//       Installs from a built repository (default: the current directory): the config,
//       the certificates (an existing trusted pair is adopted), the binaries and the
//       collector, the profile file, and the two LaunchAgents. Every change goes into
//       the install manifest; if a step fails, the changes so far are undone. Installing
//       the profile stays the user's step in System Settings.
//   llmfw-setup uninstall [--purge]
//       Reverses the install manifest: stops and removes the LaunchAgents, untrusts and
//       deletes the CA (macOS asks to confirm), and deletes the files and directories
//       install created, keeping directories that hold anything else. --purge also
//       deletes the database, logs, models and config. Removing the profile stays the
//       user's step in System Settings.
//   llmfw-setup status
//       Reports, changing nothing: whether it is installed, each LaunchAgent, the CA's
//       trust, the leaf's expiry, the collector's socket, the database size, and whether
//       Claude's proxy profile is installed.
//   llmfw-setup --help | --version
//
// Exit codes: 0 ok; 1 usage; 2 preflight failed (bad config, certificates exist
// without --force, ca.pem missing or not an llm-firewall CA, already installed, a
// missing build, no Java 21, or the proxy's port in use); 4 other failure, including a
// cancelled macOS prompt.

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <ctime>
#include <exception>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <pwd.h>
#include <sys/socket.h>
#include <unistd.h>

#include "llmfw/cert_store.hpp"
#include "llmfw/config.hpp"
#include "llmfw/pac.hpp"
#include "llmfw/random_id.hpp"
#include "llmfw/setup_certs.hpp"
#include "llmfw/setup_install.hpp"
#include "llmfw/setup_keychain.hpp"
#include "llmfw/setup_paths.hpp"
#include "llmfw/setup_profile.hpp"

namespace {

enum SetupExit : int { kExitOk = 0, kExitUsage = 1, kExitPreflight = 2, kExitFailure = 4 };

constexpr std::string_view kUsage =
    "usage: llmfw-setup profile [--config <path>] [--output <path>] [--scope user|system]\n"
    "       llmfw-setup certs [--config <path>] [--force]\n"
    "       llmfw-setup trust [--config <path>]\n"
    "       llmfw-setup untrust\n"
    "       llmfw-setup install [--repo <dir>]\n"
    "       llmfw-setup uninstall [--purge]\n"
    "       llmfw-setup status\n"
    "       llmfw-setup --help | --version\n";

int usage() {
  std::fputs(kUsage.data(), stderr);
  return kExitUsage;
}

void error(const std::string& message) { std::fprintf(stderr, "llmfw-setup: %s\n", message.c_str()); }

int profile(int argc, char** argv) {
  namespace setup = llmfw::setup;
  const setup::InstallPaths paths = setup::InstallPaths::forCurrentUser();
  std::optional<std::filesystem::path> config_path;
  std::filesystem::path output = paths.profile_file;
  setup::ProfileScope scope = setup::ProfileScope::kUser;
  for (int i = 2; i < argc; ++i) {
    const std::string_view arg = argv[i];
    if (arg == "--config" && i + 1 < argc) {
      config_path = argv[++i];
    } else if (arg == "--output" && i + 1 < argc) {
      output = argv[++i];
    } else if (arg == "--scope" && i + 1 < argc && (std::string_view(argv[i + 1]) == "user" ||
                                                     std::string_view(argv[i + 1]) == "system")) {
      scope = std::string_view(argv[++i]) == "user" ? setup::ProfileScope::kUser : setup::ProfileScope::kSystem;
    } else {
      return usage();
    }
  }

  llmfw::ProxyConfig config;
  try {
    config = llmfw::loadProxyConfig(config_path ? *config_path : paths.config_file);
  } catch (const llmfw::ConfigError& e) {
    error(std::string("configuration: ") + e.what());
    return kExitPreflight;
  }

  const std::string pac_url = llmfw::pacUrl(config.listen.address, config.listen.port);
  setup::writeProfile(output,
                      setup::buildEgressProxyProfile(pac_url, scope, llmfw::randomUuid(), llmfw::randomUuid()));
  std::printf("Wrote %s\n", output.c_str());
  std::printf("It sets only Claude's egressProxyPacUrl to %s.\n\n", pac_url.c_str());
  std::printf("To install: open \"%s\", then approve it in System Settings > General > Device Management.\n",
              output.c_str());
  std::puts("Then quit Claude (Cmd-Q) and start it normally: Claude reads the setting at launch.");
  std::puts("To remove: System Settings > General > Device Management, select the profile, click Remove.");
  return kExitOk;
}

std::string hostName() {
  char name[256] = {};
  return ::gethostname(name, sizeof name - 1) == 0 && name[0] != '\0' ? name : "unknown-host";
}

int certs(int argc, char** argv) {
  namespace setup = llmfw::setup;
  namespace fs = std::filesystem;
  const setup::InstallPaths paths = setup::InstallPaths::forCurrentUser();
  std::optional<fs::path> config_path;
  bool force = false;
  for (int i = 2; i < argc; ++i) {
    const std::string_view arg = argv[i];
    if (arg == "--config" && i + 1 < argc) {
      config_path = argv[++i];
    } else if (arg == "--force") {
      force = true;
    } else {
      return usage();
    }
  }

  llmfw::ProxyConfig config;
  try {
    config = llmfw::loadProxyConfig(config_path ? *config_path : paths.config_file);
  } catch (const llmfw::ConfigError& e) {
    error(std::string("configuration: ") + e.what());
    return kExitPreflight;
  }
  const fs::path dir = config.certs.dir;
  const fs::path ca_path = dir / config.certs.ca_cert_file;
  const fs::path leaf_path = dir / config.certs.leaf_cert_file;
  const fs::path key_path = dir / config.certs.leaf_key_file;
  if (!force) {
    for (const fs::path& path : {ca_path, leaf_path, key_path}) {
      if (fs::exists(fs::symlink_status(path))) {
        error(path.string() + " already exists; run with --force to replace the certificates");
        return kExitPreflight;
      }
    }
  }

  const setup::CreatedCa ca = setup::createCertificates({ca_path, leaf_path, key_path}, hostName());
  std::printf("Created %s\n", ca.common_name.c_str());
  std::printf("  CA certificate: %s\n", ca_path.c_str());
  std::printf("  SHA-256 fingerprint: %s\n", ca.sha256_fingerprint.c_str());
  std::printf("  Leaf certificate: %s\n", leaf_path.c_str());
  std::printf("  Leaf key: %s\n", key_path.c_str());
  std::puts("The CA key was destroyed: nothing can issue new certificates from this CA.");
  std::puts("Nothing in your Keychain changed, so no client trusts this CA yet.");
  return kExitOk;
}

int trust(int argc, char** argv) {
  namespace setup = llmfw::setup;
  namespace fs = std::filesystem;
  const setup::InstallPaths paths = setup::InstallPaths::forCurrentUser();
  std::optional<fs::path> config_path;
  for (int i = 2; i < argc; ++i) {
    if (std::string_view(argv[i]) == "--config" && i + 1 < argc) {
      config_path = argv[++i];
    } else {
      return usage();
    }
  }

  llmfw::ProxyConfig config;
  try {
    config = llmfw::loadProxyConfig(config_path ? *config_path : paths.config_file);
  } catch (const llmfw::ConfigError& e) {
    error(std::string("configuration: ") + e.what());
    return kExitPreflight;
  }
  const setup::CertFiles files = setup::CertFiles::from(config.certs);
  setup::KeychainTrust keychain;
  std::string fingerprint;
  try {
    std::puts("macOS will ask you to confirm the trust change.");
    fingerprint = setup::trustCertificates(keychain, files);
  } catch (const setup::CertificateError& e) {
    error(e.what());
    return kExitPreflight;
  }
  std::printf("Trusted %s for SSL in your login keychain.\n", files.ca.c_str());
  std::printf("  SHA-256 fingerprint: %s\n", fingerprint.c_str());
  std::puts("macOS now trusts the leaf certificate for claude.ai.");

  for (const setup::InstalledCa& other : keychain.findInstalled()) {
    if (other.sha256_fingerprint != fingerprint) {
      std::printf("Another llm-firewall CA is still in the keychain: %s (%s)\n", other.common_name.c_str(),
                  other.sha256_fingerprint.c_str());
    }
  }
  std::puts("To undo: llmfw-setup untrust");
  return kExitOk;
}

int untrust(int argc, char** /*argv*/) {
  if (argc != 2) {
    return usage();
  }
  llmfw::setup::KeychainTrust keychain;
  const std::vector<llmfw::setup::InstalledCa> installed = keychain.findInstalled();
  if (installed.empty()) {
    std::puts("No llm-firewall CA is in the keychain.");
    return kExitOk;
  }
  std::puts("macOS will ask you to confirm each trust change.");
  for (const llmfw::setup::InstalledCa& ca : installed) {
    keychain.untrustCa(ca.sha256_fingerprint);
    std::printf("Removed %s (%s)\n", ca.common_name.c_str(), ca.sha256_fingerprint.c_str());
  }
  return kExitOk;
}

/// Whether something accepts connections on the loopback address and port.
bool portInUse(const std::string& address, std::uint16_t port) {
  sockaddr_storage storage{};
  socklen_t length = 0;
  if (auto* v4 = reinterpret_cast<sockaddr_in*>(&storage); inet_pton(AF_INET, address.c_str(), &v4->sin_addr) == 1) {
    v4->sin_family = AF_INET;
    v4->sin_port = htons(port);
    length = sizeof *v4;
  } else if (auto* v6 = reinterpret_cast<sockaddr_in6*>(&storage);
             inet_pton(AF_INET6, address.c_str(), &v6->sin6_addr) == 1) {
    v6->sin6_family = AF_INET6;
    v6->sin6_port = htons(port);
    length = sizeof *v6;
  } else {
    return false;
  }
  const int fd = ::socket(storage.ss_family, SOCK_STREAM, 0);
  if (fd < 0) {
    return false;
  }
  const bool connected = ::connect(fd, reinterpret_cast<sockaddr*>(&storage), length) == 0;
  ::close(fd);
  return connected;
}

/// Whether Claude's managed preferences exist for this user, which is where macOS puts
/// an installed proxy profile's settings.
bool claudeProfileInstalled() {
  const passwd* user = ::getpwuid(::getuid());
  return user != nullptr && std::filesystem::exists(std::filesystem::path("/Library/Managed Preferences") /
                                                    user->pw_name / "com.anthropic.claudefordesktop.plist");
}

int install(int argc, char** argv) {
  namespace setup = llmfw::setup;
  namespace fs = std::filesystem;
  fs::path repo = ".";
  for (int i = 2; i < argc; ++i) {
    if (std::string_view(argv[i]) == "--repo" && i + 1 < argc) {
      repo = argv[++i];
    } else {
      return usage();
    }
  }
  const setup::InstallPaths paths = setup::InstallPaths::forCurrentUser();
  const setup::InstallSources sources{repo / "proxy/build/llmfw-proxy", repo / "proxy/build/llmfw-setup",
                                      repo / "collector/build/install/llmfw-collector", repo / "config/llm-firewall.yaml",
                                      repo / "launchd"};
  fs::path java;
  llmfw::ProxyConfig config;
  try {
    setup::checkInstallable(paths, sources);
    java = setup::findJava21();
    config = llmfw::loadProxyConfig(fs::exists(paths.config_file) ? paths.config_file : sources.config_template);
  } catch (const setup::InstallPreflightError& e) {
    error(e.what());
    return kExitPreflight;
  } catch (const llmfw::ConfigError& e) {
    error(std::string("configuration: ") + e.what());
    return kExitPreflight;
  } catch (const std::runtime_error& e) {
    error(e.what());
    return kExitPreflight;
  }
  if (portInUse(config.listen.address, config.listen.port)) {
    error("port " + std::to_string(config.listen.port) + " is in use; stop whatever listens there (another llmfw-proxy?)");
    return kExitPreflight;
  }

  setup::KeychainTrust keychain;
  const setup::LaunchAgents agents;
  setup::InstallTools tools{agents,
                            [&keychain](setup::Installation& installation, const llmfw::CertConfig& certs) {
                              return setup::installCertificates(installation, keychain, certs, hostName());
                            },
                            java};
  std::puts("Installing. Unless a trusted llm-firewall CA is already in place, macOS will ask you to confirm trusting one.");
  setup::InstallReport report;
  try {
    report = setup::install(paths, sources, tools, keychain);
  } catch (const std::exception& e) {
    error(std::string("install failed and was undone: ") + e.what());
    return kExitFailure;
  }

  std::printf("Installed into %s; the manifest is %s.\n", paths.app_support.c_str(), paths.manifest.c_str());
  std::puts(report.ca == setup::CaSource::kAdopted ? "Adopted the CA and leaf already trusted in your keychain."
                                                   : "Created a CA, destroyed its key, and trusted it in your login keychain.");
  if (report.kept_config) {
    const llmfw::ProxyConfig kept = llmfw::loadProxyConfig(paths.config_file);
    std::printf("Kept your config %s.\n", paths.config_file.c_str());
    if (kept.mode != llmfw::CaptureMode::kFull || !kept.decrypt) {
      std::puts("  Warning: it does not set proxy.mode: full and proxy.decrypt: true, so nothing is analyzed.");
    }
  }
  std::printf("Started the LaunchAgents %s and %s; their logs are in %s.\n", setup::kCollectorAgentLabel,
              setup::kProxyAgentLabel, paths.logs_dir.c_str());
  if (claudeProfileInstalled()) {
    std::puts("Claude's proxy profile is already installed. Quit Claude (Cmd-Q) and start it again.");
  } else {
    std::printf("Last step: open \"%s\", approve it in System Settings > General > Device Management,\n",
                paths.profile_file.c_str());
    std::puts("then quit Claude (Cmd-Q) and start it again.");
  }
  std::printf("To remove everything: %s uninstall\n", (paths.bin_dir / "llmfw-setup").c_str());
  return kExitOk;
}

int uninstall(int argc, char** argv) {
  namespace setup = llmfw::setup;
  bool purge = false;
  for (int i = 2; i < argc; ++i) {
    if (std::string_view(argv[i]) == "--purge") {
      purge = true;
    } else {
      return usage();
    }
  }
  const setup::InstallPaths paths = setup::InstallPaths::forCurrentUser();
  const std::optional<setup::InstallManifest> manifest = setup::readManifest(paths.manifest);
  if (!manifest) {
    std::printf("Nothing to uninstall: %s does not exist.\n", paths.manifest.c_str());
  } else {
    setup::KeychainTrust keychain;
    if (!manifest->ca_sha256_fingerprint.empty()) {
      std::puts("macOS will ask you to confirm removing the CA from your keychain.");
    }
    setup::undo(*manifest, paths.manifest, setup::LaunchAgents(), keychain);
    std::puts("Stopped and removed the LaunchAgents, removed the CA, and deleted what install created.");
  }
  if (purge) {
    setup::purgeData(paths);
    std::puts("Deleted the database, logs, models and config.");
  }
  std::printf("If Claude's proxy profile (%s) is installed, remove it in System Settings > General >\n",
              std::string(setup::kProfileIdentifier).c_str());
  std::puts("Device Management, then quit Claude (Cmd-Q) and start it again. Until then, Claude Code");
  std::puts("sessions fail: they use the proxy, which is no longer running.");
  return kExitOk;
}

int status(int argc, char** /*argv*/) {
  namespace setup = llmfw::setup;
  namespace fs = std::filesystem;
  if (argc != 2) {
    return usage();
  }
  const setup::InstallPaths paths = setup::InstallPaths::forCurrentUser();
  const std::optional<setup::InstallManifest> manifest = setup::readManifest(paths.manifest);
  std::printf("Installed:        %s\n", manifest ? ("yes (" + paths.manifest.string() + ")").c_str() : "no");
  const setup::LaunchAgents agents;
  for (const char* label : {setup::kCollectorAgentLabel, setup::kProxyAgentLabel}) {
    std::printf("Agent %-26s %s\n", (std::string(label) + ":").c_str(), agents.isLoaded(label) ? "loaded" : "not loaded");
  }
  if (manifest && !manifest->ca_sha256_fingerprint.empty()) {
    const auto installed = setup::KeychainTrust().findInstalled();
    const bool trusted = std::any_of(installed.begin(), installed.end(), [&](const setup::InstalledCa& ca) {
      return ca.trusted && ca.sha256_fingerprint == manifest->ca_sha256_fingerprint;
    });
    std::printf("CA:               %s...  %s\n", manifest->ca_sha256_fingerprint.substr(0, 16).c_str(),
                trusted ? "trusted in your keychain" : "NOT trusted");
  }
  if (!fs::exists(paths.config_file)) {
    std::printf("Config:           missing (%s)\n", paths.config_file.c_str());
  } else {
    try {
      const llmfw::ProxyConfig config = llmfw::loadProxyConfig(paths.config_file);
      try {
        const std::time_t until = std::chrono::system_clock::to_time_t(llmfw::LeafCertStore::load(config.certs).notAfter());
        std::tm utc{};
        ::gmtime_r(&until, &utc);
        char date[16];
        std::strftime(date, sizeof date, "%Y-%m-%d", &utc);
        const auto days = std::chrono::duration_cast<std::chrono::days>(
            std::chrono::system_clock::from_time_t(until) - std::chrono::system_clock::now()).count();
        std::printf("Leaf:             valid until %s (%lld days)\n", date, static_cast<long long>(days));
      } catch (const llmfw::CertStoreError& e) {
        std::printf("Leaf:             unusable: %s\n", e.what());
      }
      std::printf("Collector socket: %s\n",
                  fs::exists(config.ipc.socket_dir / config.ipc.socket_name) ? "present" : "missing");
    } catch (const llmfw::ConfigError& e) {
      std::printf("Config:           invalid: %s\n", e.what());
    }
  }
  std::error_code no_size;
  const std::uintmax_t db_bytes = fs::file_size(paths.database, no_size);
  if (no_size) {
    std::puts("Database:         none yet");
  } else {
    std::printf("Database:         %.1f MiB (%s)\n", static_cast<double>(db_bytes) / (1024.0 * 1024.0),
                paths.database.c_str());
  }
  std::printf("Claude profile:   %s\n", claudeProfileInstalled() ? "installed" : "not installed");
  return kExitOk;
}

}  // namespace

int main(int argc, char** argv) {
  if (argc < 2) {
    return usage();
  }
  const std::string_view command = argv[1];
  if (command == "--help" || command == "-h") {
    std::fputs(kUsage.data(), stdout);
    return kExitOk;
  }
  if (command == "--version") {
    std::puts("llmfw-setup " LLMFW_VERSION);
    return kExitOk;
  }
  try {
    if (command == "profile") {
      return profile(argc, argv);
    }
    if (command == "certs") {
      return certs(argc, argv);
    }
    if (command == "trust") {
      return trust(argc, argv);
    }
    if (command == "untrust") {
      return untrust(argc, argv);
    }
    if (command == "install") {
      return install(argc, argv);
    }
    if (command == "uninstall") {
      return uninstall(argc, argv);
    }
    if (command == "status") {
      return status(argc, argv);
    }
    return usage();
  } catch (const std::exception& e) {
    error(e.what());
    return kExitFailure;
  }
}
