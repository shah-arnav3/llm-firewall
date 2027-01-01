#pragma once
// The install manifest, the LaunchAgent templates and launchd control used by `llmfw-setup install`.

#include <sys/types.h>
#include <unistd.h>

#include <filesystem>
#include <functional>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "llmfw/config.hpp"
#include "llmfw/setup_keychain.hpp"
#include "llmfw/setup_paths.hpp"

namespace llmfw::setup {

/// What `llmfw-setup install` created or adopted, so uninstall reverses exactly that
/// and nothing else. Stored as JSON at InstallPaths::manifest, mode 0600.
struct InstallManifest {
  int version = 1;
  /// The CA trusted in the login keychain, created or adopted by install; empty if none.
  std::string ca_sha256_fingerprint;
  std::vector<std::filesystem::path> created_files;
  std::vector<std::filesystem::path> created_dirs;
  std::vector<std::string> loaded_agents;  ///< launchd labels bootstrapped into gui/<uid>.

  bool operator==(const InstallManifest&) const = default;
};

/// @return the manifest, or nullopt if the file does not exist.
/// @throws std::runtime_error if the file cannot be read, is not valid JSON, lacks a
///         field, or has a version other than 1.
[[nodiscard]] std::optional<InstallManifest> readManifest(const std::filesystem::path& path);

/// Writes the manifest atomically with mode 0600.
/// @throws std::system_error on an I/O error.
void writeManifest(const InstallManifest& manifest, const std::filesystem::path& path);

/// Replaces each `@NAME@` token in a plist template with its value, escaped for XML so
/// a path holding `&` or `<` cannot break the plist. The tokens the templates in
/// launchd/ use are @BIN_DIR@, @CONFIG@, @LOGS_DIR@, @JAVA@ and @COLLECTOR_DIST@.
/// @throws std::invalid_argument if a token is left without a value, which catches a
///         misspelled token before a broken plist reaches launchd.
[[nodiscard]] std::string renderTemplate(std::string text, const std::vector<std::pair<std::string, std::string>>& vars);

/// The user's LaunchAgents in their GUI session domain (gui/<uid>), controlled with
/// `launchctl`, which runs without a shell. Nothing here needs sudo.
class LaunchAgents {
 public:
  /// @param launchctl the tool to run; tests pass a fake one.
  /// @param uid       the user whose GUI domain the agents belong to.
  explicit LaunchAgents(std::filesystem::path launchctl = "/bin/launchctl", uid_t uid = ::getuid());

  /// `launchctl bootstrap gui/<uid> <plist>`: loads the agent, which starts it when the
  /// plist sets RunAtLoad.
  /// @throws std::runtime_error if launchctl fails, for example because the agent is
  ///         already loaded or the plist is invalid.
  void bootstrap(const std::filesystem::path& plist) const;

  /// `launchctl bootout gui/<uid>/<label>`, which stops and unloads the agent.
  /// @return false if the agent was not loaded, which is not an error.
  /// @throws std::runtime_error if launchctl fails on a loaded agent.
  bool bootout(const std::string& label) const;

  /// Whether the agent is loaded: `launchctl print gui/<uid>/<label>` exits 0, its
  /// output discarded. It changes nothing.
  [[nodiscard]] bool isLoaded(const std::string& label) const;

 private:
  std::filesystem::path launchctl_;
  std::string domain_;  ///< "gui/<uid>"
};

/// Makes install's changes and records each one in the manifest, saving it at
/// `manifest_path` after every change, so an install that stops partway still leaves a
/// manifest that undo can follow. The first change must create or find the manifest's
/// directory. Single-threaded.
class Installation {
 public:
  explicit Installation(std::filesystem::path manifest_path);

  [[nodiscard]] const InstallManifest& manifest() const { return manifest_; }

  /// Creates `dir` and any missing parents with mode 0700, recording the ones it created.
  /// @throws std::system_error on an I/O error.
  void createDirectory(const std::filesystem::path& dir);

  /// Writes `path` atomically with `mode` and records it.
  /// @throws std::system_error on an I/O error.
  void writeFile(const std::filesystem::path& path, std::string_view contents, mode_t mode);

  /// Copies the file or directory tree at `from` to `to`, keeping file modes, and records
  /// every file and directory it creates. An existing `to` is an error, so nothing
  /// install did not create is ever recorded.
  /// @throws std::system_error on an I/O error, or if `to` exists.
  void copy(const std::filesystem::path& from, const std::filesystem::path& to);

  /// Records a file install did not write but adopted, such as existing certificates,
  /// so undo removes it too.
  void adoptFile(const std::filesystem::path& path);

  void recordCa(const std::string& sha256_fingerprint);
  void recordAgent(const std::string& label);

 private:
  void save() const;

  std::filesystem::path manifest_path_;
  InstallManifest manifest_;
};

/// Reverses a manifest: boots out its agents, untrusts its CA (macOS asks the user to
/// confirm), removes its files and the manifest at `manifest_path`, then its
/// directories, newest first, keeping any that still hold files install did not create
/// (such as the database and logs). Missing files, agents and CAs are skipped, so undo
/// can be repeated after a partial failure. Touches nothing the manifest does not name.
/// @throws std::runtime_error if launchctl or the keychain fails; what was undone so
///         far stays undone and the manifest is kept.
void undo(const InstallManifest& manifest, const std::filesystem::path& manifest_path, const LaunchAgents& agents,
          KeychainTrust& keychain);

/// The example config with the proxy switched to capture (`mode: full`) and decrypt
/// (`decrypt: true`), which is what an install sets up the certificates and collector for.
/// @throws std::invalid_argument if the template lacks the exact lines
///         `  mode: metadata_only` or `  decrypt: false`.
[[nodiscard]] std::string installedConfig(std::string example_config);

/// Whether install can adopt the certificates already in `certs.dir` instead of making
/// new ones: all three files exist, the CA's fingerprint is trusted in `installed`, the
/// leaf loads as the proxy would load it (modes, key match, validity), and the CA issued it.
[[nodiscard]] bool canAdoptCertificates(const CertConfig& certs, const std::vector<InstalledCa>& installed);

enum class CaSource { kAdopted, kCreated };

/// Adopts the existing certificates if canAdoptCertificates allows, else creates new ones
/// named for `host_name` and trusts the CA (macOS asks the user to confirm). Either way
/// the three files and the CA fingerprint are recorded, the fingerprint before trusting,
/// so undo can remove a CA whose trust check failed.
/// @throws as createCertificates and trustCertificates do.
CaSource installCertificates(Installation& installation, KeychainTrust& keychain, const CertConfig& certs,
                             std::string_view host_name);

/// Renders the plist template at `template_file`, writes it to `plist` (0644), then
/// bootstraps it, recording the file and then the agent.
/// @throws std::runtime_error if the template cannot be read; otherwise as
///         renderTemplate, Installation::writeFile and LaunchAgents::bootstrap do.
void installAgent(Installation& installation, const LaunchAgents& agents, const std::filesystem::path& template_file,
                  const std::filesystem::path& plist, const std::string& label,
                  const std::vector<std::pair<std::string, std::string>>& vars);

/// Java 21's home directory, as `java_home -v 21` reports it.
/// @throws std::runtime_error if no Java 21 is installed.
[[nodiscard]] std::filesystem::path findJava21(const std::filesystem::path& java_home_tool = "/usr/libexec/java_home");

/// What install copies from a build of the repository.
struct InstallSources {
  std::filesystem::path proxy_binary;     ///< llmfw-proxy
  std::filesystem::path setup_binary;     ///< llmfw-setup, so uninstall works without the repository
  std::filesystem::path collector_dist;   ///< The collector's Gradle installDist directory
  std::filesystem::path config_template;  ///< config/llm-firewall.yaml
  std::filesystem::path launchd_dir;      ///< The directory of the two plist templates
};

/// Install would not work or would touch things it did not create. Nothing was changed.
class InstallPreflightError : public std::runtime_error {
 public:
  using std::runtime_error::runtime_error;
};

/// Checks, changing nothing, that there is no install manifest yet, that every source
/// exists, and that none of the files install would copy or write already exists.
/// @throws InstallPreflightError naming the first problem.
void checkInstallable(const InstallPaths& paths, const InstallSources& sources);

struct InstallTools {
  const LaunchAgents& agents;
  /// Sets up the CA and leaf for `certs` and records them; installCertificates with the
  /// user's keychain in llmfw-setup, a fake in tests.
  std::function<CaSource(Installation&, const CertConfig& certs)> certificates;
  std::filesystem::path java_home;  ///< Java 21, for the collector's agent.
};

struct InstallReport {
  CaSource ca = CaSource::kCreated;
  bool kept_config = false;     ///< An existing config was left as it was.
  bool wrote_profile = false;   ///< False if a profile file already existed.
};

/// Installs, recording every change in the manifest: the directories; the config (a
/// copy of the template that captures and decrypts, unless one exists); the
/// certificates; the binaries and the collector in the bin directory; the profile file
/// (unless one exists); then the collector's agent and the proxy's. Installing the
/// profile stays the user's step in System Settings. Call checkInstallable first.
/// @throws whatever a step throws, after undoing the changes made so far; if undoing
///         fails too, a std::runtime_error naming both failures.
InstallReport install(const InstallPaths& paths, const InstallSources& sources, InstallTools& tools,
                      KeychainTrust& keychain);

/// For `uninstall --purge`, after undo: deletes what llm-firewall made while running,
/// which no manifest lists: the database with its -wal and -shm files, the logs and
/// models directories, and the config; then the application-support directory if that
/// left it empty. Missing paths are skipped.
/// @throws std::system_error on an I/O error.
void purgeData(const InstallPaths& paths);

}  // namespace llmfw::setup
