#include "llmfw/setup_install.hpp"

#include <openssl/x509.h>
#include <openssl/x509_vfy.h>
#include <openssl/x509v3.h>
#include <yaml-cpp/yaml.h>

#include <algorithm>
#include <cstdio>
#include <regex>
#include <stdexcept>
#include <system_error>
#include <utility>

#include <fstream>
#include <sstream>

#include "llmfw/cert_store.hpp"
#include "llmfw/fs_util.hpp"
#include "llmfw/pac.hpp"
#include "llmfw/random_id.hpp"
#include "llmfw/setup_profile.hpp"
#include "llmfw/setup_ca.hpp"
#include "llmfw/setup_certs.hpp"
#include "llmfw/setup_process.hpp"

namespace llmfw::setup {
namespace {

/// A JSON string literal. Control characters become \u escapes; everything else,
/// including non-ASCII UTF-8, is kept as is.
std::string jsonString(const std::string& value) {
  std::string out = "\"";
  for (const char c : value) {
    if (c == '"' || c == '\\') {
      out += '\\';
      out += c;
    } else if (static_cast<unsigned char>(c) < 0x20) {
      char escaped[8];
      std::snprintf(escaped, sizeof escaped, "\\u%04x", static_cast<unsigned>(static_cast<unsigned char>(c)));
      out += escaped;
    } else {
      out += c;
    }
  }
  return out + '"';
}

template <typename Strings>
std::string jsonArray(const Strings& values) {
  std::string out = "[";
  for (const auto& value : values) {
    out += (out.size() > 1 ? ",\n    " : "\n    ") + jsonString(std::string(value));
  }
  return out + (out.size() > 1 ? "\n  ]" : "]");
}

std::string readFile(const std::filesystem::path& path) {
  std::ifstream in(path);
  if (!in) {
    throw std::runtime_error("cannot read " + path.string());
  }
  std::ostringstream text;
  text << in.rdbuf();
  return text.str();
}

std::string xmlEscape(const std::string& value) {
  std::string out;
  for (const char c : value) {
    switch (c) {
      case '&': out += "&amp;"; break;
      case '<': out += "&lt;"; break;
      case '>': out += "&gt;"; break;
      case '"': out += "&quot;"; break;
      case '\'': out += "&apos;"; break;
      default: out += c;
    }
  }
  return out;
}

}  // namespace

std::optional<InstallManifest> readManifest(const std::filesystem::path& path) {
  if (!std::filesystem::exists(std::filesystem::symlink_status(path))) {
    return std::nullopt;
  }
  try {
    // JSON is a subset of YAML, so the YAML parser the config already uses reads it.
    const YAML::Node root = YAML::LoadFile(path.string());
    InstallManifest manifest;
    manifest.version = root["version"].as<int>();
    if (manifest.version != 1) {
      throw std::runtime_error("unsupported version " + std::to_string(manifest.version));
    }
    manifest.ca_sha256_fingerprint = root["ca_sha256_fingerprint"].as<std::string>();
    for (const YAML::Node& file : root["created_files"]) {
      manifest.created_files.emplace_back(file.as<std::string>());
    }
    for (const YAML::Node& dir : root["created_dirs"]) {
      manifest.created_dirs.emplace_back(dir.as<std::string>());
    }
    for (const YAML::Node& agent : root["loaded_agents"]) {
      manifest.loaded_agents.push_back(agent.as<std::string>());
    }
    return manifest;
  } catch (const YAML::Exception& e) {
    throw std::runtime_error(path.string() + ": not a valid install manifest: " + e.what());
  }
}

void writeManifest(const InstallManifest& manifest, const std::filesystem::path& path) {
  std::vector<std::string> files;
  std::vector<std::string> dirs;
  for (const auto& f : manifest.created_files) files.push_back(f.string());
  for (const auto& d : manifest.created_dirs) dirs.push_back(d.string());
  const std::string json = "{\n  \"version\": " + std::to_string(manifest.version) + ",\n  \"ca_sha256_fingerprint\": " +
                           jsonString(manifest.ca_sha256_fingerprint) + ",\n  \"created_files\": " + jsonArray(files) +
                           ",\n  \"created_dirs\": " + jsonArray(dirs) + ",\n  \"loaded_agents\": " +
                           jsonArray(manifest.loaded_agents) + "\n}\n";
  writeFileAtomically(path, json, 0600);
}

std::string renderTemplate(std::string text, const std::vector<std::pair<std::string, std::string>>& vars) {
  for (const auto& [name, value] : vars) {
    const std::string token = "@" + name + "@";
    const std::string escaped = xmlEscape(value);
    for (std::size_t at = text.find(token); at != std::string::npos; at = text.find(token, at + escaped.size())) {
      text.replace(at, token.size(), escaped);
    }
  }
  std::smatch left;
  if (std::regex_search(text, left, std::regex("@[A-Z_]+@"))) {
    throw std::invalid_argument("template token " + left.str() + " has no value");
  }
  return text;
}

LaunchAgents::LaunchAgents(std::filesystem::path launchctl, uid_t uid)
    : launchctl_(std::move(launchctl)), domain_("gui/" + std::to_string(uid)) {}

void LaunchAgents::bootstrap(const std::filesystem::path& plist) const {
  runTool(launchctl_, {"bootstrap", domain_, plist.string()});
}

bool LaunchAgents::bootout(const std::string& label) const {
  if (!isLoaded(label)) {
    return false;
  }
  runTool(launchctl_, {"bootout", domain_ + "/" + label});
  return true;
}

bool LaunchAgents::isLoaded(const std::string& label) const {
  return runToolStatus(launchctl_, {"print", domain_ + "/" + label}, ToolOutput::kDiscard) == 0;
}

Installation::Installation(std::filesystem::path manifest_path) : manifest_path_(std::move(manifest_path)) {}

void Installation::createDirectory(const std::filesystem::path& dir) {
  std::vector<std::filesystem::path> missing;
  for (std::filesystem::path p = dir; !p.empty() && !std::filesystem::exists(p); p = p.parent_path()) {
    missing.push_back(p);
  }
  for (auto it = missing.rbegin(); it != missing.rend(); ++it) {
    std::filesystem::create_directory(*it);
    std::filesystem::permissions(*it, std::filesystem::perms::owner_all);
    manifest_.created_dirs.push_back(*it);
  }
  if (!missing.empty()) {
    save();  // Once the whole chain exists: the manifest's own directory may be in it.
  }
}

void Installation::writeFile(const std::filesystem::path& path, std::string_view contents, mode_t mode) {
  manifest_.created_files.push_back(path);  // Recorded first: a write that fails partway leaves nothing unrecorded.
  save();
  writeFileAtomically(path, contents, mode);
}

void Installation::copy(const std::filesystem::path& from, const std::filesystem::path& to) {
  namespace fs = std::filesystem;
  if (fs::exists(fs::symlink_status(to))) {
    throw std::system_error(std::make_error_code(std::errc::file_exists), to.string());
  }
  if (!fs::is_directory(from)) {
    manifest_.created_files.push_back(to);
    save();
    fs::copy_file(from, to);
    return;
  }
  createDirectory(to);
  for (const fs::directory_entry& entry : fs::directory_iterator(from)) {
    copy(entry.path(), to / entry.path().filename());
  }
}

void Installation::adoptFile(const std::filesystem::path& path) {
  manifest_.created_files.push_back(path);
  save();
}

void Installation::recordCa(const std::string& sha256_fingerprint) {
  manifest_.ca_sha256_fingerprint = sha256_fingerprint;
  save();
}

void Installation::recordAgent(const std::string& label) {
  manifest_.loaded_agents.push_back(label);
  save();
}

void Installation::save() const { writeManifest(manifest_, manifest_path_); }

void undo(const InstallManifest& manifest, const std::filesystem::path& manifest_path, const LaunchAgents& agents,
          KeychainTrust& keychain) {
  namespace fs = std::filesystem;
  for (auto it = manifest.loaded_agents.rbegin(); it != manifest.loaded_agents.rend(); ++it) {
    (void)agents.bootout(*it);
  }
  if (!manifest.ca_sha256_fingerprint.empty()) {
    (void)keychain.untrustCa(manifest.ca_sha256_fingerprint);
  }
  for (auto it = manifest.created_files.rbegin(); it != manifest.created_files.rend(); ++it) {
    fs::remove(*it);
  }
  fs::remove(manifest_path);  // Before the directories, since it is in one of them.
  for (auto it = manifest.created_dirs.rbegin(); it != manifest.created_dirs.rend(); ++it) {
    std::error_code kept;  // A directory that still holds other files stays.
    fs::remove(*it, kept);
  }
}

std::string installedConfig(std::string example_config) {
  for (const auto& [from, to] : {std::pair<std::string, std::string>{"\n  mode: metadata_only\n", "\n  mode: full\n"},
                                 {"\n  decrypt: false\n", "\n  decrypt: true\n"}}) {
    const std::size_t at = example_config.find(from);
    if (at == std::string::npos) {
      throw std::invalid_argument("the example config has no line \"" + from.substr(1, from.size() - 2) + "\"");
    }
    example_config.replace(at, from.size(), to);
  }
  return example_config;
}

bool canAdoptCertificates(const CertConfig& certs, const std::vector<InstalledCa>& installed) {
  const CertFiles files = CertFiles::from(certs);
  const X509Ptr ca = readPemCertificate(files.ca);
  if (!ca) {
    return false;
  }
  const std::string fingerprint = sha256Fingerprint(*ca);
  const bool trusted = std::any_of(installed.begin(), installed.end(), [&fingerprint](const InstalledCa& c) {
    return c.trusted && c.sha256_fingerprint == fingerprint;
  });
  if (!trusted) {
    return false;
  }
  try {
    const LeafCertStore leaf = LeafCertStore::load(certs);
    return X509_check_issued(ca.get(), &leaf.certificate()) == X509_V_OK;
  } catch (const CertStoreError&) {
    return false;
  }
}

CaSource installCertificates(Installation& installation, KeychainTrust& keychain, const CertConfig& certs,
                             std::string_view host_name) {
  const CertFiles files = CertFiles::from(certs);
  const bool adopt = canAdoptCertificates(certs, keychain.findInstalled());
  for (const auto& path : {files.ca, files.leaf, files.key}) {
    installation.adoptFile(path);
  }
  if (adopt) {
    installation.recordCa(sha256Fingerprint(*readPemCertificate(files.ca)));
    return CaSource::kAdopted;
  }
  installation.recordCa(createCertificates(files, host_name).sha256_fingerprint);
  (void)trustCertificates(keychain, files);
  return CaSource::kCreated;
}

void installAgent(Installation& installation, const LaunchAgents& agents, const std::filesystem::path& template_file,
                  const std::filesystem::path& plist, const std::string& label,
                  const std::vector<std::pair<std::string, std::string>>& vars) {
  installation.writeFile(plist, renderTemplate(readFile(template_file), vars), 0644);
  agents.bootstrap(plist);
  installation.recordAgent(label);
}

std::filesystem::path findJava21(const std::filesystem::path& java_home_tool) {
  try {
    return runToolOutput(java_home_tool, {"-v", "21"});
  } catch (const std::runtime_error&) {
    throw std::runtime_error("Java 21 is not installed; the collector needs it (brew install openjdk@21)");
  }
}

void checkInstallable(const InstallPaths& paths, const InstallSources& sources) {
  namespace fs = std::filesystem;
  if (fs::exists(fs::symlink_status(paths.manifest))) {
    throw InstallPreflightError("already installed (" + paths.manifest.string() + "); run llmfw-setup uninstall first");
  }
  for (const fs::path& source : {sources.proxy_binary, sources.setup_binary, sources.collector_dist / "bin/llmfw-collector",
                                 sources.config_template, sources.launchd_dir / (std::string(kProxyAgentLabel) + ".plist"),
                                 sources.launchd_dir / (std::string(kCollectorAgentLabel) + ".plist")}) {
    if (!fs::is_regular_file(source)) {
      throw InstallPreflightError(source.string() + " is missing; build the proxy and the collector first");
    }
  }
  for (const fs::path& target : {paths.bin_dir / "llmfw-proxy", paths.bin_dir / "llmfw-setup",
                                 paths.bin_dir / "llmfw-collector", paths.proxy_plist, paths.collector_plist}) {
    if (fs::exists(fs::symlink_status(target))) {
      throw InstallPreflightError(target.string() + " already exists and is not from an install; remove it first");
    }
  }
}

InstallReport install(const InstallPaths& paths, const InstallSources& sources, InstallTools& tools,
                      KeychainTrust& keychain) {
  namespace fs = std::filesystem;
  Installation installation(paths.manifest);
  InstallReport report;
  try {
    for (const fs::path& dir : {paths.app_support, paths.certs_dir, paths.run_dir, paths.models_dir, paths.bin_dir,
                                paths.logs_dir, paths.launch_agents_dir}) {
      installation.createDirectory(dir);
    }
    report.kept_config = fs::exists(paths.config_file);
    if (!report.kept_config) {
      installation.writeFile(paths.config_file, installedConfig(readFile(sources.config_template)), 0600);
    }
    const ProxyConfig config = loadProxyConfig(paths.config_file);
    report.ca = tools.certificates(installation, config.certs);

    installation.copy(sources.proxy_binary, paths.bin_dir / "llmfw-proxy");
    installation.copy(sources.setup_binary, paths.bin_dir / "llmfw-setup");
    const fs::path collector = paths.bin_dir / "llmfw-collector";
    installation.copy(sources.collector_dist, collector);

    report.wrote_profile = !fs::exists(paths.profile_file);
    if (report.wrote_profile) {
      installation.writeFile(paths.profile_file,
                             buildEgressProxyProfile(pacUrl(config.listen.address, config.listen.port),
                                                     ProfileScope::kUser, randomUuid(), randomUuid()),
                             0644);
    }

    const std::vector<std::pair<std::string, std::string>> vars = {
        {"BIN_DIR", paths.bin_dir.string()}, {"CONFIG", paths.config_file.string()},
        {"LOGS_DIR", paths.logs_dir.string()}, {"JAVA", tools.java_home.string()},
        {"COLLECTOR_DIST", collector.string()}};
    // The collector first, so its socket is listening when the proxy starts.
    installAgent(installation, tools.agents, sources.launchd_dir / (std::string(kCollectorAgentLabel) + ".plist"),
                 paths.collector_plist, kCollectorAgentLabel, vars);
    installAgent(installation, tools.agents, sources.launchd_dir / (std::string(kProxyAgentLabel) + ".plist"),
                 paths.proxy_plist, kProxyAgentLabel, vars);
    return report;
  } catch (const std::exception& failure) {
    try {
      undo(installation.manifest(), paths.manifest, tools.agents, keychain);
    } catch (const std::exception& undo_failure) {
      throw std::runtime_error(std::string(failure.what()) + "; undoing it also failed: " + undo_failure.what() +
                               "; run llmfw-setup uninstall");
    }
    throw;
  }
}

void purgeData(const InstallPaths& paths) {
  namespace fs = std::filesystem;
  for (const std::string suffix : {"", "-wal", "-shm"}) {
    fs::remove(paths.database.string() + suffix);
  }
  fs::remove_all(paths.logs_dir);
  fs::remove_all(paths.models_dir);
  fs::remove(paths.config_file);
  std::error_code kept;  // Holds something else, such as a profile file the user wrote.
  fs::remove(paths.app_support, kept);
}

}  // namespace llmfw::setup
